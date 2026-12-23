//! A named-data radio node with **NDN-native observability**.
//!
//! Installs the OTLP span publisher + [`NdnObservabilityLayer`] as the tracing
//! subscriber, builds a forwarder engine, and mounts the publisher so completed
//! spans are served as **Interest-able Data** under an NDN prefix. It then runs
//! the cognitive radio control plane — each tick emits the sense → decide → act
//! timing tree plus a per-decision *why* span — and proves the loop end-to-end by
//! Interesting a just-emitted span back through the engine and decoding it as an
//! OTLP `Span` protobuf.
//!
//! No radio hardware required: this demonstrates the observability pipeline at the
//! radio/cognition layer. Point a real backend at the same `RadioControl`
//! (`libusb_actuator` + `start_occupancy_sampling`) to run it on-air.
//!
//!   cargo run -p ndn-radio-node            # 5 ticks, prove round-trip, exit
//!   env TICKS=20 RUST_LOG=named_radio=info cargo run -p ndn-radio-node

use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use ndn_engine::{EngineBuilder, EngineConfig};
use ndn_face_local::InProcFace;
use ndn_observability::{
    NdnObservabilityLayer, SpanPublisher, SpanRetention, mount_observability, ratio_sampler,
};
use ndn_packet::encode::InterestBuilder;
use ndn_packet::{Data, Name, NameComponent};
#[cfg(feature = "libusb-backend")]
use ndn_packet::{Interest, encode::DataBuilder, encode::encode_data_unsigned};
use ndn_phy_wifi::{FaceId, RadioControl};
use ndn_radio_cognition::{NameContext, RadioCapability, RadioId, RadioPolicy, prefix_hash};
#[cfg(feature = "libusb-backend")]
use ndn_radio_cognition::{PolicyConfig, TxParams};
#[cfg(not(feature = "libusb-backend"))]
use ndn_radio_cognition::{RadioActuators, RadioAllocation, RadioError};
#[cfg(feature = "libusb-backend")]
use ndn_security::{Certificate, Ed25519Signer, SecurityManager, SignWith, encode_cert_data};
use ndn_transport::FaceId as TransportFaceId;
use ndn_transport::link_service::features::{
    install_global_egress_source, install_global_ingress_sink,
};
#[cfg(feature = "libusb-backend")]
use std::sync::RwLock;
use tokio_util::sync::CancellationToken;
use tracing_subscriber::Layer;
use tracing_subscriber::layer::SubscriberExt;

const APP_FACE_ID: TransportFaceId = TransportFaceId(10_000);
/// The radio, when wired as an NDN face carrying LP traffic (not just an actuator).
#[cfg(feature = "libusb-backend")]
const RADIO_FACE_ID: TransportFaceId = TransportFaceId(1);

fn obs_prefix() -> Name {
    Name::from_components([
        NameComponent::generic(Bytes::from_static(b"localhost")),
        NameComponent::generic(Bytes::from_static(b"named-radio")),
        NameComponent::generic(Bytes::from_static(b"observability")),
    ])
}

/// The demo content prefix a consumer Interests and a producer serves over the radio.
#[cfg(feature = "libusb-backend")]
fn radio_demo_prefix() -> Name {
    Name::from_components([NameComponent::generic(Bytes::from_static(b"radio-demo"))])
}

/// `/radio-demo/<seq>/<rssi>/<ack>` — the consumer carries its measured link RSSI
/// AND whether it received the PREVIOUS Data (the real delivery reward) to the
/// producer in the Interest name, closing the loop over the radio itself.
#[cfg(feature = "libusb-backend")]
fn demo_name(seq: u64, rssi: i8, ack: u8) -> Name {
    Name::from_components([
        NameComponent::generic(Bytes::from_static(b"radio-demo")),
        NameComponent::generic(Bytes::copy_from_slice(seq.to_string().as_bytes())),
        NameComponent::generic(Bytes::copy_from_slice(rssi.to_string().as_bytes())),
        NameComponent::generic(Bytes::copy_from_slice(ack.to_string().as_bytes())),
    ])
}

#[cfg(feature = "libusb-backend")]
fn comp_i32(name: &Name, i: usize) -> Option<i32> {
    std::str::from_utf8(name.components().get(i)?.value.as_ref())
        .ok()?
        .parse()
        .ok()
}
/// Reported RSSI = component [2]; delivery-ack of the previous frame = component [3].
#[cfg(feature = "libusb-backend")]
fn parse_rssi(name: &Name) -> Option<i8> {
    comp_i32(name, 2).map(|v| v.clamp(-110, -20) as i8)
}
#[cfg(feature = "libusb-backend")]
fn parse_ack(name: &Name) -> Option<bool> {
    comp_i32(name, 3).map(|v| v != 0)
}

/// A tiny signal store: the consumer's face pushes the per-frame RSSI it measures
/// on the a81a's RX descriptor here, and the consumer reads (and clears) it each
/// round — so the RSSI it reports is the REAL link it heard the producer at, and
/// a round where it heard nothing reads `None` (→ back off).
#[cfg(feature = "libusb-backend")]
#[derive(Default)]
struct RssiStore(
    std::sync::Mutex<std::collections::HashMap<FaceId, ndn_signals_core::LinkSignals>>,
);

#[cfg(feature = "libusb-backend")]
impl ndn_signals_core::SignalView<FaceId> for RssiStore {
    fn link(&self, f: FaceId) -> Option<ndn_signals_core::LinkSignals> {
        self.0.lock().unwrap().get(&f).copied()
    }
    fn node(&self) -> ndn_signals_core::NodeSignals {
        ndn_signals_core::NodeSignals::default()
    }
    fn neighbor(&self, _: FaceId) -> Option<ndn_signals_core::NodeSignals> {
        None
    }
}

#[cfg(feature = "libusb-backend")]
impl ndn_signals_core::SignalStore<FaceId> for RssiStore {
    fn set_link(&self, f: FaceId, s: ndn_signals_core::LinkSignals) {
        self.0.lock().unwrap().insert(f, s);
    }
    fn set_node(&self, _: ndn_signals_core::NodeSignals) {}
    fn set_neighbor(&self, _: FaceId, _: ndn_signals_core::NodeSignals) {}
}

#[cfg(feature = "libusb-backend")]
impl RssiStore {
    /// Take (read + clear) the RSSI heard since the last call; `None` if nothing.
    fn take_rssi(&self, f: FaceId) -> Option<i8> {
        self.0.lock().unwrap().remove(&f).and_then(|l| l.rssi_dbm)
    }
}

/// Low 8 bytes of a trace-id as hex — where the seed's entropy lives (the id is a
/// big-endian nanos timestamp), so this distinguishes two nodes' traces.
#[cfg(feature = "libusb-backend")]
fn trace8(id: [u8; 16]) -> String {
    id[8..].iter().map(|b| format!("{b:02x}")).collect()
}

// Trust hierarchy (hierarchical schema: signer's first name component == data's).
// The CA is the single out-of-band root the consumer trusts; the producer's key is
// certified by the CA and distributed over the radio (fetched on first contact) —
// so the consumer never hard-codes the producer's key.
#[cfg(feature = "libusb-backend")]
const CA_SEED: [u8; 32] = *b"named-radio-ca:ed25519-trust-key";
#[cfg(feature = "libusb-backend")]
const PRODUCER_SEED: [u8; 32] = *b"named-radio/producer/ed25519-key";
#[cfg(feature = "libusb-backend")]
const FORGED_SEED: [u8; 32] = *b"impostor-key-not-real-producer!!";

#[cfg(feature = "libusb-backend")]
fn key_name(who: &'static [u8]) -> Name {
    Name::from_components([
        NameComponent::generic(Bytes::from_static(b"radio-demo")),
        NameComponent::generic(Bytes::from_static(b"KEY")),
        NameComponent::generic(Bytes::copy_from_slice(who)),
    ])
}
#[cfg(feature = "libusb-backend")]
fn ca_key_name() -> Name {
    key_name(b"ca")
}
#[cfg(feature = "libusb-backend")]
fn producer_key_name() -> Name {
    key_name(b"producer")
}

/// Build a certificate (subject's public key certified by `issuer`) as both the
/// servable Data wire and a decoded [`Certificate`]. Self-signed when issuer==subject.
#[cfg(feature = "libusb-backend")]
async fn build_cert(
    subject_key: &Name,
    subject_pubkey: [u8; 32],
    issuer: &Ed25519Signer,
) -> Result<(Bytes, Certificate), Box<dyn std::error::Error>> {
    let now_ns = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_nanos() as u64;
    let wire = encode_cert_data(
        subject_key,
        &Bytes::copy_from_slice(&subject_pubkey),
        issuer,
        now_ns,
        u64::MAX,
    )
    .await?;
    let cert = Certificate::decode(&Data::decode(wire.clone())?)?;
    Ok((wire, cert))
}

/// A no-op actuator so the ACT stage's `apply` span emits without real hardware.
#[cfg(not(feature = "libusb-backend"))]
struct NoopActuator(RadioId);
#[cfg(not(feature = "libusb-backend"))]
impl RadioActuators for NoopActuator {
    fn radio_id(&self) -> RadioId {
        self.0
    }
    fn apply(&self, _alloc: &RadioAllocation) -> Result<(), RadioError> {
        Ok(())
    }
}

fn env_u64(k: &str, d: u64) -> u64 {
    std::env::var(k)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(d)
}

/// Bind this node's observability layer to the process-global TraceContext hooks
/// (present on every network face's `LpLinkService` by default): outbound frames
/// carry this node's current trace context in the 0x520 LP TLV, and inbound frames
/// adopt the peer's trace-id (`set_inbound_trace_id`). So a frame that crosses the
/// radio hop carries its trace with it — one OTLP trace spans both nodes, and the
/// receiver's spans stitch under the sender's trace-id. No opentelemetry/tonic dep:
/// the TLV is the only wire artifact.
fn bind_global_trace_stitch(layer: &NdnObservabilityLayer) {
    let egress = layer.clone();
    install_global_egress_source(Arc::new(move || Some(egress.current_outbound_context())));
    let ingress = layer.clone();
    install_global_ingress_sink(Arc::new(move |tc| {
        ingress.set_inbound_trace_id(tc.trace_id.0)
    }));
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let ticks = env_u64("TICKS", 5) as u32;
    let tick_ms = env_u64("NODE_TICK_MS", 200);

    // --- Observability: capture tracing spans → OTLP protobufs (published as
    //     Data), and mirror the human-readable events to the console. ---
    let publisher = SpanPublisher::new(obs_prefix(), SpanRetention::default());
    let layer = NdnObservabilityLayer::new(Arc::clone(&publisher), ratio_sampler(1.0));
    // Cross-node stitching: outbound frames carry our trace-id, inbound frames
    // adopt the peer's — one trace across the radio hop.
    bind_global_trace_stitch(&layer);
    #[cfg(feature = "libusb-backend")]
    let trace_layer = layer.clone(); // read the current (possibly stitched) trace-id
    let console = tracing_subscriber::fmt::layer().with_filter(
        tracing_subscriber::EnvFilter::try_from_default_env()
            .unwrap_or_else(|_| "named_radio=info".into()),
    );
    tracing::subscriber::set_global_default(
        tracing_subscriber::registry().with(layer).with(console),
    )?;

    // --- Engine + app face (+ the radio as a real NDN Face when a role is set). ---
    let ch = env_u64("NODE_CH", 149) as u8;
    let (app_face, app_handle) = InProcFace::new(APP_FACE_ID, 64);
    #[allow(unused_mut)] // reassigned when the radio face / trust anchor are added
    let mut builder = EngineBuilder::new(EngineConfig::default()).face(app_face);

    // NODE_ROLE=consumer|producer wires the radio into the engine as an NDN face and
    // runs a real Interest/Data exchange over the air; unset = the control-plane demo.
    #[cfg(feature = "libusb-backend")]
    let role = std::env::var("NODE_ROLE").unwrap_or_default();
    // The producer's cognition writes its decided TX params here; the face reads the
    // cell per send. Actuating the cell directly (not via libusb_actuator) keeps the
    // control plane off the USB bus, so it never contends with the face's RX/TX.
    #[cfg(feature = "libusb-backend")]
    let planned_cell: Arc<RwLock<Option<TxParams>>> = Arc::new(RwLock::new(None));
    // The consumer's face pushes the RSSI it measures for each received producer
    // frame here; the consumer reads it to report the REAL link (self-running loop).
    #[cfg(feature = "libusb-backend")]
    let signal_store: Arc<RssiStore> = Arc::new(RssiStore::default());
    #[cfg(feature = "libusb-backend")]
    let radio_backend = if role == "consumer" || role == "producer" {
        use ndn_phy_wifi::{BringUpRequest, DeviceSelect, FaceId, PowerRequest, WifiPhy};
        let pid = env_u64("NODE_PID", 0xa81a) as u16;
        // ★ **M8: ONE door.** This was `open_monitor_pid(pid, ch)` — a path that bypassed
        // `open_named_radio` and therefore silently ran with **no RX pump, no `NDN_RADIO_BW`, no
        // `NDN_TX_PWR` and no `NDN_CCA_OFF`**. It now gets all four, plus a bring-up report that
        // says which plan ran and into which power regime. A real behaviour change on this node.
        let mut req = BringUpRequest::from_env(ch);
        // NODE_TXPWR: lower the TXAGC to make the bench link marginal (induce real loss) so the
        // FEC A/B has something to recover. Unset = whatever the plan established.
        //
        // ★ It now rides ON THE REQUEST rather than being a separate `set_tx_power` after the
        // bring-up, so the applied value — and its reference, and any clamp — land in the report
        // instead of in one `println!`. That pair is what the 2026-09-03 bisection was missing.
        if let Some(idx) = std::env::var("NODE_TXPWR")
            .ok()
            .and_then(|p| p.parse::<u8>().ok())
        {
            req.power = PowerRequest::index(idx);
        }
        let open = ndn_phy_wifi::open_radio(pid, &DeviceSelect::from_env(), &req)?;
        println!("{}", open.report().render());
        let backend = open.io.clone();
        // Broadcast/open by default — the paired LpLinkService fragments NDN packets
        // across injected frames and runs the per-frame feature pipeline (incl. the
        // TraceContextFeature that carries our stitch TLV).
        let mut mf = WifiPhy::new(FaceId(RADIO_FACE_ID.0), backend.clone());
        // NODE_FEC=R: link-layer FEC (K=1 ⇒ repetition, R redundant frames) — the
        // broadcast reliability lever with no ARQ. Both ends must match. Encodes
        // below the LP features, so it wraps (and preserves) the stitch TLV. 0 = off.
        let fec_r = env_u64("NODE_FEC", 0) as u16;
        if fec_r > 0 {
            mf = mf.with_link_fec(1, fec_r, Duration::from_millis(50));
        }
        // The face sends at the cognition-decided MCS when the cell is populated
        // (producer), else its static policy (consumer); and it publishes the RSSI
        // it measures per RX frame to the signal store (consumer reads it).
        mf = mf.with_planned_params(planned_cell.clone());
        mf = mf.with_signal_sink(signal_store.clone());
        let radio_face = mf.into_face();
        builder = builder.face_composed(radio_face);
        // Trust ROOT: the CA's self-signed cert is the single out-of-band anchor.
        // The producer's key is CERTIFIED by the CA and DISTRIBUTED over the radio
        // (fetched below), so the consumer never hard-codes the producer's key — it
        // trusts only the CA, and the forwarder chain-validates producer→CA.
        let mgr = SecurityManager::new();
        let ca_signer = Ed25519Signer::from_seed(&CA_SEED, ca_key_name());
        if let Ok((_, ca_cert)) =
            build_cert(&ca_key_name(), ca_signer.public_key_bytes(), &ca_signer).await
        {
            mgr.add_trust_anchor(ca_cert);
        }
        builder = builder.security(Arc::new(mgr));
        println!(
            "radio: RTL8822E 0bda:{pid:04x} as NDN face {} on ch{ch}; link-FEC R={fec_r}",
            RADIO_FACE_ID.0
        );
        // ★ The cognition ACT edge below needs the CONTROL plane, not the data plane. Before M8
        // this variable was the concrete backend and served both; `open_radio` hands the two out
        // separately, which is the point of `OpenRadio`'s four `Option`s — a radio that cannot
        // actuate says so instead of exposing a knob that lies.
        Some(
            open.knobs
                .clone()
                .ok_or("the radio opened without RadioKnobs — cognition has no actuator")?,
        )
    } else {
        None
    };

    let (engine, _shutdown) = builder.build().await?;
    let cancel = CancellationToken::new();
    mount_observability(&engine, cancel.clone(), Arc::clone(&publisher));
    tokio::time::sleep(Duration::from_millis(50)).await; // let producers register

    // --- Radio-face NDN exchange (the on-air cross-node path). ---
    #[cfg(feature = "libusb-backend")]
    if role == "consumer" || role == "producer" {
        let prefix = radio_demo_prefix();
        println!(
            "node up [{role}] — my trace = {}",
            trace8(trace_layer.current_outbound_context().trace_id.0)
        );
        if role == "consumer" {
            // Route the demo prefix out the radio face; express Interests over the air.
            engine.fib().add_nexthop(&prefix, RADIO_FACE_ID, 0);

            // CERT DISTRIBUTION bootstrap: fetch the producer's cert over the radio
            // (CanBePrefix on its key name) and cache it. The engine chain-validates
            // it against the CA anchor on the way in; then producer Data validates
            // producer→CA. The consumer never hard-coded the producer's key.
            {
                let ci = InterestBuilder::new(producer_key_name())
                    .can_be_prefix()
                    .build();
                app_handle.send(ci).await?;
                match tokio::time::timeout(Duration::from_millis(2500), app_handle.recv()).await {
                    Ok(Some(w)) => match Certificate::decode(&Data::decode(w)?) {
                        Ok(cert) => {
                            if let Some(sec) = engine.security() {
                                sec.cert_cache_arc().insert(cert);
                            }
                            println!(
                                "consumer: fetched the producer's cert over the radio, chain-verified vs the CA ✓"
                            );
                        }
                        Err(e) => println!("consumer: producer cert decode failed: {e}"),
                    },
                    _ => println!("consumer: producer cert fetch FAILED — Data will not validate"),
                }
            }

            // NODE_CACHE: the caching demo. Request the SAME content repeatedly — the
            // first fetch goes over the radio and the VERIFIED Data lands in the
            // Content Store; every later request for that name is served from the CS
            // with NO second air round-trip (verify once, cache, re-serve). Only the
            // signature makes this safe: the CS admits verified Data only.
            if env_u64("NODE_CACHE", 0) == 1 {
                let cname = Name::from_components([
                    NameComponent::generic(Bytes::from_static(b"radio-demo")),
                    NameComponent::generic(Bytes::from_static(b"content")),
                    NameComponent::generic(Bytes::from_static(b"42")),
                ]);
                println!("consumer: caching demo — {ticks} repeated Interests for {cname}");
                for i in 0..ticks {
                    let t0 = tokio::time::Instant::now();
                    app_handle
                        .send(InterestBuilder::new(cname.clone()).must_be_fresh().build())
                        .await?;
                    match tokio::time::timeout(Duration::from_millis(1500), app_handle.recv()).await
                    {
                        Ok(Some(wire)) => {
                            let dt = t0.elapsed();
                            let n = Data::decode(wire)?.content().map(|c| c.len()).unwrap_or(0);
                            // The engine already chain-validated it (only valid Data
                            // reaches the app), so receipt == verified. A local CS hit
                            // returns in microseconds; an air round-trip is milliseconds.
                            let src = if dt < Duration::from_millis(3) {
                                "CS HIT — no air round-trip"
                            } else {
                                "fetched over the radio (cache miss)"
                            };
                            println!("  req {i}: got ✓ ({n} B) in {dt:?}  [{src}]");
                        }
                        _ => println!("  req {i}: LOST"),
                    }
                    tokio::time::sleep(Duration::from_millis(400)).await;
                }
                cancel.cancel();
                return Ok(());
            }

            // Self-running loop: report the REAL RSSI the face measured for the last
            // producer frame; when nothing was heard (loss), report a conservative
            // floor so the producer backs off. NODE_RSSI_BIAS is an optional offset.
            let bias: i32 = std::env::var("NODE_RSSI_BIAS")
                .ok()
                .and_then(|v| v.parse().ok())
                .unwrap_or(0);
            let floor: i32 = std::env::var("NODE_RSSI_FLOOR")
                .ok()
                .and_then(|v| v.parse().ok())
                .unwrap_or(-90);
            // NODE_FIX_RSSI pins the report (ignoring measurement) so the policy stays
            // over-aggressive and the BANDIT must correct the rate from real reward.
            let fixed: Option<i32> = std::env::var("NODE_FIX_RSSI")
                .ok()
                .and_then(|v| v.parse().ok());
            let face_id = FaceId(RADIO_FACE_ID.0);
            println!(
                "consumer: reporting {} link RSSI (floor {floor}, bias {bias})",
                if fixed.is_some() { "FIXED" } else { "MEASURED" }
            );
            println!(
                "consumer: engine chain-validates Data producer→CA (only valid Data reaches here)"
            );
            let mut got = 0u32;
            let mut rejected = 0u32;
            let mut got_prev = true; // ack of the previous Data (real bandit reward)
            for seq in 0..ticks as u64 {
                let measured = signal_store.take_rssi(face_id);
                let reported = (fixed.unwrap_or_else(|| measured.map(i32::from).unwrap_or(floor))
                    + bias)
                    .clamp(-110, -20) as i8;
                let name = demo_name(seq, reported, got_prev as u8);
                app_handle
                    .send(InterestBuilder::new(name.clone()).must_be_fresh().build())
                    .await?;
                match tokio::time::timeout(Duration::from_millis(1500), app_handle.recv()).await {
                    Ok(Some(wire)) => {
                        // The engine forwarded it, so it chain-validated producer→CA.
                        let d = Data::decode(wire)?;
                        got += 1;
                        got_prev = true;
                        println!(
                            "  seq {seq}: reported {reported} → got ({} B) ✓ chain-verified",
                            d.content().map(|c| c.len()).unwrap_or(0)
                        );
                    }
                    _ => {
                        // A forged producer's Data is DROPPED by the engine (no valid
                        // chain to the CA), so it never arrives — it reads as a loss.
                        rejected += 1;
                        got_prev = false;
                        println!(
                            "  seq {seq}: reported {reported} → no valid Data (forgery dropped or lost)"
                        );
                    }
                }
                tokio::time::sleep(Duration::from_millis(tick_ms)).await;
            }
            println!(
                "DELIVERY: {got}/{ticks} chain-verified round-trips over the radio ({rejected} lost/dropped)"
            );
        } else {
            // PRODUCER: close the cognition loop — fold the consumer's REPORTED link
            // RSSI into the medium, let the policy decide, and write the decided TX
            // params so the next Data goes out at the adapted rate. Actuation is the
            // shared cell (no USB), so the plane never contends with the face.
            engine.fib().add_nexthop(&prefix, APP_FACE_ID, 0);
            let radio = RadioId(0);
            const CONSUMER_NODE: u64 = 0xC0;
            const FULL_PWR: u8 = 0x3f; // decide_power returns None = "keep full power"
            // NODE_BANDIT=1 → joint rate×power×FEC multi-arm bandit (the cooperative
            // dynamic-power learner from the 8812EU work); else the rule policy.
            let mut control = if env_u64("NODE_BANDIT", 0) == 1 {
                RadioControl::new_bandit(PolicyConfig::default(), 0.3)
            } else {
                RadioControl::new(RadioPolicy::default())
            };
            control.register_radio(
                radio,
                FaceId(0),
                RadioCapability::wifi_monitor_5ghz(vec![ch]),
            );
            control.set_active(vec![NameContext::new(prefix_hash(&[b"radio-demo"]))]);
            let fake_reward = env_u64("NODE_FAKE_REWARD", 0) == 1;
            // Sign every Data with the producer's Ed25519 key (NODE_FORGE=1 uses an
            // impostor key so the consumer rejects it — the trust demo).
            let seed = if env_u64("NODE_FORGE", 0) == 1 {
                FORGED_SEED
            } else {
                PRODUCER_SEED
            };
            let signer = Ed25519Signer::from_seed(&seed, producer_key_name());
            println!(
                "producer: signing Data with Ed25519 ({})",
                if env_u64("NODE_FORGE", 0) == 1 {
                    "FORGED key"
                } else {
                    "real key"
                }
            );
            // Publish this producer's cert — its REAL key certified by the CA — to
            // serve when a consumer fetches it. (A forged producer still serves the
            // real cert but signs Data with the impostor key, so it fails validation.)
            let ca_signer = Ed25519Signer::from_seed(&CA_SEED, ca_key_name());
            let real_pubkey =
                Ed25519Signer::from_seed(&PRODUCER_SEED, producer_key_name()).public_key_bytes();
            let (cert_wire, _) = build_cert(&producer_key_name(), real_pubkey, &ca_signer)
                .await
                .map_err(|e| format!("cert: {e}"))?;
            println!(
                "producer: published CA-signed cert for {}",
                producer_key_name()
            );
            let run = Duration::from_secs(env_u64("NODE_SECS", 60));
            let start = tokio::time::Instant::now();
            let mut served = 0u32;
            let mut last: (Option<u8>, u8) = (None, 0); // (mcs, power)
            while start.elapsed() < run {
                match tokio::time::timeout(Duration::from_millis(500), app_handle.recv()).await {
                    Ok(Some(wire)) => {
                        let name = (*Interest::decode(wire)?.name).clone();
                        // Cert request (/radio-demo/KEY/…) → serve the CA-signed cert.
                        if name.components().get(1).map(|c| c.value.as_ref()) == Some(&b"KEY"[..]) {
                            app_handle.send(cert_wire.clone()).await?;
                            continue;
                        }
                        // REWARD FIRST: the ack is for the PREVIOUS Data, so feeding it
                        // before the tick attributes it to the arm that served it (the
                        // current last_arm) — correct delayed-feedback attribution.
                        // NODE_FAKE_REWARD=1 forces the old always-true reward (A/B).
                        if let Some(delivered) = parse_ack(&name) {
                            let reward = fake_reward || delivered;
                            control.observe_delivery(reward);
                        }
                        // SENSE (real reported link) → DECIDE → ACT: MCS via the planned
                        // cell (per-frame, no USB), TX power via the TXAGC (RadioKnobs).
                        if let Some(rssi) = parse_rssi(&name) {
                            let now = control.now_ms();
                            control.observe_rx(radio, CONSUMER_NODE, Some(rssi), now);
                            let plans = control.tick_now(now);
                            if let Some(a) = plans.first().and_then(|p| p.allocations.first()) {
                                *planned_cell.write().unwrap() = Some(a.params);
                                // NODE_FORCE_PWR overrides the decided power (stress test:
                                // force minimum to try to induce RF loss at close range).
                                let pwr = std::env::var("NODE_FORCE_PWR")
                                    .ok()
                                    .and_then(|v| v.parse::<u8>().ok())
                                    .unwrap_or_else(|| a.params.tx_power.unwrap_or(FULL_PWR));
                                if let Some(be) = &radio_backend {
                                    // ⚠⚠ **RE-BASELINE.** This is the cognition ACT edge, and it
                                    // now records what the radio APPLIED rather than what the
                                    // policy REQUESTED. Any on-air A/B spanning this change is
                                    // invalid — the two runs are not measuring the same quantity.
                                    // A refusal (e.g. the calibrated scale with no calibration
                                    // resolved) is now visible instead of being swallowed.
                                    match be.set_tx_power(ndn_phy_wifi::PowerRequest::index(pwr)) {
                                        Ok(applied)
                                            if applied.reference
                                                != ndn_phy_wifi::PowerReference::ChipRaw =>
                                        {
                                            tracing::debug!(
                                                requested = pwr, applied = %applied.render(),
                                                "cognition tx power applied"
                                            );
                                        }
                                        Ok(applied) => tracing::warn!(
                                            requested = pwr, applied = %applied.render(),
                                            "cognition tx power landed on the RAW chip axis — off \
                                             the regulatory scale"
                                        ),
                                        Err(e) => tracing::warn!(
                                            requested = pwr, error = %e,
                                            "cognition tx power refused; the radio is unchanged"
                                        ),
                                    }
                                }
                                let now_pair = (a.params.mcs(), pwr);
                                if now_pair != last {
                                    println!(
                                        "  reported RSSI {rssi} dBm → MCS {:?}, TX power {:#04x}",
                                        now_pair.0, pwr
                                    );
                                    last = now_pair;
                                }
                            }
                        }
                        let mut body = format!("hi, {name}").into_bytes();
                        let pad = env_u64("NODE_PAD", 0) as usize;
                        if pad > body.len() {
                            body.resize(pad, b'.'); // pad to size (A/B: isolate size vs sig)
                        }
                        // NODE_UNSIGNED=1 A/Bs the old unsigned path to isolate signing.
                        let data = if env_u64("NODE_UNSIGNED", 0) == 1 {
                            encode_data_unsigned(&name, &body)
                        } else {
                            DataBuilder::new(name.clone(), &body)
                                .freshness(Duration::from_secs(10))
                                .sign_with_sync(&signer)
                                .map_err(|e| format!("sign: {e}"))?
                        };
                        if served == 0 {
                            println!("  (first Data is {} bytes)", data.len());
                        }
                        app_handle.send(data).await?;
                        served += 1;
                    }
                    _ => {}
                }
            }
            println!("producer served {served} Data over the radio");
        }
        println!(
            "published {} OTLP spans (trace stitched across the hop)",
            publisher.len()
        );
        cancel.cancel();
        return Ok(());
    }

    // --- Cognitive radio control plane. On-air (feature `libusb-backend`) it binds
    //     a real RTL8822E as BOTH actuator and frame-free occupancy sensor; else a
    //     no-op actuator so the span tree still emits without hardware. Either way
    //     an active object makes every tick a real decision. ---
    let radio = RadioId(0);
    let mut control = RadioControl::new(RadioPolicy::default());
    // Single operating channel so channel selection never tunes to an untested one.
    control.register_radio(
        radio,
        FaceId(0),
        RadioCapability::wifi_monitor_5ghz(vec![ch]),
    );

    #[cfg(feature = "libusb-backend")]
    let backend = {
        use ndn_phy_wifi::{BringUpRequest, DeviceSelect};
        let pid = env_u64("NODE_PID", 0xa81a) as u16;
        // ★ **M8: ONE door**, and the same behaviour change as the arm above — this path bypassed
        // `open_named_radio`, so it ran with no RX pump and none of the three overrides.
        let open = ndn_phy_wifi::open_radio(
            pid,
            &DeviceSelect::from_env(),
            &BringUpRequest::from_env(ch),
        )?;
        println!("{}", open.report().render());
        let b = open
            .knobs
            .clone()
            .ok_or("the radio opened without RadioKnobs — cognition has no actuator")?;
        control.libusb_actuator(radio, b.clone()); // ACT: real radio applies the plan
        println!("radio: RTL8822E 0bda:{pid:04x} bound as actuator + sensor on ch{ch}");
        b
    };
    #[cfg(not(feature = "libusb-backend"))]
    control.add_actuator(Arc::new(NoopActuator(radio)));

    control.set_active(vec![NameContext::new(prefix_hash(&[
        b"named-radio",
        b"demo",
    ]))]);
    let control = Arc::new(control);

    // SENSE: on-air, spawn the frame-free occupancy sampler over the same handle.
    #[cfg(feature = "libusb-backend")]
    let _sampler = control.start_occupancy_sampling(radio, ch, backend, Duration::from_millis(500));

    println!(
        "named-radio node up — observability prefix = {}",
        obs_prefix()
    );
    println!("ticking the control plane {ticks}× (each tick emits the decision span tree)…");
    for _ in 0..ticks {
        control.tick_now(control.now_ms());
        tokio::time::sleep(Duration::from_millis(tick_ms)).await;
    }
    println!(
        "published {} OTLP spans to the observability ring",
        publisher.len()
    );

    // --- Prove end-to-end: take a just-emitted span's Data name, Interest it
    //     through the ENGINE, and decode the response as an OTLP Span protobuf. ---
    let latest = publisher.latest_wire().ok_or("no span was published")?;
    let name = (*Data::decode(latest)?.name).clone();
    println!("\nInteresting a published span by name: {name}");
    let interest = InterestBuilder::new(name.clone()).must_be_fresh().build();
    app_handle.send(interest).await?;
    let wire = tokio::time::timeout(Duration::from_millis(500), app_handle.recv())
        .await
        .map_err(|_| "no Data within 500ms")?
        .ok_or("app face closed")?;
    let data = served_data(wire)?;
    let content = data.content().cloned().ok_or("span Data had no content")?;
    // OTLP Span protobuf: field 1 (trace_id) = tag 0x0A, len 16.
    let is_otlp = content.first() == Some(&0x0A) && content.get(1) == Some(&16);
    println!(
        "  ← served by the engine as Data ({} bytes content); OTLP Span protobuf: {}",
        content.len(),
        if is_otlp { "yes ✓" } else { "NO" }
    );
    assert!(is_otlp, "round-tripped Data content was not an OTLP Span");
    assert_eq!(*data.name, name, "served name matched the Interest");
    println!("\nend-to-end verified: radio decision span → OTLP-in-Data → Interest-able.");

    cancel.cancel();
    Ok(())
}

/// The Data the forwarder handed the app: a span under `/localhost` comes in an
/// LpPacket (which says that it is not to be cached), any other Data bare.
fn served_data(wire: Bytes) -> Result<Data, Box<dyn std::error::Error>> {
    use ndn_packet::lp::{LpPacket, is_lp_packet};
    let wire = if is_lp_packet(&wire) {
        LpPacket::decode(wire)?
            .fragment
            .ok_or("the forwarder answered with no Data (a Nack)")?
    } else {
        wire
    };
    Ok(Data::decode(wire)?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ndn_observability::{NdnObservabilityLayer, SpanPublisher, SpanRetention, ratio_sampler};
    use ndn_transport::link_service::{
        EgressCtx, InboundLpFrame, IngressCtx, LinkServiceFeature, OutboundLpFrame,
        TraceContextFeature,
    };

    fn a_node() -> NdnObservabilityLayer {
        NdnObservabilityLayer::new(
            SpanPublisher::new(obs_prefix(), SpanRetention::default()),
            ratio_sampler(1.0),
        )
    }

    /// A span under `/localhost` is answered in an LpPacket, and read out of it.
    #[test]
    fn a_served_span_is_read_bare_or_out_of_its_lp_packet() {
        let span = ndn_packet::encode::DataBuilder::new(obs_prefix(), b"span").build();
        let lp = ndn_packet::lp::encode_lp_packet(&span);
        for wire in [span, lp] {
            let data = served_data(wire).expect("the span");
            assert_eq!(data.content().map(|c| c.as_ref()), Some(&b"span"[..]));
        }
    }

    /// A minimal well-formed LP wire (LP_PACKET wrapping an LP_FRAGMENT) to run the
    /// egress/ingress splice against.
    fn lp_wire() -> Bytes {
        use ndn_packet::tlv_type;
        let mut w = ndn_tlv::TlvWriter::new();
        w.write_nested(tlv_type::LP_PACKET, |w| {
            // A tiny inner NDN packet — content is irrelevant to the TraceContext TLV.
            w.write_tlv(tlv_type::LP_FRAGMENT, &[0x05, 0x02, 0x07, 0x00]);
        });
        w.finish()
    }

    #[test]
    fn one_trace_spans_two_nodes_across_a_hop() {
        // Two independent nodes, each with its own observability layer + the
        // trace-context feature its LpLinkService carries by default.
        let node_a = a_node();
        let node_b = a_node();
        // Put A on a known trace so the stitch is observable (both layers seed the
        // same process-wide root otherwise).
        node_a.set_inbound_trace_id([0xA1; 16]);
        let trace_a = node_a.current_outbound_context().trace_id;
        assert_eq!(trace_a.0, [0xA1; 16]);
        assert_ne!(
            node_b.current_outbound_context().trace_id,
            trace_a,
            "B starts on a different trace than A"
        );

        // Wire each node's feature to its layer — the same binding the node binary
        // installs process-globally, here per-feature so two nodes coexist in-process.
        let feat_a = TraceContextFeature::new();
        {
            let a = node_a.clone();
            feat_a.set_egress_source(Some(Arc::new(move || Some(a.current_outbound_context()))));
        }
        let feat_b = TraceContextFeature::new();
        {
            let b = node_b.clone();
            feat_b.set_ingress_sink(Some(Arc::new(move |tc| {
                b.set_inbound_trace_id(tc.trace_id.0)
            })));
        }

        // Node A transmits a frame: on_egress splices A's trace context (0x520 TLV).
        let mut out = OutboundLpFrame::new(lp_wire(), true);
        feat_a.on_egress(&mut out, &EgressCtx::new(APP_FACE_ID, None));

        // Node B receives it: on_ingress → sink → B adopts A's trace-id.
        feat_b.on_ingress(
            &InboundLpFrame::bare(out.wire),
            &IngressCtx::new(APP_FACE_ID),
        );

        // B's subsequent spans now share A's trace-id — one trace, two nodes.
        assert_eq!(
            node_b.current_outbound_context().trace_id,
            trace_a,
            "the receiver stitched onto the sender's trace"
        );
    }
}
