//! The Linux half of the host: offering a ring (bound at the host's forwarder when it has one) and
//! attaching one over the control socket.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use ndn_engine::side::SideId;
use ndn_face_shm::ring_carrier::{control_path, served_here};
use ndn_face_shm::ring_dir::RingDir;
use ndn_face_shm::{RingBudget, RingConfig, RingError, RingFace};
use ndn_foundation_types::Name;
use ndn_heap::{RingAttached, RingOffered, RingRefused};
use ndn_transport::FaceId;
use tokio_util::sync::CancellationToken;

use crate::carrier::{EngineRing, RingCarrier, Rings, frame_limit};
use crate::config::RingHostConfig;
use crate::host::RingHost;
use crate::reader::HostReader;

/// The first synthetic ingress. A ring's frames are delivered to the node under an ingress number
/// the node reads as "the face a frame came over" (it bars an ingress that delivered a forgery
/// with the forwarder's quarantine, which takes a face id): a number the forwarder never gives a
/// face. Face ids are allocated one after the other from a small number and never reused, so a
/// number with the top bit set cannot collide with one in any lifetime of a forwarder
/// (`FaceId::INVALID` is `u64::MAX`, the far end of the range, which the counter never reaches:
/// it would need 2^63 - 1 attaches). One number for each attach.
pub const INGRESS_BASE: u64 = 1 << 63;

/// What a host keeps beyond its configuration.
pub(crate) struct State {
    pub(crate) budget: Arc<RingBudget>,
    pub(crate) rings: Rings,
    pub(crate) closed: AtomicBool,
    next_ingress: AtomicU64,
}

impl State {
    pub(crate) fn new(config: &RingHostConfig) -> State {
        State {
            budget: RingBudget::new(config.budget),
            rings: Rings::default(),
            closed: AtomicBool::new(false),
            next_ingress: AtomicU64::new(INGRESS_BASE),
        }
    }
}

fn random() -> Result<[u8; 32], RingRefused> {
    let mut bytes = [0u8; 32];
    getrandom::getrandom(&mut bytes).map_err(|e| {
        RingRefused::Unavailable(format!(
            "the system's randomness is unavailable ({e}), so a ring's secret cannot be made: \
             fix this host's entropy source (getrandom)"
        ))
    })?;
    Ok(bytes)
}

/// Why the host did not offer a ring.
fn offer_refused(error: RingError) -> RingRefused {
    match error {
        RingError::BudgetSpent { used, limit, asked } => RingRefused::Unavailable(format!(
            "the host's ring budget is spent: close channels or raise RingHostConfig::budget \
             ({used} of {limit} octets of ring capacity are held and this ring needs {asked})"
        )),
        other => RingRefused::Unavailable(format!("the ring could not be offered: {other}")),
    }
}

/// Why the host did not attach a ring, in the heap's words.
fn attach_refused(error: RingError) -> RingRefused {
    match error {
        RingError::NotHere(_) => RingRefused::NotHere,
        RingError::Refused => RingRefused::Refused,
        // The owner's reason, verbatim.
        RingError::Declined(why) => RingRefused::Declined(why),
        // An owner that is found and does not answer is not serving: the sender's process is
        // stuck or gone, and the receiver is an ordinary one of the route.
        RingError::NotServing { ms, last } => {
            tracing::debug!("a ring's owner did not take the attach in {ms} ms: {last}");
            RingRefused::NotHere
        }
        RingError::RuntimeDir(why) => RingRefused::Unavailable(why.to_string()),
        other => RingRefused::Unavailable(format!("the ring could not be attached: {other}")),
    }
}

/// `side` refused to bind the ring.
fn binding_refused(refusal: ndn_engine::side::SideRefusal) -> RingRefused {
    RingRefused::Unavailable(format!(
        "this host's forwarder refused the ring's binding: {refusal}"
    ))
}

/// Offer the ring `ring` for the channel `route`: the ring pair, its control socket, and, when the
/// host has a forwarder, the forwarder's relay reader of it, bound for `route`.
pub(crate) async fn offer(
    host: &RingHost,
    ring: &Name,
    route: u64,
    frame_max: usize,
) -> Result<RingOffered, RingRefused> {
    if host.state().closed.load(Ordering::Acquire) {
        return Err(RingRefused::Unavailable(
            "this ring host was closed and offers no ring any more: make a new RingHost".to_owned(),
        ));
    }
    let frame_max = frame_limit(frame_max);
    let name_tlv = ring.encode_to_tlv();
    // A binding the table would refuse is refused before anything is made.
    if let Some(binding) = host.binding() {
        binding
            .engine
            .side()
            .can_bind_ring(SideId(route), binding.registrant, &name_tlv)
            .map_err(binding_refused)?;
    }
    let secret = random()?;
    let relay_secret = host.binding().map(|_| random()).transpose()?;
    let config = RingConfig {
        timing: host.config().timing,
        budget: Arc::clone(&host.state().budget),
        relay_secret,
    };
    // The writer end is never a face of any engine.
    let writer = RingFace::offer_with(FaceId::INVALID, ring, &secret, frame_max, &config)
        .await
        .map_err(offer_refused)?;

    let engine = match (host.binding(), &relay_secret) {
        (Some(binding), Some(relay)) => {
            // The forwarder reads the ring as its relay: over the control socket, as another
            // process would, proving both secrets.
            let face = binding.engine.faces().alloc_id();
            let reader = RingFace::attach_relay(face, ring, &secret, relay)
                .await
                .map_err(|e| {
                    RingRefused::Unavailable(format!(
                        "this host's forwarder could not read the ring it offered: {e}"
                    ))
                })?;
            binding.engine.add_face(reader, CancellationToken::new());
            if let Err(refusal) = binding.engine.side().bind_ring(
                SideId(route),
                binding.registrant,
                face,
                &name_tlv,
                None,
            ) {
                binding.engine.remove_face(face);
                return Err(binding_refused(refusal));
            }
            Some(EngineRing {
                engine: binding.engine.clone(),
                face,
                route: SideId(route),
            })
        }
        _ => None,
    };
    let carrier = RingCarrier::new(ring.clone(), route, frame_max, writer, engine);
    host.state().rings.add(&carrier);
    Ok(RingOffered {
        secret,
        relay_secret: relay_secret.unwrap_or([0; 32]),
        carrier,
    })
}

/// Attach to `ring` iff it is served on this host.
pub(crate) async fn attach(
    host: &RingHost,
    ring: &Name,
    secret: [u8; 32],
) -> Result<RingAttached, RingRefused> {
    // Is it served here? One look at the ring directory, and no connect at all if not: a ring of
    // another host has no socket in this one's directory.
    match served_here(ring) {
        Ok(true) => {}
        Ok(false) => return Err(RingRefused::NotHere),
        Err(e) => return Err(attach_refused(e)),
    }
    // A socket is there. One connect says whether anybody listens at it: a crashed owner leaves
    // its file behind, and the attach's own retry loop (for an owner that is not accepting yet)
    // would spend two seconds on it before it said the same.
    if !listening(ring).await {
        return Err(RingRefused::NotHere);
    }
    let ingress = host.state().next_ingress.fetch_add(1, Ordering::Relaxed);
    let face = RingFace::attach(FaceId(ingress), ring, &secret)
        .await
        .map_err(attach_refused)?;
    Ok(RingAttached {
        reader: Box::new(HostReader::new(face)),
        ingress,
    })
}

/// Whether a process listens at the ring's control socket: one connect that sends nothing and
/// closes (the owner takes it for a probe and counts no unauthorized attempt). A socket whose
/// backlog is full, or that does not answer the connect within a second, is taken for live.
async fn listening(ring: &Name) -> bool {
    let Ok(path) = control_path(ring) else {
        return true;
    };
    let Some(file) = path.file_name().and_then(|f| f.to_str()).map(str::to_owned) else {
        return true;
    };
    let Ok(Some(dir)) = RingDir::open(false) else {
        return true;
    };
    let socket = dir.socket_path(&file);
    match tokio::time::timeout(
        Duration::from_secs(1),
        tokio::net::UnixStream::connect(&socket),
    )
    .await
    {
        Ok(Ok(_probe)) => true,
        Ok(Err(e)) => !matches!(
            e.kind(),
            std::io::ErrorKind::NotFound | std::io::ErrorKind::ConnectionRefused
        ),
        Err(_) => true,
    }
}
