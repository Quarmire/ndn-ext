//! The seams of R9 (SHAPES-RING §6; `CarrierHost`'s `offer_delegated`, `attach_relay`,
//! `offer_relay_ring` and `bar_route`): the host of an **attached app** makes the ring of a channel
//! the app writes, and the host of the **holder** binds it at its forwarder, makes the relay rings of
//! the remote senders its local readers read, and bars a face for evidence.
//!
//! ```text
//!  app A's host                                   holder H's host (EngineBinding)
//!  offer_delegated ── ring pair (D, S) ──┐
//!   (no engine; relay slot free)         ├─ attach_relay(secret, relay_secret, route = id)
//!                                        │     the forwarder's relay reader, bound for `id`
//!  remote sender R ── link ── H's forwarder ── install_pinned(route, source, writer) ── relay ring
//!                                              offer_relay_ring: the writer is a face of H's engine
//! ```
//!
//! * **`offer_delegated`** (the app's host): the ring pair named by the app, an audience secret and
//!   a relay secret of its own making, the control socket; **no engine** is bound whatever the host
//!   has, and the relay slot is left for the holder. The carrier's drop ends both lanes and closes
//!   the ring, as for any ring. It is not subject to `local_only` or to a host having a forwarder:
//!   the app holds no connection to one, and the holder's host reads the ring.
//! * **`attach_relay`** (the holder's host): the one place a ring this host did not make is bound at
//!   its engine. It proves both secrets to the owner over the control socket (the audience
//!   capability, then the relay's), adds the reader's face and binds it for the channel's id with
//!   the node's own face as registrant (`bind_ring`): the session Data the holder answers with,
//!   labelled with the id, installs a route sourced at the ring. Dropping the returned guard
//!   unbinds, after the forwarder has read what the ring still holds (the `END` of a closing
//!   channel and the checkpoint that lists it), as `ring-detach` does.
//! * **`offer_relay_ring`** (the holder's host): a ring pair whose writer is a face of the host's
//!   forwarder, a **pinned** sink (`install_pinned`) of the route a remote sender's session
//!   installed: datagram frames fan into `D` and stream frames, through the source lane's wait for
//!   room, into `S`. Its relay slot is reserved and never given out, so a relay ring has the same 31
//!   audience places as every ring; its writer holds a reader for 1 s at most
//!   (`RingTiming::relay_writer`), under the origin ring's 2 s. Dropping the guard removes the
//!   face and with it the pinned sink and the ring.
//! * **`bar_route`**: the face the frames of the channel arrive over (the route's source: the link
//!   for a frame from a remote sender, the ring's reader face for a frame an attached app wrote) is
//!   barred as `side/quarantine` bars one, with the engine's own call.
//!
//! Descriptors (`FDS_PER_RING_*`): a delegated ring costs the writer's end and the relay reader's
//! place on it (the reader's own three are the holder's process's); `attach_relay` the reader's
//! three; a relay ring the writer's end. Each is refused at `used + cost + 64 > RLIMIT_NOFILE`.

use std::sync::Arc;
use std::time::Duration;

use ndn_engine::ForwarderEngine;
use ndn_engine::side::SideId;
use ndn_face_shm::{
    FDS_PER_RING_PLACE, FDS_PER_RING_READER, FDS_PER_RING_WRITER, RingConfig, RingFace, RingTiming,
};
use ndn_foundation_types::Name;
use ndn_heap::{DelegatedOffered, RelayBound, RelayRingOffered, RingRefused};
use ndn_transport::FaceId;
use tokio_util::sync::CancellationToken;
use zeroize::Zeroizing;

use crate::carrier::{EngineRing, RingCarrier, frame_limit};
use crate::host::RingHost;
use crate::linux::{
    RETRY_PAUSE, attach_refused, binding_refused, check_descriptors, ensure_open, offer_refused,
    random, reachable, with_one_retry,
};

/// How long the holder's host waits for the ring's owner to take the relay attach: the ring-attach
/// bound of SHAPES-RING §9 (the holder's own wait is the same).
pub const RING_ATTACH_BOUND: Duration = Duration::from_secs(1);

/// The forwarder the holder's host binds rings at, or why it has none.
fn forwarder<'h>(
    host: &'h RingHost,
    what: &str,
) -> Result<&'h crate::config::EngineBinding, RingRefused> {
    host.binding().ok_or_else(|| {
        RingRefused::Unavailable(format!(
            "no forwarder of this host can {what}: build the RingHost with an EngineBinding (the \
             engine that carries the holder's links); a host with none cannot be the holder's"
        ))
    })
}

/// Make the ring pair of a channel an attached app writes: see the [module](self).
pub(crate) async fn offer_delegated(
    host: &RingHost,
    ring: &Name,
    frame_max: usize,
) -> Result<DelegatedOffered, RingRefused> {
    ensure_open(host)?;
    // The writer's end and the place the holder's relay reader takes on it: that reader's own
    // three descriptors are the holder's process's.
    check_descriptors(host, (FDS_PER_RING_WRITER + FDS_PER_RING_PLACE) as u64)?;
    let frame_max = frame_limit(frame_max);
    let secret = random()?;
    let relay_secret = random()?;
    let config = RingConfig {
        timing: host.config().timing,
        budget: Arc::clone(&host.state().budget),
        relay_secret: Some(*relay_secret),
    };
    // No engine: the writer end is never a face of any forwarder, and the relay slot is the
    // holder's to take.
    let writer = RingFace::offer_with(FaceId::INVALID, ring, &secret, frame_max, &config)
        .await
        .map_err(offer_refused)?;
    let carrier = RingCarrier::new(ring.clone(), 0, frame_max, writer, None);
    host.state().rings.add(&carrier);
    Ok(DelegatedOffered {
        secret: *secret,
        relay_secret: *relay_secret,
        carrier,
    })
}

/// A ring bound at the holder's forwarder as an attached app's: dropped, it is let go as the
/// forwarder's own end of a ring is when the ring ends.
struct Bound(EngineRing);

impl Drop for Bound {
    fn drop(&mut self) {
        self.0.release();
    }
}

/// Bind the ring `ring` an attached app made at this host's forwarder: see the [module](self).
pub(crate) async fn attach_relay(
    host: &RingHost,
    ring: &Name,
    secret: [u8; 32],
    relay_secret: [u8; 32],
    route: u64,
) -> Result<RelayBound, RingRefused> {
    let (secret, relay_secret) = (Zeroizing::new(secret), Zeroizing::new(relay_secret));
    ensure_open(host)?;
    let binding = forwarder(host, "bind the relay of a ring an attached app made")?;
    check_descriptors(host, FDS_PER_RING_READER as u64)?;
    // A binding the table would refuse is refused before the owner's relay slot is taken.
    let name_tlv = ring.encode_to_tlv();
    binding
        .engine
        .side()
        .can_bind_ring(SideId(route), binding.registrant, &name_tlv)
        .map_err(binding_refused)?;
    let face = binding.engine.faces().alloc_id();
    let attach = async {
        reachable(host, ring).await?;
        with_one_retry(RETRY_PAUSE, || {
            RingFace::attach_relay(face, ring, &secret[..], &relay_secret[..])
        })
        .await
        .map_err(attach_refused)
    };
    // An owner that answers nothing is not serving (the holder does not wait for it past the bound).
    let reader = tokio::time::timeout(RING_ATTACH_BOUND, attach)
        .await
        .unwrap_or(Err(RingRefused::NotHere))?;
    binding.engine.add_face(reader, CancellationToken::new());
    if let Err(refusal) =
        binding
            .engine
            .side()
            .bind_ring(SideId(route), binding.registrant, face, &name_tlv, None)
    {
        binding.engine.remove_face(face);
        return Err(binding_refused(refusal));
    }
    Ok(RelayBound::new(Bound(EngineRing {
        engine: binding.engine.clone(),
        face,
        route: SideId(route),
    })))
}

/// A relay ring's writer face at the holder's forwarder, removed with the ring.
struct RelayRing {
    engine: ForwarderEngine,
    face: FaceId,
}

impl Drop for RelayRing {
    /// The face leaves the engine (its sinks and the pinned route with it) and the ring's writer
    /// end drops: its readers read the end of stream.
    fn drop(&mut self) {
        self.engine.remove_face(self.face);
    }
}

/// Make a relay ring for the channel `route` of a remote sender: see the [module](self).
pub(crate) async fn offer_relay_ring(
    host: &RingHost,
    ring: &Name,
    route: u64,
    frame_max: usize,
) -> Result<RelayRingOffered, RingRefused> {
    ensure_open(host)?;
    let binding = forwarder(host, "make a relay ring for a remote sender")?;
    check_descriptors(host, FDS_PER_RING_WRITER as u64)?;
    let engine = &binding.engine;
    // The session's Data passed the forwarder before the holder asked for the ring: its route is
    // there, and its source is the face the channel's frames arrive over.
    let source = engine
        .side()
        .list()
        .into_iter()
        .find(|info| info.id == route)
        .map(|info| info.source)
        .ok_or_else(|| {
            RingRefused::Unavailable(format!(
                "this host's forwarder has no route for channel {route:016x}, so there is nothing \
                 to fan into a relay ring: the session of the channel has to be installed (its \
                 Data has passed the forwarder) before the ring is made"
            ))
        })?;
    let frame_max = frame_limit(frame_max);
    let secret = random()?;
    // The relay slot is reserved and its secret never given out: the ring has the 31 audience
    // places every ring has, and no process can take the forwarder's place on it.
    let reserved = random()?;
    let timing = host.config().timing;
    let config = RingConfig {
        timing: RingTiming {
            hold_max: timing.hold_max.min(RingTiming::relay_writer().hold_max),
            ..timing
        },
        budget: Arc::clone(&host.state().budget),
        relay_secret: Some(*reserved),
    };
    let face = engine.faces().alloc_id();
    let writer = RingFace::offer_with(face, ring, &secret, frame_max, &config)
        .await
        .map_err(offer_refused)?;
    engine.add_face(writer, CancellationToken::new());
    if let Err(refusal) = engine.side().install_pinned(SideId(route), source, face) {
        engine.remove_face(face);
        return Err(RingRefused::Unavailable(format!(
            "this host's forwarder refused the relay ring's route: {refusal}"
        )));
    }
    Ok(RelayRingOffered::new(
        *secret,
        RelayRing {
            engine: engine.clone(),
            face,
        },
    ))
}

/// Bar the face the frames of the channel `route` arrive over: see the [module](self).
pub(crate) async fn bar_route(host: &RingHost, route: u64) -> Result<(), RingRefused> {
    let binding = forwarder(host, "bar the face a forged frame came over")?;
    let engine = &binding.engine;
    let side = engine.side();
    let source = side
        .list()
        .into_iter()
        .find(|info| info.id == route)
        .map(|info| info.source)
        .filter(|face| engine.faces().get(*face).is_some())
        .ok_or(RingRefused::NotHere)?;
    let length = side.bar(source, side.now());
    tracing::warn!(
        channel = format_args!("{route:016x}"),
        face = source.0,
        bar_s = length.as_secs(),
        "a reader showed that a frame of this channel was forged: the face its frames arrive over \
         is barred from carrying channel frames"
    );
    Ok(())
}
