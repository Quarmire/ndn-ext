//! The ring's carrier: a complete [`Carrier`] over the writer end of a [`RingFace`] (SHAPES-RING
//! §4.1). Every frame of the channel goes through it, to the receivers that attach the ring and,
//! through the host's forwarder reading the ring, to the rest.
//!
//! * **Datagrams** go to the ring's lossy lane. [`try_send_datagram`](Carrier::try_send_datagram)
//!   never waits: it is refused [`Full`](CarrierRefused::Full) while the relay slot's hold is set (no
//!   sink of the route has room, said by the forwarder in a word of its page: a `Latest` message then
//!   stays pending and coalesces exactly as for a link), and
//!   [`TooLarge`](CarrierRefused::TooLarge) over [`datagram_max_for`](Carrier::datagram_max_for): the
//!   ring's frame limit, narrowed to the datagram size every sink of the route takes (the relay
//!   page's `sink_limit`, never under the table's floor of 1,150). A frame published inside a
//!   pass ([`batch_begin`](Carrier::batch_begin) to [`batch_done`](Carrier::batch_done)) is not
//!   announced to the readers until the pass is done, one `write(2)` for the pass; a frame published
//!   outside a pass is announced at once, so that a caller that forgets the pass leaves nothing
//!   unannounced.
//! * **Stream frames** go to the reliable lane and wait for room there (a reader holds the writer;
//!   the ring demotes one that holds it too long), which is the back pressure `Reliable` and `Window`
//!   emitters block on. They are never batched.
//! * **The welcome gate** ([`receiver_added`](Carrier::receiver_added)): see [`crate::gate`].
//! * **`on_ready`** calls the sender's drain from a task of the carrier's, when the relay slot's hold
//!   is not set (at once if it is not now), once.
//!
//! The carrier owns the ring: its writer end, its control socket, its budget and the forwarder's
//! reader face drop with it, and the ring ends with the writer's end-of-stream frame.

use std::collections::HashMap;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError, RwLock, Weak};
use std::time::{Duration, Instant};

use bytes::Bytes;
use ndn_engine::ForwarderEngine;
use ndn_engine::side::SideId;
use ndn_face_shm::{RelayView, RingFace, RingStats, STREAM_FRAME_MAX};
use ndn_foundation_types::Name;
use ndn_heap::{Carrier, CarrierFuture, CarrierRefused};
use ndn_transport::{FaceId, SideClass, SideRefused, Transport};
use tokio_util::sync::CancellationToken;

use crate::gate::{Gate, Words};

/// How long the stream frames of a channel wait for the receiver just judged in to attach or
/// `Keep` (SHAPES-RING §4.3; the heap's `ROUTE_WAIT`, which is not exported).
pub const ROUTE_WAIT: Duration = Duration::from_secs(1);

/// The least a sink's datagram limit counts for: 1,150 octets, what one QUIC datagram carries at
/// the smallest path (the heap's `SINK_LIMIT_FLOOR`, the table's floor). A sink below it refuses
/// its own copy of a larger frame, counted at the forwarder, and the other sinks of the route keep
/// the larger frame.
pub const SINK_LIMIT_FLOOR: usize = 1_150;

/// The most a channel's datagram frame is on a ring (SHAPES-RING §9: `frame_max` at most 9,000).
pub const DATAGRAM_FRAME_MAX: usize = 9_000;

/// How long an ended ring's forwarder face is left to read what the ring still holds and its end of
/// stream before the binding and the face are removed under it.
pub const ENGINE_DRAIN: Duration = Duration::from_secs(1);

/// The least a ring's datagram frame is (a channel frame has a 36-octet header).
const DATAGRAM_FRAME_MIN: usize = 36;

/// How often the carrier looks at its ring's attaches to stamp them for the gate.
const GATE_LOOK: Duration = Duration::from_millis(10);

/// The closures waiting for room, and whether the task that calls them runs.
#[derive(Default)]
struct Ready {
    waiting: Vec<Box<dyn FnOnce() + Send>>,
    running: bool,
}

/// The forwarder's reader face of a ring, bound for the channel's route.
pub(crate) struct EngineRing {
    pub(crate) engine: ForwarderEngine,
    pub(crate) face: FaceId,
    pub(crate) route: SideId,
}

impl EngineRing {
    /// Let go of the ring at the forwarder: the frames still in the ring (the `END` of a closing
    /// channel and the checkpoint that lists it) are the forwarder's to carry to its sinks, and its
    /// reader face leaves by itself when it has read the end of stream. The binding and the face
    /// are removed after that, or after [`ENGINE_DRAIN`] if the reader did not finish.
    pub(crate) fn release(&self) {
        let (engine, face, route) = (self.engine.clone(), self.face, self.route);
        let faces = engine.faces();
        let teardown = move || {
            engine.side().unbind_ring(route).ok();
            engine.remove_face(face);
        };
        match tokio::runtime::Handle::try_current() {
            Ok(runtime) => {
                let present = move || faces.get(face).is_some();
                runtime.spawn(async move {
                    let start = Instant::now();
                    while present() && start.elapsed() < ENGINE_DRAIN {
                        tokio::time::sleep(Duration::from_millis(10)).await;
                    }
                    teardown();
                });
            }
            Err(_) => teardown(),
        }
    }
}

/// What a carrier counted.
#[derive(Default)]
struct Counters {
    unrouted: AtomicU64,
    full: AtomicU64,
    passes: AtomicU64,
}

/// A ring's carrier: one ring's face as the carrier of a channel's frames.
pub struct RingCarrier {
    name: Name,
    /// The channel's id: the route the ring is bound under, or, for a ring an attached app made,
    /// the id the holder issued (0 until the first welcome names it).
    route: AtomicU64,
    frame_max: usize,
    /// The writer end; `None` once the ring ended. Taken out by [`end`](Self::end) and by drop.
    face: RwLock<Option<Arc<RingFace>>>,
    /// The relay slot's words: what the forwarder says. `None` for a ring with no forwarder.
    view: Option<RelayView>,
    engine: Option<EngineRing>,
    /// Depth of the passes open (the heap opens one at a time).
    pass: AtomicUsize,
    /// Datagrams were published in a pass and not announced yet.
    unannounced: AtomicBool,
    gate: Mutex<Gate>,
    ready: Arc<Mutex<Ready>>,
    /// Cancelled when the ring ends: the tasks that wait on it stop.
    ended: CancellationToken,
    counters: Counters,
    this: Weak<RingCarrier>,
}

impl RingCarrier {
    pub(crate) fn new(
        name: Name,
        route: u64,
        frame_max: usize,
        face: RingFace,
        engine: Option<EngineRing>,
    ) -> Arc<RingCarrier> {
        let view = face.relay_view();
        let carrier = Arc::new_cyclic(|this| RingCarrier {
            name,
            route: AtomicU64::new(route),
            frame_max,
            face: RwLock::new(Some(Arc::new(face))),
            view,
            engine,
            pass: AtomicUsize::new(0),
            unannounced: AtomicBool::new(false),
            gate: Mutex::new(Gate::default()),
            ready: Arc::new(Mutex::new(Ready::default())),
            ended: CancellationToken::new(),
            counters: Counters::default(),
            this: this.clone(),
        });
        carrier.watch();
        carrier
    }

    /// Look at the ring's attaches every [`GATE_LOOK`] until it ends, so that the gate knows when
    /// a reader came: a reader that attached before the welcome it is for was queued (the holder
    /// tells author and reader over two links) is the receiver of that welcome, and one that
    /// attached long before is not (`crate::gate`). The first look is now, so that a reader that
    /// attaches before the task's first one is counted. The task holds the carrier only while it
    /// looks.
    fn watch(&self) {
        if let Some(face) = self.face() {
            self.gate().observe(self.words(&face), Instant::now());
        }
        let Ok(runtime) = tokio::runtime::Handle::try_current() else {
            return;
        };
        let (this, ended) = (self.this.clone(), self.ended.clone());
        runtime.spawn(async move {
            loop {
                tokio::select! {
                    () = ended.cancelled() => return,
                    () = tokio::time::sleep(GATE_LOOK) => {}
                }
                let Some(carrier) = this.upgrade() else {
                    return;
                };
                let Some(face) = carrier.face() else {
                    return;
                };
                let words = carrier.words(&face);
                carrier.gate().observe(words, Instant::now());
            }
        });
    }

    fn face(&self) -> Option<Arc<RingFace>> {
        self.face
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// The ring's name.
    pub fn name(&self) -> &Name {
        &self.name
    }

    /// The route id the ring is bound under at the host's forwarder (the channel's id; for a
    /// delegated ring, the id the holder issued, once a welcome has named it).
    pub fn route(&self) -> u64 {
        self.route.load(Ordering::Relaxed)
    }

    /// What the writer end counted (frames published, `write(2)` calls to wake readers, readers
    /// demoted, ...); all zero once the ring ended.
    pub fn stats(&self) -> RingStats {
        self.face().map(|face| face.stats()).unwrap_or_default()
    }

    /// The writer's view of the ring's relay slot, when the host's forwarder reads the ring.
    pub fn relay_view(&self) -> Option<RelayView> {
        self.view.clone()
    }

    /// Audience readers that attached to the ring over its life.
    pub fn attaches(&self) -> u64 {
        self.face().map_or(0, |face| face.attaches())
    }

    /// Readers in place now, the forwarder's included.
    pub fn readers(&self) -> usize {
        self.face().map_or(0, |face| face.readers())
    }

    /// Stream frames the welcome gate let go without a route (no attach and no keep came).
    pub fn unrouted(&self) -> u64 {
        self.counters.unrouted.load(Ordering::Relaxed)
    }

    /// Datagrams refused [`Full`](CarrierRefused::Full) for the relay slot's hold.
    pub fn refused_full(&self) -> u64 {
        self.counters.full.load(Ordering::Relaxed)
    }

    /// Passes ended with at least one datagram announced.
    pub fn passes(&self) -> u64 {
        self.counters.passes.load(Ordering::Relaxed)
    }

    /// The face of the host's forwarder that reads this ring, when the host has one.
    pub fn engine_face(&self) -> Option<FaceId> {
        self.engine.as_ref().map(|engine| engine.face)
    }

    /// Whether the ring ended.
    pub fn is_ended(&self) -> bool {
        self.ended.is_cancelled()
    }

    /// End the ring now: the writer end drops (its readers read what the ring still holds and then
    /// the end-of-stream frame, the control socket is removed, the capacity is given back once
    /// whatever still holds the writer end lets go), and the carrier refuses everything
    /// [`Closed`](CarrierRefused::Closed) from here on. Returns whether it was live.
    ///
    /// The forwarder's reader face is **not** unbound at once: the frames still in the ring (the
    /// `END` of a closing channel and the checkpoint that lists it) are the forwarder's to carry
    /// to its sinks, and it leaves the face by itself when it has read the end of stream. The
    /// binding and the face are removed here only after that, or after [`ENGINE_DRAIN`] if the
    /// reader did not finish.
    pub fn end(&self) -> bool {
        let face = self
            .face
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        let was_live = face.is_some();
        drop(face);
        self.ended.cancel();
        if let Some(engine) = &self.engine
            && was_live
        {
            engine.release();
        }
        self.ready
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .waiting
            .clear();
        was_live
    }

    /// The words the gate reads.
    fn words(&self, face: &RingFace) -> Words {
        Words {
            attaches: face.attaches(),
            epoch: self.view.as_ref().map_or(0, RelayView::epoch),
            keeps: self.view.as_ref().map_or(0, RelayView::keeps),
        }
    }

    fn gate(&self) -> std::sync::MutexGuard<'_, Gate> {
        self.gate.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Whether a stream frame may be written: the welcome gate. Waits at most [`ROUTE_WAIT`] for the
    /// receiver just judged in.
    async fn route_up(&self, face: &RingFace) -> bool {
        if self.gate().open(self.words(face), Instant::now()) {
            return true;
        }
        if self.gate().dropping() {
            return false;
        }
        let deadline = Instant::now() + ROUTE_WAIT;
        let mut pause = Duration::from_millis(1);
        while Instant::now() < deadline {
            // The words are in shared memory: nothing tells the writer that one moved, so it looks.
            tokio::time::sleep(pause).await;
            if self.gate().open(self.words(face), Instant::now()) {
                return true;
            }
            pause = (pause * 2).min(Duration::from_millis(10));
        }
        let mut gate = self.gate();
        if gate.open(self.words(face), Instant::now()) {
            return true;
        }
        // The receiver did not come. The receivers that are in are owed their frames, as those of
        // a link that has routes are: an audience reader on the ring, or a route that the relay
        // slot's forwarder holds (`Keep`s within this epoch). Only with neither, the frame and the
        // ones after it are dropped until an attach or a keep (no route, no send).
        let audience = face.readers().saturating_sub(usize::from(
            self.view.as_ref().is_some_and(RelayView::attached),
        ));
        let routed = self.view.as_ref().is_some_and(|view| view.keeps() > 0);
        if audience > 0 || routed {
            gate.stop_waiting();
            true
        } else {
            gate.give_up();
            false
        }
    }

    /// The datagram size the ring takes now: its frame limit, narrowed to what every sink of the
    /// route takes where the forwarder said so, never under the table's floor.
    fn datagram_limit(&self) -> usize {
        let sink = self.view.as_ref().map_or(0, RelayView::sink_limit);
        if sink == 0 {
            return self.frame_max;
        }
        sink.clamp(SINK_LIMIT_FLOOR.min(self.frame_max), self.frame_max)
    }
}

/// What a refusal of the ring is to the sender.
fn refused(error: SideRefused, max: usize) -> CarrierRefused {
    match error {
        SideRefused::Full => CarrierRefused::Full,
        SideRefused::TooLarge { max, .. } => CarrierRefused::TooLarge { max },
        SideRefused::Closed | SideRefused::NotCarried | SideRefused::Unsupported => {
            CarrierRefused::Closed
        }
        SideRefused::Malformed | SideRefused::PeerLacksChannels | SideRefused::Io(_) => {
            CarrierRefused::TooLarge { max }
        }
    }
}

impl Carrier for RingCarrier {
    fn datagram_max(&self) -> usize {
        self.datagram_limit()
    }

    /// A ring is one channel's: its limit is that channel's.
    fn datagram_max_for(&self, _channel: u64) -> usize {
        self.datagram_limit()
    }

    fn has_stream(&self) -> bool {
        true
    }

    fn stream_frame_max(&self) -> usize {
        STREAM_FRAME_MAX
    }

    fn try_send_datagram(&self, frame: Bytes) -> Result<(), CarrierRefused> {
        let Some(face) = self.face() else {
            return Err(CarrierRefused::Closed);
        };
        let max = self.datagram_limit();
        if frame.len() > max {
            return Err(CarrierRefused::TooLarge { max });
        }
        // Only the relay slot's word counts: no sink of the route has room.
        if self.view.as_ref().is_some_and(RelayView::datagram_held) {
            self.counters.full.fetch_add(1, Ordering::Relaxed);
            return Err(CarrierRefused::Full);
        }
        if self.pass.load(Ordering::Acquire) > 0 {
            face.forward_side_deferred(frame)
                .map_err(|e| refused(e, max))?;
            self.unannounced.store(true, Ordering::Release);
            Ok(())
        } else {
            // Outside a pass the publish announces itself, and what a pass left unannounced.
            face.forward_side(frame, SideClass::Datagram)
                .map_err(|e| refused(e, max))?;
            self.unannounced.store(false, Ordering::Release);
            Ok(())
        }
    }

    fn send_stream(&self, frame: Bytes) -> CarrierFuture<'_, Result<(), CarrierRefused>> {
        Box::pin(async move {
            let Some(face) = self.face() else {
                return Err(CarrierRefused::Closed);
            };
            let write = async {
                if !self.route_up(&face).await {
                    // No receiver came: nothing is written, and the sender is told nothing went
                    // wrong, as a datagram a link dropped is no error.
                    self.counters.unrouted.fetch_add(1, Ordering::Relaxed);
                    return Ok(());
                }
                face.send_side(frame, SideClass::Stream)
                    .await
                    .map_err(|e| refused(e, STREAM_FRAME_MAX))
            };
            tokio::select! {
                result = write => result,
                () = self.ended.cancelled() => Err(CarrierRefused::Closed),
            }
        })
    }

    /// One task serves every drain that waits: it waits for the relay slot's hold to clear (at once
    /// if it is not set), then calls them all, and ends when none waits. A drain that panics costs
    /// that drain, not the lane.
    fn on_ready(&self, drain: Box<dyn FnOnce() + Send>) {
        {
            let mut ready = self.ready.lock().unwrap_or_else(PoisonError::into_inner);
            ready.waiting.push(drain);
            if ready.running {
                return;
            }
            ready.running = true;
        }
        let (state, ended, this) = (
            Arc::clone(&self.ready),
            self.ended.clone(),
            self.this.clone(),
        );
        tokio::spawn(async move {
            loop {
                let Some(face) = this.upgrade().and_then(|carrier| carrier.face()) else {
                    break;
                };
                tokio::select! {
                    () = face.datagram_room() => {}
                    () = ended.cancelled() => break,
                }
                drop(face);
                let batch = std::mem::take(
                    &mut state.lock().unwrap_or_else(PoisonError::into_inner).waiting,
                );
                for drain in batch {
                    if catch_unwind(AssertUnwindSafe(drain)).is_err() {
                        tracing::error!("a drain asked of the ring carrier panicked");
                    }
                }
                let mut ready = state.lock().unwrap_or_else(PoisonError::into_inner);
                if ready.waiting.is_empty() {
                    ready.running = false;
                    return;
                }
            }
            let mut ready = state.lock().unwrap_or_else(PoisonError::into_inner);
            ready.waiting.clear();
            ready.running = false;
        });
    }

    fn receiver_added(&self, channel: u64) {
        // A ring an attached app made knows its channel from here: the holder issued the id.
        self.route.store(channel, Ordering::Relaxed);
        if let Some(face) = self.face() {
            let now = self.words(&face);
            self.gate().receiver_added(now, Instant::now());
        }
    }

    fn batch_begin(&self) {
        self.pass.fetch_add(1, Ordering::AcqRel);
    }

    fn batch_done(&self) {
        let left = self
            .pass
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |depth| {
                Some(depth.saturating_sub(1))
            })
            .map_or(0, |before| before.saturating_sub(1));
        if left == 0
            && self.unannounced.swap(false, Ordering::AcqRel)
            && let Some(face) = self.face()
        {
            face.flush();
            self.counters.passes.fetch_add(1, Ordering::Relaxed);
        }
    }
}

impl Drop for RingCarrier {
    fn drop(&mut self) {
        self.end();
    }
}

/// The rings a host serves, by name: weak, so that the node's carrier owns its ring and a ring
/// whose channel ended is gone.
#[derive(Default)]
pub(crate) struct Rings {
    rings: Mutex<HashMap<Name, Weak<RingCarrier>>>,
}

impl Rings {
    pub(crate) fn add(&self, carrier: &Arc<RingCarrier>) {
        let mut rings = self.rings.lock().unwrap_or_else(PoisonError::into_inner);
        rings.retain(|_, ring| ring.strong_count() > 0);
        rings.insert(carrier.name().clone(), Arc::downgrade(carrier));
    }

    pub(crate) fn get(&self, name: &Name) -> Option<Arc<RingCarrier>> {
        let mut rings = self.rings.lock().unwrap_or_else(PoisonError::into_inner);
        match rings.get(name).map(Weak::upgrade) {
            Some(Some(ring)) if !ring.is_ended() => Some(ring),
            Some(_) => {
                rings.remove(name);
                None
            }
            None => None,
        }
    }

    pub(crate) fn all(&self) -> Vec<Arc<RingCarrier>> {
        let mut rings = self.rings.lock().unwrap_or_else(PoisonError::into_inner);
        rings.retain(|_, ring| ring.strong_count() > 0);
        rings.values().filter_map(Weak::upgrade).collect()
    }
}

/// The frame limit a ring is made for: what the heap asks for, between a channel frame's header
/// and the most a channel's datagram is.
pub(crate) fn frame_limit(asked: usize) -> usize {
    asked.clamp(DATAGRAM_FRAME_MIN, DATAGRAM_FRAME_MAX)
}
