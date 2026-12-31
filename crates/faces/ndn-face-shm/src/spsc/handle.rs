//! App-side SPSC shared-memory handle, channel lanes, and standalone zero-copy shared buffers.

use super::*;

/// A handle to one end of the single-producer/single-consumer shared-memory
/// ring, tied to the mapped shared-memory region and its ring capacity.
pub struct SpscHandle {
    pub(super) shm: ShmRegion,
    pub(super) capacity: u32,
    pub(super) slot_size: u32,
    pub(super) a2e_off: usize,
    pub(super) e2a_off: usize,
    e2a_rx: tokio::io::unix::AsyncFd<std::os::unix::io::OwnedFd>,
    a2e_tx: std::os::unix::io::OwnedFd,
    /// This end's room pipe, awaited when the a2e ring is full ([`await_room`]); only the
    /// engine holds its write end, so its EOF is the engine's death.
    a2e_room_rx: RoomPipe,
    /// The engine's room pipe, written when this end finds the e2a ring empty while the engine
    /// waits for room in it ([`signal_room`]).
    e2a_room_tx: OwnedFd,
    cancel: tokio_util::sync::CancellationToken,
    /// Set when the engine side wrote a cursor out of range: the handle reads nothing
    /// more (see [`RingCorrupt`]).
    corrupt: std::sync::OnceLock<String>,
    /// Held for the length of one push into the a2e ring. The ring has one producer in law,
    /// but the connection's sender (`send_bytes`, `send_with`, `send_batch`) and the node's
    /// channel hub (`try_send_datagram`, which rides this ring) push on this handle from
    /// their own tasks, so a push is exclusive. A push copies at most one slot under it and
    /// never waits.
    tx: std::sync::Mutex<()>,
    /// The app's end of the face's channel lanes, if the engine made the face with them.
    pub(super) lanes: Option<Box<HandleLanes>>,
}

/// The app's end of a face's channel lanes ([`ChannelLanes`] is the engine's).
pub(super) struct HandleLanes {
    /// The stream lane: stream frames each way.
    pub(super) stream: SpscHandle,
    /// The datagram lane: datagram frames toward the app (the app's own ride the NDN ring).
    pub(super) datagram: SpscHandle,
    /// Why the stream lane was given up: a record that is none, which a stream cannot skip.
    failed: std::sync::OnceLock<String>,
    /// Datagram records that were none, dropped.
    malformed: AtomicU64,
}

impl SpscHandle {
    pub fn connect(name: &str) -> Result<Self, ShmError> {
        let shm_name_str = posix_shm_name(name);
        let cname = CString::new(shm_name_str.as_str()).map_err(|_| ShmError::InvalidName)?;

        let (capacity, slot_size) = unsafe {
            let fd = libc::shm_open(cname.as_ptr(), libc::O_RDONLY, 0);
            if fd == -1 {
                return Err(ShmError::Io(std::io::Error::last_os_error()));
            }
            let p = libc::mmap(
                std::ptr::null_mut(),
                HEADER_SIZE,
                libc::PROT_READ,
                libc::MAP_SHARED,
                fd,
                0,
            );
            libc::close(fd);
            if p == libc::MAP_FAILED {
                return Err(ShmError::Io(std::io::Error::last_os_error()));
            }
            let base = p as *const u8;
            let magic = (base as *const u64).read_unaligned();
            if let Err(e) = check_magic(magic) {
                libc::munmap(p, HEADER_SIZE);
                return Err(e);
            }
            let cap = (base.add(8) as *const u32).read_unaligned();
            let slen = (base.add(12) as *const u32).read_unaligned();
            libc::munmap(p, HEADER_SIZE);
            (cap, slen)
        };

        // Reject a bogus geometry (esp. capacity==0 → `% capacity` SIGFPE) before
        // it's used to size the mapping or index any ring.
        validate_geometry(capacity, slot_size)?;
        let size = shm_total_size(capacity, slot_size);
        let shm = ShmRegion::open(&shm_name_str, size)?;
        unsafe { shm.read_header()? };

        let a2e_off = a2e_ring_offset();
        let e2a_off = e2a_ring_offset(capacity, slot_size);

        let [a2e_path, e2a_path, a2e_room_path, e2a_room_path] = fifo_paths(name);
        let a2e_tx = open_fifo_rdwr(&a2e_path)?;
        let e2a_rx = async_fd(open_fifo_rdwr(&e2a_path)?, READ_WRITE)?;
        let a2e_room_rx = RoomPipe::new(open_fifo_rdwr(&a2e_room_path)?)?;
        let e2a_room_tx = open_fifo_rdwr(&e2a_room_path)?;

        Ok(SpscHandle {
            shm,
            capacity,
            slot_size,
            a2e_off,
            e2a_off,
            e2a_rx,
            a2e_tx,
            a2e_room_rx,
            e2a_room_tx,
            cancel: tokio_util::sync::CancellationToken::new(),
            corrupt: std::sync::OnceLock::new(),
            tx: std::sync::Mutex::new(()),
            lanes: None,
        })
    }

    /// Rebuild a handle from the [`RING_FDS`] descriptors received via [`recv_fds`], in the
    /// order produced by [`SpscFace::create_anon_with`]:
    /// **`[region, a2e_write, e2a_read, a2e_room_read, e2a_room_write]`**. The region's
    /// capacity/slot size are read from its header after mapping (the fds are the only handle —
    /// no name).
    pub fn from_fds(fds: [OwnedFd; RING_FDS]) -> Result<Self, ShmError> {
        let [
            region_fd,
            a2e_write,
            e2a_read,
            a2e_room_read,
            e2a_room_write,
        ] = fds;

        // Read the header from the fd to learn the geometry, then map the full
        // region. (O_NONBLOCK on the pipe ends rides the open-file-description
        // across SCM_RIGHTS, so the received fds are already non-blocking.)
        // The region is the peer's to hand over, so it must be one the peer cannot shrink
        // under this mapping (Linux: sealed memfd).
        check_peer_seals(region_fd.as_raw_fd(), true)?;
        fstat_at_least(region_fd.as_raw_fd(), HEADER_SIZE)?;
        let (capacity, slot_size) = unsafe {
            let p = libc::mmap(
                std::ptr::null_mut(),
                HEADER_SIZE,
                libc::PROT_READ,
                libc::MAP_SHARED,
                region_fd.as_raw_fd(),
                0,
            );
            if p == libc::MAP_FAILED {
                return Err(ShmError::Io(std::io::Error::last_os_error()));
            }
            let base = p as *const u8;
            let magic = (base as *const u64).read_unaligned();
            if let Err(e) = check_magic(magic) {
                libc::munmap(p, HEADER_SIZE);
                return Err(e);
            }
            let cap = (base.add(8) as *const u32).read_unaligned();
            let slen = (base.add(12) as *const u32).read_unaligned();
            libc::munmap(p, HEADER_SIZE);
            (cap, slen)
        };

        // Defensive bound: even though the region is handed by a trusted (token-
        // gated) peer, refuse an absurd or degenerate geometry — a zero capacity
        // would SIGFPE on the first `% capacity`, an oversized one would mmap
        // gigabytes — rather than trust the header.
        validate_geometry(capacity, slot_size)?;
        let size = shm_total_size(capacity, slot_size);
        let shm = ShmRegion::from_fd_sealed(region_fd.as_raw_fd(), size, true)?;
        // region_fd may now be dropped — the mapping persists. The pipe fds are
        // retained (they carry the wakeups).
        drop(region_fd);

        let a2e_off = a2e_ring_offset();
        let e2a_off = e2a_ring_offset(capacity, slot_size);
        let e2a_rx = async_fd(e2a_read, READ_WRITE)?;
        let a2e_room_rx = RoomPipe::new(a2e_room_read)?;

        Ok(SpscHandle {
            shm,
            capacity,
            slot_size,
            a2e_off,
            e2a_off,
            e2a_rx,
            a2e_tx: a2e_write,
            a2e_room_rx,
            e2a_room_tx: e2a_room_write,
            cancel: tokio_util::sync::CancellationToken::new(),
            corrupt: std::sync::OnceLock::new(),
            tx: std::sync::Mutex::new(()),
            lanes: None,
        })
    }

    /// End this handle's waits and reads when `cancel` fires (the connection to the
    /// forwarder ended): on the NDN rings and on the channel lanes alike.
    pub fn set_cancel(&mut self, cancel: tokio_util::sync::CancellationToken) {
        if let Some(lanes) = self.lanes.as_deref_mut() {
            lanes.stream.cancel = cancel.clone();
            lanes.datagram.cancel = cancel.clone();
        }
        self.cancel = cancel;
    }

    fn try_push_a2e(&self, data: &[u8], flags: u8) -> bool {
        let _push = self.tx.lock().unwrap_or_else(|e| e.into_inner());
        unsafe {
            ring_push(
                self.shm.as_ptr(),
                self.a2e_off,
                OFF_A2E_TAIL,
                OFF_A2E_HEAD,
                self.capacity,
                self.slot_size,
                data,
                flags,
            )
        }
    }

    /// The e2a ring's next record and its user flags; `None` when empty (which answers an
    /// engine waiting for room, [`signal_room`]) or once the ring was found corrupt.
    fn try_pop_e2a(&self) -> Option<(Bytes, u8)> {
        if self.corrupt.get().is_some() {
            return None;
        }
        match unsafe {
            ring_pop(
                self.shm.as_ptr(),
                self.e2a_off,
                OFF_E2A_TAIL,
                OFF_E2A_HEAD,
                self.capacity,
                self.slot_size,
            )
        } {
            Ok(rec) => {
                self.e2a_room(rec.is_some());
                rec
            }
            Err(c) => {
                self.close_corrupt(c);
                None
            }
        }
    }

    /// Answer an engine that may wait for room in the e2a ring: after a pop that `found` a
    /// record ([`room_hint`]), or that found the ring empty ([`signal_room`]).
    fn e2a_room(&self, found: bool) {
        // SAFETY: the word is inside the header every region has.
        let word = unsafe { word_at(self.shm.as_ptr(), OFF_E2A_ROOM_WAIT) };
        if found {
            room_hint(word, &self.e2a_room_tx);
        } else {
            signal_room(word, &self.e2a_room_tx);
        }
    }

    /// Wait for a free slot in the a2e ring ([`await_room`]): until the engine reads, the
    /// caller drops the wait, the handle is cancelled (`Closed`), or the engine's process ends
    /// ([`ShmError::PeerGone`]). No timing rule: a deadline is the caller's.
    async fn wait_room_a2e(&self) -> Result<(), ShmError> {
        // SAFETY: the word is inside the header every region has.
        let word = unsafe { word_at(self.shm.as_ptr(), OFF_A2E_ROOM_WAIT) };
        tokio::select! {
            end = await_room(word, &self.a2e_room_rx, || self.a2e_has_space()) => match end {
                Ok(()) => Ok(()),
                Err(RoomEnd::PeerGone) => {
                    self.close_with(ShmError::PeerGone.to_string());
                    Err(ShmError::PeerGone)
                }
                Err(RoomEnd::Io(e)) => Err(ShmError::Io(e)),
            },
            _ = self.cancel.cancelled() => Err(ShmError::Closed),
        }
    }

    /// The other side wrote a cursor no correct peer writes: read nothing more, say why.
    fn close_corrupt(&self, c: RingCorrupt) {
        self.close_with(c.to_string());
    }

    /// Read and send nothing more on the side frames, for `reason`, kept and logged once.
    fn close_with(&self, reason: String) {
        if self.corrupt.set(reason.clone()).is_ok() {
            tracing::error!("shm handle closed: {reason}");
        }
    }

    /// Why the handle stopped, if it did: the ring was corrupted, or the engine's process ended
    /// while this end waited for room. `None` while sound.
    pub fn closed_reason(&self) -> Option<&str> {
        self.corrupt.get().map(String::as_str)
    }

    fn try_push_batch_a2e(&self, pkts: &[&[u8]]) -> usize {
        let _push = self.tx.lock().unwrap_or_else(|e| e.into_inner());
        unsafe {
            ring_push_batch(
                self.shm.as_ptr(),
                self.a2e_off,
                OFF_A2E_TAIL,
                OFF_A2E_HEAD,
                self.capacity,
                self.slot_size,
                pkts,
            )
        }
    }

    /// Pushes as much as fits under one tail advance, and waits for room for the rest (as
    /// [`send_bytes`](Self::send_bytes)).
    pub async fn send_batch(&self, pkts: &[Bytes]) -> Result<(), ShmError> {
        if self.cancel.is_cancelled() {
            return Err(ShmError::Closed);
        }
        if pkts.is_empty() {
            return Ok(());
        }
        for pkt in pkts {
            if pkt.len() > self.slot_size as usize {
                return Err(ShmError::PacketTooLarge);
            }
        }
        let views: Vec<&[u8]> = pkts.iter().map(|p| p.as_ref()).collect();
        let mut start = 0usize;
        while start < views.len() {
            let pushed = self.try_push_batch_a2e(&views[start..]);
            if pushed == 0 {
                self.wait_room_a2e().await?;
                continue;
            }
            start += pushed;
            // Wake after each partial push so a batch larger than the ring
            // cannot deadlock.
            self.wake_a2e();
        }
        Ok(())
    }

    /// Send one packet, **waiting for room** for as long as the engine does not read: until it
    /// reads, the caller drops the send (cancel-safe: nothing is written), the handle is
    /// cancelled ([`ShmError::Closed`]) or the engine's process ends ([`ShmError::PeerGone`]).
    /// There is no timing rule; a caller with a deadline drops the send at it.
    pub async fn send_bytes(&self, pkt: Bytes) -> Result<(), ShmError> {
        self.send_flagged(&pkt, 0).await
    }

    /// Send one record with the user's `flags` (the top 8 bits of the slot's length word),
    /// waiting for room as [`send_bytes`](Self::send_bytes).
    pub async fn send_flagged(&self, record: &[u8], flags: u8) -> Result<(), ShmError> {
        loop {
            if self.try_send_flagged(record, flags)? {
                return Ok(());
            }
            self.wait_room_a2e().await?;
        }
    }

    /// [`send_flagged`](Self::send_flagged) without waiting: `Ok(false)` when the ring is full.
    pub fn try_send_flagged(&self, record: &[u8], flags: u8) -> Result<bool, ShmError> {
        if self.cancel.is_cancelled() {
            return Err(ShmError::Closed);
        }
        if record.len() > self.slot_size as usize {
            return Err(ShmError::PacketTooLarge);
        }
        if self.try_push_a2e(record, flags) {
            self.wake_a2e();
            return Ok(true);
        }
        Ok(false)
    }

    /// Returns `None` when closed. The record's user flags are dropped: use
    /// [`recv_flagged`](Self::recv_flagged) to see them.
    pub async fn recv_bytes(&self) -> Option<Bytes> {
        self.recv_flagged().await.map(|(pkt, _)| pkt)
    }

    /// The next record of the e2a ring with its user flags, waiting for one (spin, then park);
    /// `None` when the engine's process ended, the handle was cancelled or the ring corrupted.
    pub async fn recv_flagged(&self) -> Option<(Bytes, u8)> {
        if self.cancel.is_cancelled() {
            return None;
        }
        let parked =
            unsafe { AtomicU32::from_ptr(self.shm.as_ptr().add(OFF_E2A_PARKED) as *mut u32) };
        loop {
            if let Some(rec) = self.try_pop_e2a() {
                return Some(rec);
            }
            if self.corrupt.get().is_some() {
                return None;
            }
            for _ in 0..SPIN_ITERS {
                std::hint::spin_loop();
                if let Some(rec) = self.try_pop_e2a() {
                    return Some(rec);
                }
            }
            parked.store(1, Ordering::SeqCst);
            if let Some(rec) = self.try_pop_e2a() {
                parked.store(0, Ordering::Relaxed);
                return Some(rec);
            }

            tokio::select! {
                result = pipe_await(&self.e2a_rx) => {
                    parked.store(0, Ordering::Relaxed);
                    if result.is_err() { return None; }
                }
                _ = self.cancel.cancelled() => {
                    parked.store(0, Ordering::Relaxed);
                    return None;
                }
            }
        }
    }

    /// [`recv_flagged`](Self::recv_flagged) without waiting: `None` when the ring is empty.
    pub fn try_recv_flagged(&self) -> Option<(Bytes, u8)> {
        self.try_pop_e2a()
    }

    fn try_peek_consume_e2a<R, F: FnOnce(&[u8]) -> R>(&self, f: &mut Option<F>) -> Option<R> {
        if self.corrupt.get().is_some() {
            return None;
        }
        match unsafe {
            ring_peek_consume(
                self.shm.as_ptr(),
                self.e2a_off,
                OFF_E2A_TAIL,
                OFF_E2A_HEAD,
                self.capacity,
                self.slot_size,
                false,
                f,
            )
        } {
            Ok(out) => {
                self.e2a_room(out.is_some());
                out.and_then(Result::ok)
            }
            Err(c) => {
                self.close_corrupt(c);
                None
            }
        }
    }

    /// **Non-blocking, zero-syscall receive** — the busy-poll low-latency path
    /// (app side). Returns the next packet if waiting, else `None` (caller
    /// spins). Tight-loop polling hits the shared-memory floor at the cost of a
    /// busy core; use [`recv_bytes`](Self::recv_bytes) when CPU efficiency wins.
    pub fn try_recv(&self) -> Option<Bytes> {
        self.try_pop_e2a().map(|(pkt, _)| pkt)
    }

    /// Non-blocking, zero-copy [`recv_with`](Self::recv_with): consume the next
    /// packet in place via `f` if waiting, else `None`.
    pub fn try_recv_with<R>(&self, f: impl FnOnce(&[u8]) -> R) -> Option<R> {
        let mut f = Some(f);
        self.try_peek_consume_e2a(&mut f)
    }

    fn a2e_has_space(&self) -> bool {
        let tail = unsafe { AtomicU32::from_ptr(self.shm.as_ptr().add(OFF_A2E_TAIL) as *mut u32) };
        let head = unsafe { AtomicU32::from_ptr(self.shm.as_ptr().add(OFF_A2E_HEAD) as *mut u32) };
        tail.load(Ordering::Relaxed)
            .wrapping_sub(head.load(Ordering::Acquire))
            < self.capacity
    }

    /// **Zero-copy send** to the a2e ring (increment 4): reserve a slot and write
    /// `len` bytes into it **in place** via `f` — encode straight into shared
    /// memory, no intermediate buffer or memcpy. Waits for room as
    /// [`send_bytes`](Self::send_bytes).
    pub async fn send_with(&self, len: usize, f: impl FnOnce(&mut [u8])) -> Result<(), ShmError> {
        if self.cancel.is_cancelled() {
            return Err(ShmError::Closed);
        }
        if len > self.slot_size as usize {
            return Err(ShmError::PacketTooLarge);
        }
        let mut f = Some(f);
        loop {
            // The commit reads the peer-writable read cursor itself: a slot is filled only when
            // the commit takes it, and a refused commit (the ring full, or a hostile peer that
            // moved its cursor back) waits for room and tries again; nothing is dropped.
            let committed = {
                let _push = self.tx.lock().unwrap_or_else(|e| e.into_inner());
                unsafe {
                    ring_reserve_commit(
                        self.shm.as_ptr(),
                        self.a2e_off,
                        OFF_A2E_TAIL,
                        OFF_A2E_HEAD,
                        self.capacity,
                        self.slot_size,
                        len,
                        0,
                        |slot| (f.take().expect("a fill closure is called once"))(slot),
                    )
                }
            };
            if committed {
                break;
            }
            self.wait_room_a2e().await?;
        }
        self.wake_a2e();
        Ok(())
    }

    /// **Zero-copy receive** from the e2a ring: wait for a packet, then run `f`
    /// on the payload **borrowed in place** in the shared slot (no
    /// `Bytes`/`memcpy`), returning `Some(f(..))`. `None` on close/cancel. This
    /// is the app/renderer-side counterpart to [`SpscFace::recv_with`] — the
    /// common consume-in-place case (a local renderer reading Data the forwarder
    /// hands it). Use [`recv_bytes`](Self::recv_bytes) when the bytes must be
    /// retained past `f`.
    pub async fn recv_with<R>(&self, f: impl FnOnce(&[u8]) -> R) -> Option<R> {
        if self.cancel.is_cancelled() {
            return None;
        }
        let parked =
            unsafe { AtomicU32::from_ptr(self.shm.as_ptr().add(OFF_E2A_PARKED) as *mut u32) };
        let mut f = Some(f);
        loop {
            if let Some(out) = self.try_peek_consume_e2a(&mut f) {
                return Some(out);
            }
            if self.corrupt.get().is_some() {
                return None;
            }
            for _ in 0..SPIN_ITERS {
                std::hint::spin_loop();
                if let Some(out) = self.try_peek_consume_e2a(&mut f) {
                    return Some(out);
                }
            }
            parked.store(1, Ordering::SeqCst);
            if let Some(out) = self.try_peek_consume_e2a(&mut f) {
                parked.store(0, Ordering::Relaxed);
                return Some(out);
            }
            tokio::select! {
                result = pipe_await(&self.e2a_rx) => {
                    parked.store(0, Ordering::Relaxed);
                    if result.is_err() { return None; }
                }
                _ = self.cancel.cancelled() => {
                    parked.store(0, Ordering::Relaxed);
                    return None;
                }
            }
        }
    }
}

impl SpscHandle {
    /// Rebuild the handle of a face made with its channel lanes from the [`CHANNEL_FDS`]
    /// descriptors of [`SpscFace::create_anon_channel_with`], in that order. The lanes' geometry
    /// is read from their own headers, as the NDN rings' is.
    pub fn from_channel_fds(fds: [OwnedFd; CHANNEL_FDS]) -> Result<Self, ShmError> {
        let mut all = fds.into_iter();
        let mut ring = || -> [OwnedFd; RING_FDS] {
            std::array::from_fn(|_| all.next().expect("CHANNEL_FDS is three rings' fds"))
        };
        let (main, s, d) = (ring(), ring(), ring());
        let mut handle = Self::from_fds(main)?;
        let stream = Self::from_fds(s)?;
        let datagram = Self::from_fds(d)?;
        // A lane whose slot cannot hold a record head and a marked frame carries nothing.
        let least = CHANNEL_RECORD_HEAD + 1;
        if (stream.slot_size as usize) < least || (datagram.slot_size as usize) < least {
            return Err(ShmError::InvalidGeometry);
        }
        handle.lanes = Some(Box::new(HandleLanes {
            stream,
            datagram,
            failed: std::sync::OnceLock::new(),
            malformed: AtomicU64::new(0),
        }));
        Ok(handle)
    }

    /// Whether the engine made the face with channel lanes (a face made with
    /// [`SpscFace::create_anon_with`] hands its [`RING_FDS`] only).
    pub fn has_channel_lanes(&self) -> bool {
        self.lanes.is_some()
    }

    fn open_flag(&self) -> &AtomicU32 {
        // SAFETY: the word is inside the header every region has; both ends write it.
        unsafe { AtomicU32::from_ptr(self.shm.as_ptr().add(OFF_CHANNEL_OPEN) as *mut u32) }
    }

    /// Say to the engine that this end reads channel frames, which it must before it carries
    /// one in either direction (the engine sends none to a client that did not, and installs no
    /// route to it): the word is written before anything this end sends after the call, so
    /// it is seen by the engine before the Interest that makes this end a sink. `false` when
    /// the face has no lanes.
    pub fn open_channel(&self) -> bool {
        if self.lanes.is_none() {
            return false;
        }
        self.open_flag().store(1, Ordering::Release);
        true
    }

    /// Whether the lanes have been opened by this end ([`open_channel`](Self::open_channel)).
    pub fn channel_open(&self) -> bool {
        self.lanes.is_some() && self.open_flag().load(Ordering::Acquire) != 0
    }

    /// The longest datagram frame either direction carries (a slot of the NDN ring and of the
    /// datagram lane, less the record head); `0` without lanes.
    pub fn datagram_frame_max(&self) -> usize {
        match &self.lanes {
            Some(l) => (self.slot_size.min(l.datagram.slot_size) as usize)
                .saturating_sub(CHANNEL_RECORD_HEAD),
            None => 0,
        }
    }

    /// The longest stream frame either direction carries; `0` without lanes.
    pub fn stream_frame_max(&self) -> usize {
        match &self.lanes {
            Some(l) => (l.stream.slot_size as usize).saturating_sub(CHANNEL_RECORD_HEAD),
            None => 0,
        }
    }

    /// The refusals every send shares, in the order of the unix socket's side lane: no lanes or
    /// not opened (`NotCarried`), closed, not a side frame (`Malformed`), over `max`
    /// (`TooLarge`).
    fn check_frame(&self, frame: &[u8], max: usize) -> Result<(), SideRefused> {
        if !self.channel_open() {
            return Err(SideRefused::NotCarried);
        }
        if self.cancel.is_cancelled() || self.corrupt.get().is_some() {
            return Err(SideRefused::Closed);
        }
        SpscFace::check_frame(frame, max)
    }

    /// The engine wrote this ring's read cursor out of range: the ring never has room, and the
    /// handle is closed with the reason. The look is under the push lock, for the reason given
    /// at [`SpscFace::check_e2a`]: the handle's other producers move the write cursor.
    fn check_a2e(&self) -> Result<(), SideRefused> {
        let _push = self.tx.lock().unwrap_or_else(|e| e.into_inner());
        let tail = unsafe { AtomicU32::from_ptr(self.shm.as_ptr().add(OFF_A2E_TAIL) as *mut u32) };
        let head = unsafe { AtomicU32::from_ptr(self.shm.as_ptr().add(OFF_A2E_HEAD) as *mut u32) };
        match ring_unread(
            head.load(Ordering::Acquire),
            tail.load(Ordering::Relaxed),
            self.capacity,
        ) {
            Ok(_) => Ok(()),
            Err(c) => {
                self.close_corrupt(c);
                Err(SideRefused::Closed)
            }
        }
    }

    /// Wake the engine's reader of the a2e ring if it parked. The `SeqCst` fence orders the
    /// tail store before the look at `parked`, pairing with the reader's `SeqCst` store of
    /// `parked` before its recheck, so no wake is lost (it does not lean on the push lock's
    /// release being a full fence).
    fn wake_a2e(&self) {
        let parked =
            unsafe { AtomicU32::from_ptr(self.shm.as_ptr().add(OFF_A2E_PARKED) as *mut u32) };
        std::sync::atomic::fence(Ordering::SeqCst);
        if parked.load(Ordering::SeqCst) != 0 {
            pipe_write(&self.a2e_tx);
        }
    }

    /// Send one datagram frame without waiting: [`Full`](SideRefused::Full) when the NDN ring
    /// has no free slot. The frame rides the NDN a2e ring, where the engine's reader peels it by
    /// its marker (a frame is never an NDN packet) before the NDN pipeline and routes it
    /// without ever waiting, so a datagram frame is never held behind channel back pressure and
    /// the NDN packets behind it are never held by it.
    pub fn try_send_datagram(&self, frame: &[u8]) -> Result<(), SideRefused> {
        self.check_frame(frame, self.datagram_frame_max())?;
        if !self.try_push_a2e(frame, 0) {
            self.check_a2e()?;
            return Err(SideRefused::Full);
        }
        self.wake_a2e();
        Ok(())
    }

    /// Whether [`try_send_datagram`](Self::try_send_datagram) would find a free slot now (a
    /// hint: the slot is not reserved).
    pub fn datagram_room(&self) -> bool {
        !self.channel_open() || self.a2e_has_space()
    }

    /// Completes when [`datagram_room`](Self::datagram_room) holds: waits on the room pipe
    /// (`await_room`), no timing rule. `Closed` when the handle is cancelled or the engine's
    /// process ended.
    pub async fn datagram_ready(&self) -> Result<(), SideRefused> {
        if self.datagram_room() {
            return Ok(());
        }
        self.wait_room_a2e().await.map_err(|_| SideRefused::Closed)
    }

    /// Send one stream frame without waiting: [`Full`](SideRefused::Full) when the stream
    /// lane has no free slot.
    pub fn try_send_stream(&self, frame: &[u8]) -> Result<(), SideRefused> {
        let lanes = self.lanes.as_deref().ok_or(SideRefused::NotCarried)?;
        self.check_frame(frame, self.stream_frame_max())?;
        if !lanes.stream.try_push_a2e(frame, 0) {
            lanes.stream.check_a2e()?;
            return Err(SideRefused::Full);
        }
        lanes.stream.wake_a2e();
        Ok(())
    }

    /// Whether [`try_send_stream`](Self::try_send_stream) would find a free slot now (a hint).
    pub fn stream_room(&self) -> bool {
        match &self.lanes {
            Some(l) if self.channel_open() => l.stream.a2e_has_space(),
            _ => true,
        }
    }

    /// Send one stream frame, **waiting for a free slot for as long as the engine's stream
    /// lane does not take frames**: the lane waits for room at the sinks of the frame's route
    /// before it reads on (at most `STREAM_HOLD_MAX` per sink, channel.md §14.4), so a stream
    /// frame is never dropped for want of room and the sender is held instead. Ends `Closed`
    /// when the handle is cancelled (the connection to the forwarder ended) or the engine's
    /// process ended. The wait is on the lane's room pipe and costs no core (`await_room`).
    pub async fn send_stream(&self, frame: &[u8]) -> Result<(), SideRefused> {
        loop {
            match self.try_send_stream(frame) {
                Err(SideRefused::Full) => {}
                other => return other,
            }
            let lanes = self.lanes.as_deref().ok_or(SideRefused::NotCarried)?;
            tokio::select! {
                _ = self.cancel.cancelled() => return Err(SideRefused::Closed),
                end = lanes.stream.wait_room_a2e() => end.map_err(|_| SideRefused::Closed)?,
            }
        }
    }

    /// The next datagram frame the engine routed to this end, with the id of the face it arrived
    /// over at the forwarder; `None` when the handle is closed. A record that is none is dropped
    /// and counted ([`malformed_records`](Self::malformed_records)).
    pub async fn recv_datagram(&self) -> Option<(FaceId, Bytes)> {
        let lanes = self.lanes.as_deref()?;
        loop {
            let record = lanes.datagram.recv_bytes().await?;
            match parse_channel_record(&record) {
                Some(frame) => return Some(frame),
                None => {
                    lanes.malformed.fetch_add(1, Ordering::Relaxed);
                }
            }
        }
    }

    /// The next stream frame the engine routed to this end, in order, with the id of the face it
    /// arrived over at the forwarder; `None` when the handle is closed. **Not reading is the back
    /// pressure**: the ring fills and the engine's sinks lack room for this face, so the engine
    /// holds the frames of a stream lane that feeds it (channel.md §14.4). A record that is none
    /// closes the lane (a stream cannot skip a frame and keep its order), with a reason
    /// ([`channel_failure`](Self::channel_failure)).
    pub async fn recv_stream(&self) -> Option<(FaceId, Bytes)> {
        let lanes = self.lanes.as_deref()?;
        if lanes.failed.get().is_some() {
            return None;
        }
        let record = lanes.stream.recv_bytes().await?;
        match parse_channel_record(&record) {
            Some(frame) => Some(frame),
            None => {
                let _ = lanes.failed.set(
                    "a record on the stream lane has no marker or no frame: the forwarder and \
                     this client do not speak the same lane (update the older of the two), so \
                     the stream lane is closed"
                        .to_owned(),
                );
                tracing::error!("shm stream lane closed: a record that is none");
                None
            }
        }
    }

    /// Datagram records the engine wrote that were none, dropped.
    pub fn malformed_records(&self) -> u64 {
        self.lanes
            .as_deref()
            .map_or(0, |l| l.malformed.load(Ordering::Relaxed))
    }

    /// Why the stream lane was closed, if it was: a record the lane's reader could not read.
    pub fn channel_failure(&self) -> Option<&str> {
        self.lanes
            .as_deref()
            .and_then(|l| l.failed.get().map(String::as_str))
    }
}

/// A standalone **anonymous shared-memory buffer** for zero-copy passing of a
/// large opaque payload — a render frame, a video buffer, an ML tensor — between
/// processes (G11 increment 3). Distinct from the SPSC ring: there is no copy and
/// no named object. The producer writes the bytes **in place**; the fd is handed
/// to the consumer ([`send_fds`] over the face's control socket), which maps it
/// ([`SharedBuffer::from_fd`]) and reads **in place**. The fd is the capability.
///
/// This is the substrate for fd/DMA-BUF large-buffer delivery: publish a small
/// named Data describing the buffer (id / `len` / format), pass the fd out of
/// band, and the consumer renders straight from the mapping — pairing with the
/// consume-in-place pattern of [`SpscHandle::recv_with`]. On Linux a producer may
/// instead hand a **DMA-BUF** fd (GPU-exported): the passing channel is identical;
/// the consumer maps it the same way or imports it into the GPU.
pub struct SharedBuffer {
    region: ShmRegion,
    len: usize,
}

impl SharedBuffer {
    /// Create a writable anonymous buffer of `len` bytes (rounded up to a page by
    /// the kernel). Returns the mapped buffer plus the fd to hand the consumer.
    pub fn create(len: usize) -> Result<(Self, OwnedFd), ShmError> {
        let (region, fd) = ShmRegion::create_anon(len.max(1))?;
        Ok((Self { region, len }, fd))
    }

    /// Create a buffer the **producer maps read-write** while handing consumers a
    /// **read-only fd** (`ShmRegion::create_anon_ro`). The producer is the sole
    /// writer — enforced by the kernel, not by trust — so frames a consumer reads
    /// provably originated from the producer, with no per-frame signature. Pair with
    /// [`SharedBufferReader::from_fd`]. This is the multi-reader multicast case in
    /// pure form: one buffer, N read-only readers, one exclusive writer.
    pub fn create_ro(len: usize) -> Result<(Self, OwnedFd), ShmError> {
        let (region, ro_fd) = ShmRegion::create_anon_ro(len.max(1))?;
        Ok((Self { region, len }, ro_fd))
    }

    /// Map a buffer received as an fd (its `len` known from the published
    /// descriptor). The caller owns `fd`'s lifetime; this only maps it.
    pub fn from_fd(fd: RawFd, len: usize) -> Result<Self, ShmError> {
        let region = ShmRegion::from_fd(fd, len.max(1))?;
        Ok(Self { region, len })
    }

    /// Logical length in bytes.
    pub fn len(&self) -> usize {
        self.len
    }

    /// `true` if the buffer is empty.
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// The bytes, borrowed in place from the shared mapping (zero-copy read).
    pub fn as_slice(&self) -> &[u8] {
        unsafe { std::slice::from_raw_parts(self.region.as_ptr(), self.len) }
    }

    /// The bytes, mutable — the producer fills these in place before handing the
    /// fd off (and a consumer with a writable mapping may write back).
    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        unsafe { std::slice::from_raw_parts_mut(self.region.as_ptr(), self.len) }
    }
}

/// A **read-only** view of a [`SharedBuffer`], mapped from the read-only fd handed
/// out by [`SharedBuffer::create_ro`]. The kernel refuses any writable mapping of
/// that fd, so a consumer (or any process that obtains the fd) can read in place but
/// cannot forge — the producer's exclusive write capability *is* the authenticity
/// guarantee. There is, by design, no `as_mut_slice`.
pub struct SharedBufferReader {
    region: ShmRegion,
    len: usize,
}

impl SharedBufferReader {
    /// Map a read-only fd (from [`SharedBuffer::create_ro`]); `len` is known from the
    /// published descriptor. Errors if the fd is not read-mappable.
    pub fn from_fd(fd: RawFd, len: usize) -> Result<Self, ShmError> {
        let region = ShmRegion::from_fd_ro(fd, len.max(1))?;
        Ok(Self { region, len })
    }

    /// Logical length in bytes.
    pub fn len(&self) -> usize {
        self.len
    }

    /// `true` if the buffer is empty.
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// The bytes, borrowed in place from the read-only mapping (zero-copy read).
    pub fn as_slice(&self) -> &[u8] {
        unsafe { std::slice::from_raw_parts(self.region.as_ptr(), self.len) }
    }
}
