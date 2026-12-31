//! Shared-memory region mapping, sealing, room-pipe synchronization, and lock-free SPSC ring
//! primitives.

use super::*;

/// Why a wait for room ended without room.
#[derive(Debug)]
pub(super) enum RoomEnd {
    /// The room pipe's write end is closed: the consumer's process ended (or dropped its end).
    PeerGone,
    /// The room pipe failed otherwise.
    Io(std::io::Error),
}

/// Looks a producer spins for room before it parks on the room pipe: a reader that is draining
/// frees a slot within it, so a back-to-back writer rarely parks, and the reader, which pays one
/// `write(2)` per park, is not slowed by wakes (with 64 looks the plane's 8 KiB and 64 KiB stream
/// rows lost 3 to 4%; with 1,024 every row gained). A stalled reader costs one spin per wait,
/// then nothing.
pub(super) const ROOM_SPIN_ITERS: u32 = 1024;

/// The read end of a room pipe, with the in-process fan-out of its octets. Several producers of
/// one end (the push lock's tasks) may wait for room at once, and one consumer swap of the word
/// answers them all with one octet. The waiter that reads the octet takes the pipe's readiness
/// with it: the kernel reports an edge only while the pipe holds data, so a waiter that began to
/// wait on the pipe before the octet was written, but after another took it, is never told by
/// the pipe. `drained` tells it: whoever reads octets wakes every waiter of this end.
pub(super) struct RoomPipe {
    fd: tokio::io::unix::AsyncFd<OwnedFd>,
    drained: tokio::sync::Notify,
}

impl RoomPipe {
    pub(super) fn new(fd: OwnedFd) -> Result<RoomPipe, ShmError> {
        Ok(RoomPipe {
            fd: async_fd(fd, READ_WRITE)?,
            drained: tokio::sync::Notify::new(),
        })
    }
}

/// The producer's wait for room: [`ROOM_SPIN_ITERS`] looks, then `room_wait` is set (`SeqCst`), the
/// ring is looked at again, and the room pipe is awaited; until `has_room`. Cancel-safe: it holds
/// nothing, so a dropped wait leaves at worst a set `room_wait` (one spurious octet). Several
/// producers of one end may wait at once ([`RoomPipe`]): each first registers for both the pipe
/// and the drained notice, and only then looks at the word again. A word the consumer cleared
/// since this waiter set it means its octet may already be taken, so it looks and sets the word
/// again; a word still set means an octet is still to come, and whether it stays in the pipe or
/// another waiter reads it, this waiter, registered for both, is woken.
pub(super) async fn await_room(
    word: &AtomicU32,
    room: &RoomPipe,
    has_room: impl Fn() -> bool,
) -> Result<(), RoomEnd> {
    use std::task::Poll;
    loop {
        for _ in 0..ROOM_SPIN_ITERS {
            if has_room() {
                return Ok(());
            }
            std::hint::spin_loop();
        }
        word.store(1, Ordering::SeqCst);
        std::sync::atomic::fence(Ordering::SeqCst);
        if has_room() {
            return Ok(());
        }
        let mut drained = std::pin::pin!(room.drained.notified());
        drained.as_mut().enable();
        let mut readable = std::pin::pin!(room.fd.readable());
        let first = std::future::poll_fn(|cx| match readable.as_mut().poll(cx) {
            Poll::Pending => Poll::Ready(None),
            ready => ready.map(Some),
        })
        .await;
        let guard = match first {
            Some(guard) => guard,
            None => {
                std::sync::atomic::fence(Ordering::SeqCst);
                if word.load(Ordering::SeqCst) == 0 || has_room() {
                    continue;
                }
                tokio::select! {
                    guard = readable => guard,
                    () = drained => continue,
                }
            }
        };
        drain_room_pipe(room, guard.map_err(RoomEnd::Io)?)?;
    }
}

/// One wake of a room pipe: it became readable, and what it holds is drained (another waiter
/// may have drained it first, which is a wake too), telling every other waiter of this end
/// ([`RoomPipe`]). EOF is the peer's death.
fn drain_room_pipe(
    room: &RoomPipe,
    mut guard: tokio::io::unix::AsyncFdReadyGuard<'_, OwnedFd>,
) -> Result<(), RoomEnd> {
    let mut buf = [0u8; 64];
    // SAFETY: read fills at most `buf.len()` octets of `buf`.
    let n = unsafe {
        libc::read(
            room.fd.get_ref().as_raw_fd(),
            buf.as_mut_ptr() as *mut libc::c_void,
            buf.len(),
        )
    };
    match n {
        0 => Err(RoomEnd::PeerGone),
        n if n > 0 => {
            room.drained.notify_waiters();
            Ok(())
        }
        _ => {
            let e = std::io::Error::last_os_error();
            if e.kind() == std::io::ErrorKind::WouldBlock {
                guard.clear_ready();
                Ok(())
            } else {
                Err(RoomEnd::Io(e))
            }
        }
    }
}

/// The consumer's half of the room protocol after a pop that **found a record**: one Relaxed
/// load of a word that is written only while a producer waits, so the success path costs no
/// fence. A flag this load misses is caught at the consumer's next pop, or by [`signal_room`]
/// when the ring is next empty.
pub(super) fn room_hint(word: &AtomicU32, tx: &OwnedFd) {
    if word.load(Ordering::Relaxed) != 0 && word.swap(0, Ordering::AcqRel) != 0 {
        pipe_write(tx);
    }
}

/// The consumer's half of the room protocol when a pop finds the ring **empty**: after the
/// fence, either the producer saw the freed slots or this sees its `room_wait`, which is then
/// cleared and answered with one octet. A producer only waits on a full ring, so a consumer that
/// goes on reading comes here before it stops: no wake is lost.
pub(super) fn signal_room(word: &AtomicU32, tx: &OwnedFd) {
    std::sync::atomic::fence(Ordering::SeqCst);
    room_hint(word, tx);
}

/// The word at `off` of the region at `base`.
///
/// # Safety
/// `base + off` is a 4-aligned word inside a live mapping.
pub(super) unsafe fn word_at<'a>(base: *mut u8, off: usize) -> &'a AtomicU32 {
    unsafe { AtomicU32::from_ptr(base.add(off) as *mut u32) }
}

pub(super) const fn slot_stride(slot_size: u32) -> usize {
    4 + slot_size as usize
}

/// Iterations of `spin_loop` before falling through to the pipe wakeup
/// path (~sub-µs on modern hardware).
pub(super) const SPIN_ITERS: u32 = 64;

/// A ring that is never empty yields to the runtime once in this many packets handed
/// out ([`SpscFace::recv_bytes`]): the reader loop that calls it awaits nothing else, so
/// without this a peer that keeps the ring full holds a worker thread.
pub(super) const POPS_PER_YIELD: u32 = 32;

pub(super) fn shm_total_size(capacity: u32, slot_size: u32) -> usize {
    HEADER_SIZE + 2 * capacity as usize * slot_stride(slot_size)
}

/// Largest region geometry we'll map from a peer-declared header — a guard against
/// mapping gigabytes off a bogus or hostile header.
const MAX_REGION_SIZE: usize = 256 * 1024 * 1024;

/// Validate a header-declared ring geometry before it's used for any indexing or
/// mapping. A `capacity` of 0 is the dangerous one — every ring op computes
/// `index % capacity`, so a zero would SIGFPE; a 0 `slot_size` and an oversized
/// region are rejected for the same defensive reason the sealed paths already do.
/// The size is computed with checked arithmetic so a hostile geometry can't even
/// overflow the bounds check itself.
pub(super) fn validate_geometry(capacity: u32, slot_size: u32) -> Result<(), ShmError> {
    if capacity == 0 || slot_size == 0 || slot_size > RECORD_LEN_MAX {
        return Err(ShmError::InvalidGeometry);
    }
    let stride = 4usize.checked_add(slot_size as usize);
    let total = stride
        .and_then(|s| s.checked_mul(capacity as usize))
        .and_then(|s| s.checked_mul(2))
        .and_then(|s| s.checked_add(HEADER_SIZE));
    match total {
        Some(t) if t <= MAX_REGION_SIZE => Ok(()),
        _ => Err(ShmError::InvalidGeometry),
    }
}

pub(super) fn a2e_ring_offset() -> usize {
    HEADER_SIZE
}
pub(super) fn e2a_ring_offset(capacity: u32, slot_size: u32) -> usize {
    HEADER_SIZE + capacity as usize * slot_stride(slot_size)
}

pub(super) fn posix_shm_name(name: &str) -> String {
    format!("/ndn-shm-{name}")
}

/// The named FIFOs of a named face, in the order `[a2e wake, e2a wake, a2e room, e2a room]`.
/// Both ends open them read-write (an `open` of a FIFO otherwise blocks for the other end), so a
/// named face does not learn its peer's death from a pipe: only an anonymous (fd-passed) face
/// does. A named face's waits end on room, on the caller dropping them, or on cancel.
pub(super) fn fifo_paths(name: &str) -> [PathBuf; 4] {
    ["a2e", "e2a", "a2e-room", "e2a-room"]
        .map(|d| PathBuf::from(format!("/tmp/.ndn-{name}.{d}.pipe")))
}

/// Check that the region behind `fd`, handed over by a peer, is sealed against what the
/// peer must not do to it (see [`ShmRegion::from_fd_sealed`]): shrinking or growing it
/// always; writing it too when `writable` is false. A no-op where there are no seals
/// (not Linux).
#[cfg(target_os = "linux")]
pub(super) fn check_peer_seals(fd: RawFd, writable: bool) -> Result<(), ShmError> {
    let mut need = libc::F_SEAL_SHRINK | libc::F_SEAL_GROW;
    if !writable {
        need |= libc::F_SEAL_FUTURE_WRITE;
    }
    let have = unsafe { libc::fcntl(fd, libc::F_GET_SEALS) };
    if have == -1 {
        let e = std::io::Error::last_os_error();
        return Err(ShmError::Io(std::io::Error::new(
            e.kind(),
            format!(
                "the shared-memory region a peer handed over cannot be checked for seals ({e}): \
                 it is not a sealed memfd, so the peer could resize it under this process; \
                 refuse it and attach to a ring whose owner creates sealed regions"
            ),
        )));
    }
    let missing = need & !have;
    if missing != 0 {
        let mut what = Vec::new();
        if missing & libc::F_SEAL_SHRINK != 0 {
            what.push("shrinking (the peer could make this process fault with SIGBUS)");
        }
        if missing & libc::F_SEAL_GROW != 0 {
            what.push("growing");
        }
        if missing & libc::F_SEAL_FUTURE_WRITE != 0 {
            what.push("writing (any process with the object could forge what readers see)");
        }
        return Err(ShmError::Io(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!(
                "the shared-memory region a peer handed over is not sealed against {}: refuse it, \
                 and ask the ring's owner to create its regions with this crate (sealed memfds)",
                what.join(", ")
            ),
        )));
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
pub(super) fn check_peer_seals(_fd: RawFd, _writable: bool) -> Result<(), ShmError> {
    Ok(())
}

/// Verify the object behind `fd` is at least `size` bytes before it's mapped — a
/// region truncated below its declared geometry would SIGBUS on first access to the
/// short pages. `fstat` is cheap and runs once at open/handoff time.
pub(super) fn fstat_at_least(fd: RawFd, size: usize) -> Result<(), ShmError> {
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(fd, &mut st) } == -1 {
        return Err(ShmError::Io(std::io::Error::last_os_error()));
    }
    if (st.st_size as u64) < size as u64 {
        return Err(ShmError::InvalidGeometry);
    }
    Ok(())
}

/// Owns a POSIX SHM mapping; the creator unlinks the name on drop.
pub(super) struct ShmRegion {
    ptr: *mut u8,
    size: usize,
    shm_name: Option<CString>,
}

unsafe impl Send for ShmRegion {}
unsafe impl Sync for ShmRegion {}

impl ShmRegion {
    pub(super) fn create(shm_name: &str, size: usize) -> Result<Self, ShmError> {
        let cname = CString::new(shm_name).map_err(|_| ShmError::InvalidName)?;
        // Clear any region left behind by a previous run of *ours* (same uid), then
        // create exclusively. With O_EXCL we are guaranteed to be the creator, so the
        // 0o600 mode below is the region's real mode — a squatter who pre-created the
        // name (esp. a different uid we can't unlink) makes shm_open fail with EEXIST
        // rather than us silently adopting their region (and their permissions).
        unsafe { libc::shm_unlink(cname.as_ptr()) };
        let ptr = unsafe {
            let fd = libc::shm_open(
                cname.as_ptr(),
                libc::O_CREAT | libc::O_EXCL | libc::O_RDWR,
                // 0o600 (owner-only): at 0o666 any local user can attach, read every
                // frame, and inject forged ones into the ring. Owner-only matches the
                // 0o600 wakeup FIFOs (which already gate this named path to a single
                // uid). Cross-uid sharing (e.g. a root router ↔ an unprivileged app)
                // must go through the capability fd-handoff or sealed path, where
                // access is gated by a token rather than filesystem perms.
                0o600 as libc::mode_t as libc::c_uint,
            );
            if fd == -1 {
                return Err(ShmError::Io(std::io::Error::last_os_error()));
            }

            if libc::ftruncate(fd, size as libc::off_t) == -1 {
                libc::close(fd);
                return Err(ShmError::Io(std::io::Error::last_os_error()));
            }

            let p = libc::mmap(
                std::ptr::null_mut(),
                size,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED,
                fd,
                0,
            );
            libc::close(fd);
            if p == libc::MAP_FAILED {
                return Err(ShmError::Io(std::io::Error::last_os_error()));
            }
            p as *mut u8
        };
        Ok(ShmRegion {
            ptr,
            size,
            shm_name: Some(cname),
        })
    }

    pub(super) fn open(shm_name: &str, size: usize) -> Result<Self, ShmError> {
        let cname = CString::new(shm_name).map_err(|_| ShmError::InvalidName)?;
        let ptr = unsafe {
            let fd = libc::shm_open(cname.as_ptr(), libc::O_RDWR, 0);
            if fd == -1 {
                return Err(ShmError::Io(std::io::Error::last_os_error()));
            }

            // The object's real size must cover the mapping we're about to make:
            // mapping past the end and then touching those pages is a SIGBUS, so a
            // region truncated below its header-declared geometry must be rejected,
            // not mapped.
            if let Err(e) = fstat_at_least(fd, size) {
                libc::close(fd);
                return Err(e);
            }

            let p = libc::mmap(
                std::ptr::null_mut(),
                size,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED,
                fd,
                0,
            );
            libc::close(fd);
            if p == libc::MAP_FAILED {
                return Err(ShmError::Io(std::io::Error::last_os_error()));
            }
            p as *mut u8
        };
        Ok(ShmRegion {
            ptr,
            size,
            shm_name: None,
        })
    }

    /// Create an **anonymous**, capability-scoped SHM region. The fd is handed to
    /// the peer out-of-band ([`send_fds`]); the region never appears in a shared
    /// namespace.
    ///
    /// **Linux:** a `memfd` sealed against `F_SEAL_SHRINK | F_SEAL_GROW` (and
    /// `F_SEAL_SEAL`, so no peer can add a seal that would stop another peer mapping
    /// it). Every holder of the fd may write the *contents* — that is what the
    /// region is for — but none can truncate it, so no peer can make a mapping of it
    /// fault (`SIGBUS`) in another process. The seals are applied after the region
    /// is sized and mapped.
    ///
    /// **Other Unix (macOS):** there is no `memfd`, so the region is a `shm_open`
    /// object at `0o600`, unlinked at once; its fd **can** be `ftruncate`d by
    /// whoever holds it. There the "a peer cannot shrink the region" guarantee
    /// does not hold: only the same-uid, token-gated peers that are handed the fd
    /// can do it.
    pub(super) fn create_anon(size: usize) -> Result<(Self, OwnedFd), ShmError> {
        #[cfg(target_os = "linux")]
        {
            Self::create_sealed_memfd(size, false)
        }
        #[cfg(not(target_os = "linux"))]
        {
            Self::create_anon_posix(size)
        }
    }

    /// A `memfd` of `size` bytes, mapped read-write here, then sealed against
    /// resizing; with `peers_read_only` also against any later write through the fd
    /// (`F_SEAL_FUTURE_WRITE`), which leaves **this** process's existing writable
    /// mapping working and refuses every other writable mapping and `write(2)`,
    /// whatever descriptor it comes through — a `/proc/self/fd/N` reopen with
    /// `O_RDWR` included, which is what a plain `O_RDONLY` fd does not stop for a
    /// same-uid peer.
    #[cfg(target_os = "linux")]
    fn create_sealed_memfd(
        size: usize,
        peers_read_only: bool,
    ) -> Result<(Self, OwnedFd), ShmError> {
        let fd = unsafe {
            libc::memfd_create(
                c"ndn-shm".as_ptr(),
                libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING,
            )
        };
        if fd == -1 {
            let e = std::io::Error::last_os_error();
            return Err(ShmError::Io(std::io::Error::new(
                e.kind(),
                format!(
                    "memfd_create failed ({e}): a shared-memory ring needs sealed memfd regions \
                     (Linux 3.17, 5.1 for write seals); run on a kernel that has them, or allow \
                     memfd_create in this process's seccomp filter"
                ),
            )));
        }
        let owned = unsafe { OwnedFd::from_raw_fd(fd) };
        if unsafe { libc::ftruncate(fd, size as libc::off_t) } == -1 {
            return Err(ShmError::Io(std::io::Error::last_os_error()));
        }
        let p = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                size,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED,
                fd,
                0,
            )
        };
        if p == libc::MAP_FAILED {
            return Err(ShmError::Io(std::io::Error::last_os_error()));
        }
        // Owned from here: a failed seal unmaps.
        let region = ShmRegion {
            ptr: p as *mut u8,
            size,
            shm_name: None,
        };
        let mut seals = libc::F_SEAL_SHRINK | libc::F_SEAL_GROW | libc::F_SEAL_SEAL;
        if peers_read_only {
            seals |= libc::F_SEAL_FUTURE_WRITE;
        }
        if unsafe { libc::fcntl(fd, libc::F_ADD_SEALS, seals) } == -1 {
            let e = std::io::Error::last_os_error();
            return Err(ShmError::Io(std::io::Error::new(
                e.kind(),
                format!(
                    "sealing a shared-memory region failed ({e}): the ring needs F_SEAL_SHRINK, \
                     F_SEAL_GROW and F_SEAL_FUTURE_WRITE (Linux 5.1)"
                ),
            )));
        }
        Ok((region, owned))
    }

    /// The portable stand-in for the sealed `memfd` (see [`create_anon`](Self::create_anon)):
    /// `shm_open` a high-entropy `O_EXCL` name at `0o600`, map it, then `shm_unlink` the
    /// name *immediately* so the region survives only through the returned fd. The
    /// `O_EXCL` retry loop defeats name pre-creation, the immediate unlink and `0o600`
    /// close the `/dev/shm` listing leak the named-region path has. The fd can be
    /// resized by its holders.
    #[cfg(not(target_os = "linux"))]
    fn create_anon_posix(size: usize) -> Result<(Self, OwnedFd), ShmError> {
        static ANON_CTR: AtomicU64 = AtomicU64::new(0);
        let pid = unsafe { libc::getpid() };
        for _ in 0..64 {
            let n = ANON_CTR.fetch_add(1, Ordering::Relaxed);
            let name = format!("/ndnshm-{pid}-{n}");
            let cname = CString::new(name).map_err(|_| ShmError::InvalidName)?;
            let fd = unsafe {
                libc::shm_open(
                    cname.as_ptr(),
                    libc::O_CREAT | libc::O_EXCL | libc::O_RDWR,
                    0o600 as libc::mode_t as libc::c_uint,
                )
            };
            if fd == -1 {
                let err = std::io::Error::last_os_error();
                if err.raw_os_error() == Some(libc::EEXIST) {
                    continue; // name collision (or squatting) — pick another
                }
                return Err(ShmError::Io(err));
            }
            // Unlink the name now: the region lives on via `fd` + our mapping.
            unsafe { libc::shm_unlink(cname.as_ptr()) };
            let owned = unsafe { OwnedFd::from_raw_fd(fd) };
            let ptr = unsafe {
                if libc::ftruncate(fd, size as libc::off_t) == -1 {
                    return Err(ShmError::Io(std::io::Error::last_os_error()));
                }
                let p = libc::mmap(
                    std::ptr::null_mut(),
                    size,
                    libc::PROT_READ | libc::PROT_WRITE,
                    libc::MAP_SHARED,
                    fd,
                    0,
                );
                if p == libc::MAP_FAILED {
                    return Err(ShmError::Io(std::io::Error::last_os_error()));
                }
                p as *mut u8
            };
            return Ok((
                ShmRegion {
                    ptr,
                    size,
                    shm_name: None, // already unlinked — nothing to clean on drop
                },
                owned,
            ));
        }
        Err(ShmError::Io(std::io::Error::new(
            std::io::ErrorKind::AlreadyExists,
            "could not allocate an anonymous SHM name after 64 tries",
        )))
    }

    /// Map a region received as an fd (via [`recv_fds`]). The caller owns `fd`'s
    /// lifetime; this only mmaps it (and `munmap`s on drop). No name is involved,
    /// so nothing is unlinked on drop.
    pub(super) fn from_fd(fd: RawFd, size: usize) -> Result<Self, ShmError> {
        fstat_at_least(fd, size)?;
        let ptr = unsafe {
            let p = libc::mmap(
                std::ptr::null_mut(),
                size,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED,
                fd,
                0,
            );
            if p == libc::MAP_FAILED {
                return Err(ShmError::Io(std::io::Error::last_os_error()));
            }
            p as *mut u8
        };
        Ok(ShmRegion {
            ptr,
            size,
            shm_name: None,
        })
    }

    /// Create an anonymous region the **producer maps read-write** while consumers
    /// can only ever read it: the only writable access is the producer's own mapping
    /// (which is never transmittable), so no other process — not a consumer, not a
    /// third party who obtains the fd — can write the region. This is the
    /// kernel-enforced single-writer foundation: integrity + origin without a
    /// per-frame signature, because forgery is *impossible*, not merely *trusted*.
    ///
    /// **Linux:** a `memfd` sealed with `F_SEAL_FUTURE_WRITE | F_SEAL_SHRINK |
    /// F_SEAL_GROW | F_SEAL_SEAL` after the producer mapped it. The seal is on the
    /// object, not on the descriptor, so it holds against a peer of the **same uid**
    /// too: reopening `/proc/self/fd/N` (or `/proc/<pid>/fd/N`) with `O_RDWR`, then
    /// `mmap(PROT_WRITE)`, `write(2)` or `ftruncate`, all fail with `EPERM`.
    ///
    /// **Other Unix (macOS):** the object is `shm_open`ed `0o600`, a second `O_RDONLY`
    /// fd is what consumers get, the name is unlinked and the writable fd closed.
    /// A consumer cannot map it writable through that fd, but nothing stops a process
    /// of the **same uid** that can reach the object some other way from reopening
    /// it read-write: there the guarantee is across uids only.
    pub(super) fn create_anon_ro(size: usize) -> Result<(Self, OwnedFd), ShmError> {
        #[cfg(target_os = "linux")]
        {
            Self::create_sealed_memfd(size, true)
        }
        #[cfg(not(target_os = "linux"))]
        {
            Self::create_anon_ro_posix(size)
        }
    }

    /// See [`create_anon_ro`](Self::create_anon_ro): open the object `O_RDWR`, open a
    /// *second* `O_RDONLY` fd to it, `shm_unlink` the name, map the RW fd, then close it
    /// (the mapping stays writable). The returned `OwnedFd` is read-only — `SCM_RIGHTS`
    /// preserves the `O_RDONLY` mode, and `mmap(PROT_WRITE)` on it is refused.
    #[cfg(not(target_os = "linux"))]
    fn create_anon_ro_posix(size: usize) -> Result<(Self, OwnedFd), ShmError> {
        static ANON_RO_CTR: AtomicU64 = AtomicU64::new(0);
        let pid = unsafe { libc::getpid() };
        for _ in 0..64 {
            let n = ANON_RO_CTR.fetch_add(1, Ordering::Relaxed);
            let name = format!("/ndnshmro-{pid}-{n}");
            let cname = CString::new(name).map_err(|_| ShmError::InvalidName)?;
            let rw_fd = unsafe {
                libc::shm_open(
                    cname.as_ptr(),
                    libc::O_CREAT | libc::O_EXCL | libc::O_RDWR,
                    0o600 as libc::mode_t as libc::c_uint,
                )
            };
            if rw_fd == -1 {
                let err = std::io::Error::last_os_error();
                if err.raw_os_error() == Some(libc::EEXIST) {
                    continue;
                }
                return Err(ShmError::Io(err));
            }
            let owned_rw = unsafe { OwnedFd::from_raw_fd(rw_fd) };
            // A read-only fd to the same object, opened while the name still exists.
            let ro_fd = unsafe { libc::shm_open(cname.as_ptr(), libc::O_RDONLY, 0) };
            // Unlink now: the object lives on via the open fds / mapping.
            unsafe { libc::shm_unlink(cname.as_ptr()) };
            if ro_fd == -1 {
                return Err(ShmError::Io(std::io::Error::last_os_error()));
            }
            let ro_owned = unsafe { OwnedFd::from_raw_fd(ro_fd) };
            let ptr = unsafe {
                if libc::ftruncate(owned_rw.as_raw_fd(), size as libc::off_t) == -1 {
                    return Err(ShmError::Io(std::io::Error::last_os_error()));
                }
                let p = libc::mmap(
                    std::ptr::null_mut(),
                    size,
                    libc::PROT_READ | libc::PROT_WRITE,
                    libc::MAP_SHARED,
                    owned_rw.as_raw_fd(),
                    0,
                );
                if p == libc::MAP_FAILED {
                    return Err(ShmError::Io(std::io::Error::last_os_error()));
                }
                p as *mut u8
            };
            // Drop the RW fd: the writable mapping persists, but no writable fd
            // exists anymore to transmit or re-map.
            drop(owned_rw);
            return Ok((
                ShmRegion {
                    ptr,
                    size,
                    shm_name: None,
                },
                ro_owned,
            ));
        }
        Err(ShmError::Io(std::io::Error::new(
            std::io::ErrorKind::AlreadyExists,
            "could not allocate an anonymous SHM name after 64 tries",
        )))
    }

    /// Map a received fd **read-only** (`PROT_READ`). Pairs with the read-only fd
    /// from [`create_anon_ro`](Self::create_anon_ro): a consumer can read in place
    /// but the kernel refuses any writable mapping of this fd.
    pub(super) fn from_fd_ro(fd: RawFd, size: usize) -> Result<Self, ShmError> {
        fstat_at_least(fd, size)?;
        let ptr = unsafe {
            let p = libc::mmap(
                std::ptr::null_mut(),
                size,
                libc::PROT_READ,
                libc::MAP_SHARED,
                fd,
                0,
            );
            if p == libc::MAP_FAILED {
                return Err(ShmError::Io(std::io::Error::last_os_error()));
            }
            p as *mut u8
        };
        Ok(ShmRegion {
            ptr,
            size,
            shm_name: None,
        })
    }

    /// Map a region **a peer handed over** as the fd of a ring: first check, on Linux,
    /// that the object is sealed so the peer cannot change it under this mapping, then
    /// map it. `writable`: a region this process writes (the peer may write it
    /// too, so it must at least be unshrinkable); otherwise a region only the peer
    /// writes, which must also be sealed against any further write, and is mapped
    /// read-only. A region that is not sealed is refused, with the reason: a peer
    /// that can still `ftruncate` it can make this process fault (`SIGBUS`) on any
    /// access, and a peer that can still write a region meant to be read-only can
    /// forge what its readers see.
    ///
    /// Not Linux: there are no seals; this is [`from_fd`](Self::from_fd) or
    /// [`from_fd_ro`](Self::from_fd_ro).
    pub(super) fn from_fd_sealed(fd: RawFd, size: usize, writable: bool) -> Result<Self, ShmError> {
        check_peer_seals(fd, writable)?;
        if writable {
            Self::from_fd(fd, size)
        } else {
            Self::from_fd_ro(fd, size)
        }
    }

    pub(super) fn as_ptr(&self) -> *mut u8 {
        self.ptr
    }

    /// # Safety
    /// Must be called exactly once immediately after `create()`, before any
    /// other process opens the region.
    pub(super) unsafe fn write_header(&self, capacity: u32, slot_size: u32) {
        unsafe {
            (self.ptr as *mut u64).write_unaligned(MAGIC);
            (self.ptr.add(8) as *mut u32).write_unaligned(capacity);
            (self.ptr.add(12) as *mut u32).write_unaligned(slot_size);
        }
    }

    /// # Safety
    /// The region must have been initialised by `write_header`.
    pub(super) unsafe fn read_header(&self) -> Result<(u32, u32), ShmError> {
        unsafe {
            let magic = (self.ptr as *const u64).read_unaligned();
            check_magic(magic)?;
            let capacity = (self.ptr.add(8) as *const u32).read_unaligned();
            let slot_size = (self.ptr.add(12) as *const u32).read_unaligned();
            Ok((capacity, slot_size))
        }
    }
}

impl Drop for ShmRegion {
    fn drop(&mut self) {
        unsafe {
            libc::munmap(self.ptr as *mut libc::c_void, self.size);
            if let Some(ref n) = self.shm_name {
                libc::shm_unlink(n.as_ptr());
            }
        }
    }
}

/// Returns `false` if the ring is full.
///
/// # Safety
/// `base` must be a valid SHM mapping; `data.len() <= slot_size`.
#[allow(clippy::too_many_arguments)] // positional ring params, like the other ring_* helpers
pub(super) unsafe fn ring_push(
    base: *mut u8,
    ring_off: usize,
    tail_off: usize,
    head_off: usize,
    capacity: u32,
    slot_size: u32,
    data: &[u8],
    flags: u8,
) -> bool {
    debug_assert!(data.len() <= slot_size as usize);

    let tail_a = unsafe { AtomicU32::from_ptr(base.add(tail_off) as *mut u32) };
    let head_a = unsafe { AtomicU32::from_ptr(base.add(head_off) as *mut u32) };

    let t = tail_a.load(Ordering::Relaxed);
    let h = head_a.load(Ordering::Acquire);
    if t.wrapping_sub(h) >= capacity {
        return false;
    }

    let idx = (t % capacity) as usize;
    let slot = unsafe { base.add(ring_off + idx * slot_stride(slot_size)) };

    unsafe {
        (slot as *mut u32).write_unaligned(len_word(data.len(), flags));
        std::ptr::copy_nonoverlapping(data.as_ptr(), slot.add(4), data.len());
    }
    tail_a.store(t.wrapping_add(1), Ordering::Release);
    true
}

/// **Zero-copy produce:** reserve the next slot, write the `len` prefix, run
/// `fill` to write the payload **in place** (no `memcpy` from a source buffer —
/// the producer counterpart of [`ring_peek_consume`]), then advance tail.
/// Returns `false` (without calling `fill`) if the ring is full. `fill` receives
/// exactly `len` bytes of slot payload.
///
/// # Safety
/// Same as [`ring_push`]; `len <= slot_size`.
#[allow(clippy::too_many_arguments)] // positional ring params, like the other ring_* helpers
pub(super) unsafe fn ring_reserve_commit(
    base: *mut u8,
    ring_off: usize,
    tail_off: usize,
    head_off: usize,
    capacity: u32,
    slot_size: u32,
    len: usize,
    flags: u8,
    fill: impl FnOnce(&mut [u8]),
) -> bool {
    debug_assert!(len <= slot_size as usize);
    let tail_a = unsafe { AtomicU32::from_ptr(base.add(tail_off) as *mut u32) };
    let head_a = unsafe { AtomicU32::from_ptr(base.add(head_off) as *mut u32) };

    let t = tail_a.load(Ordering::Relaxed);
    let h = head_a.load(Ordering::Acquire);
    if t.wrapping_sub(h) >= capacity {
        return false;
    }
    let idx = (t % capacity) as usize;
    let slot = unsafe { base.add(ring_off + idx * slot_stride(slot_size)) };
    unsafe {
        (slot as *mut u32).write_unaligned(len_word(len, flags));
        let payload = std::slice::from_raw_parts_mut(slot.add(4), len);
        fill(payload);
    }
    tail_a.store(t.wrapping_add(1), Ordering::Release);
    true
}

/// One Acquire load + one Release store per batch. Returns the number
/// pushed.
///
/// # Safety
/// Same as [`ring_push`]; every `pkt.len() <= slot_size`.
pub(super) unsafe fn ring_push_batch(
    base: *mut u8,
    ring_off: usize,
    tail_off: usize,
    head_off: usize,
    capacity: u32,
    slot_size: u32,
    pkts: &[&[u8]],
) -> usize {
    if pkts.is_empty() {
        return 0;
    }
    let tail_a = unsafe { AtomicU32::from_ptr(base.add(tail_off) as *mut u32) };
    let head_a = unsafe { AtomicU32::from_ptr(base.add(head_off) as *mut u32) };

    let mut t = tail_a.load(Ordering::Relaxed);
    let h = head_a.load(Ordering::Acquire);
    let free = capacity.wrapping_sub(t.wrapping_sub(h));
    let to_push = (free as usize).min(pkts.len());
    if to_push == 0 {
        return 0;
    }

    for pkt in &pkts[..to_push] {
        debug_assert!(pkt.len() <= slot_size as usize);
        let idx = (t % capacity) as usize;
        let slot = unsafe { base.add(ring_off + idx * slot_stride(slot_size)) };
        unsafe {
            (slot as *mut u32).write_unaligned(len_word(pkt.len(), 0));
            std::ptr::copy_nonoverlapping(pkt.as_ptr(), slot.add(4), pkt.len());
        }
        t = t.wrapping_add(1);
    }
    tail_a.store(t, Ordering::Release);
    to_push
}

/// A ring holding something no correct producer and consumer can have written: more
/// unread slots than the ring has, or a record longer than its slot. The cursors and the
/// slots live in memory the peer can write, so a peer that sets the tail (or the head) far
/// off — `head + 2^31` — would otherwise make the consumer pop garbage slots forever, and
/// one that writes a length over the slot would hand up a packet it never sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum RingCorrupt {
    Cursors { head: u32, tail: u32, capacity: u32 },
    Length { len: u32, slot_size: u32 },
}

impl std::fmt::Display for RingCorrupt {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match *self {
            RingCorrupt::Cursors {
                head,
                tail,
                capacity,
            } => write!(
                f,
                "the ring's read cursor is {head} and its write cursor {tail}: {} unread slots \
                 in a ring of {capacity}",
                tail.wrapping_sub(head),
            )?,
            RingCorrupt::Length { len, slot_size } => write!(
                f,
                "a record in the ring says its length is {len} octets but its slot holds {slot_size}"
            )?,
        }
        f.write_str(
            ", which no correct peer writes — the peer corrupted the ring (or is hostile), so the \
             face is closed; restart the peer and let it reconnect",
        )
    }
}

/// The unread slots of a ring, or why the cursors cannot be believed: `h == t` is
/// empty, `t - h <= capacity` is a ring the producer has filled at most, anything else
/// is a cursor the peer wrote.
pub(super) fn ring_unread(h: u32, t: u32, capacity: u32) -> Result<u32, RingCorrupt> {
    let n = t.wrapping_sub(h);
    if n > capacity {
        return Err(RingCorrupt::Cursors {
            head: h,
            tail: t,
            capacity,
        });
    }
    Ok(n)
}

/// The payload length a slot's record word gives, or why it cannot be believed: a length
/// over the slot is one the peer wrote, refused rather than cut to the slot.
pub(super) fn record_len(word: u32, slot_size: u32) -> Result<usize, RingCorrupt> {
    let len = word & RECORD_LEN_MAX;
    if len > slot_size {
        return Err(RingCorrupt::Length { len, slot_size });
    }
    Ok(len as usize)
}

/// `Ok(None)` if empty; `Err` if the cursors or the head record's length are out of range
/// (see [`RingCorrupt`]).
///
/// # Safety
/// Same as [`ring_push`].
pub(super) unsafe fn ring_pop(
    base: *mut u8,
    ring_off: usize,
    tail_off: usize,
    head_off: usize,
    capacity: u32,
    slot_size: u32,
) -> Result<Option<(Bytes, u8)>, RingCorrupt> {
    let tail_a = unsafe { AtomicU32::from_ptr(base.add(tail_off) as *mut u32) };
    let head_a = unsafe { AtomicU32::from_ptr(base.add(head_off) as *mut u32) };

    let h = head_a.load(Ordering::Relaxed);
    let t = tail_a.load(Ordering::Acquire);
    if ring_unread(h, t, capacity)? == 0 {
        return Ok(None);
    }

    let idx = (h % capacity) as usize;
    let slot = unsafe { base.add(ring_off + idx * slot_stride(slot_size)) };

    let word = unsafe { (slot as *const u32).read_unaligned() };
    let len = record_len(word, slot_size)?;
    let data = unsafe { Bytes::copy_from_slice(std::slice::from_raw_parts(slot.add(4), len)) };

    head_a.store(h.wrapping_add(1), Ordering::Release);
    Ok(Some((data, (word >> FLAGS_SHIFT) as u8)))
}

/// **Zero-copy consume:** borrow the head slot's payload in place, run `f` on it,
/// then advance head — no intermediate `Bytes` allocation/`memcpy` (unlike
/// [`ring_pop`]). The borrow is confined to `f`'s execution and head is advanced
/// only after `f` returns, so the single producer cannot overwrite the slot
/// mid-read (it cannot reuse this index until head passes it). `Ok(None)` if empty,
/// and then the closure is left in the `Option` untouched; `Err` if the cursors or the head
/// record's length are out of range.
/// With `refuse_flags`, a head record whose user flags are not 0 is left in place, `f`
/// untouched, and `Ok(Some(Err(flags)))` says so (an NDN path closes its face on it).
///
/// For a consumer that processes-and-discards within `f` (e.g. a renderer, a
/// digest, or a streaming sink) this removes the slot→heap copy. It is NOT for a
/// consumer that must *retain* the bytes past `f` (e.g. forwarding into a PIT/CS,
/// which must own the Data beyond the transient slot) — use [`ring_pop`] there.
///
/// # Safety
/// Same as [`ring_pop`].
#[allow(clippy::too_many_arguments)] // positional ring params, like the other ring_* helpers
pub(super) unsafe fn ring_peek_consume<R, F: FnOnce(&[u8]) -> R>(
    base: *mut u8,
    ring_off: usize,
    tail_off: usize,
    head_off: usize,
    capacity: u32,
    slot_size: u32,
    refuse_flags: bool,
    f: &mut Option<F>,
) -> Result<Option<Result<R, u8>>, RingCorrupt> {
    let tail_a = unsafe { AtomicU32::from_ptr(base.add(tail_off) as *mut u32) };
    let head_a = unsafe { AtomicU32::from_ptr(base.add(head_off) as *mut u32) };

    let h = head_a.load(Ordering::Relaxed);
    let t = tail_a.load(Ordering::Acquire);
    if ring_unread(h, t, capacity)? == 0 {
        return Ok(None);
    }

    let idx = (h % capacity) as usize;
    let slot = unsafe { base.add(ring_off + idx * slot_stride(slot_size)) };
    let word = unsafe { (slot as *const u32).read_unaligned() };
    let flags = (word >> 24) as u8;
    if refuse_flags && flags != 0 {
        return Ok(Some(Err(flags)));
    }
    let len = record_len(word, slot_size)?;
    let out = {
        let view = unsafe { std::slice::from_raw_parts(slot.add(4), len) };
        (f.take().expect("a consume closure is called once"))(view)
    };
    head_a.store(h.wrapping_add(1), Ordering::Release);
    Ok(Some(Ok(out)))
}
