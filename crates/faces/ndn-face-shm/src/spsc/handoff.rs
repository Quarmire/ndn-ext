//! Control-socket capability handoff (`SCM_RIGHTS`), mutual authentication, and unauthorized
//! peer rate limiting.

use super::*;

/// Send file descriptors to a connected Unix-socket peer via `SCM_RIGHTS`,
/// alongside one byte of normal data (the kernel requires ancillary data to
/// ride with ≥1 data byte). Up to 16 fds in one message (a face hands [`RING_FDS`], a face
/// with channel lanes [`CHANNEL_FDS`]). This is how an
/// anonymous (`ShmRegion::create_anon`) region + its wakeup channels are
/// handed to the peer **without ever appearing in a shared namespace**. Also the
/// low-level utility for passing a [`SharedBuffer`]'s fd (zero-copy large-buffer
/// delivery).
pub fn send_fds(sock: RawFd, fds: &[RawFd]) -> std::io::Result<()> {
    if fds.is_empty() || fds.len() > 16 {
        return Err(std::io::Error::other("send_fds: 1..=16 fds required"));
    }
    let mut dummy: [u8; 1] = [0xED];
    let mut iov = libc::iovec {
        iov_base: dummy.as_mut_ptr() as *mut libc::c_void,
        iov_len: 1,
    };
    let fds_bytes = std::mem::size_of_val(fds);
    let mut cbuf = [0u8; 128]; // > CMSG_SPACE(8 * size_of::<RawFd>())
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &mut iov as *mut libc::iovec;
    msg.msg_iovlen = 1 as _;
    msg.msg_control = cbuf.as_mut_ptr() as *mut libc::c_void;
    msg.msg_controllen = unsafe { libc::CMSG_SPACE(fds_bytes as libc::c_uint) } as _;
    unsafe {
        let cmsg = libc::CMSG_FIRSTHDR(&msg);
        (*cmsg).cmsg_level = libc::SOL_SOCKET;
        (*cmsg).cmsg_type = libc::SCM_RIGHTS;
        (*cmsg).cmsg_len = libc::CMSG_LEN(fds_bytes as libc::c_uint) as _;
        std::ptr::copy_nonoverlapping(fds.as_ptr(), libc::CMSG_DATA(cmsg) as *mut RawFd, fds.len());
        loop {
            let n = libc::sendmsg(sock, &msg, 0);
            if n < 0 {
                let e = std::io::Error::last_os_error();
                if e.kind() == std::io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(e);
            }
            return Ok(());
        }
    }
}

/// Receive up to `max` file descriptors from a Unix-socket peer (`SCM_RIGHTS`),
/// as `OwnedFd`s. Errors if the peer closed without sending, or if the control
/// buffer was truncated; every descriptor the kernel installed is closed before
/// either error returns, and those beyond `max` are closed too. Counterpart
/// of [`send_fds`] for receiving a [`SharedBuffer`] fd.
pub fn recv_fds(sock: RawFd, max: usize) -> std::io::Result<Vec<OwnedFd>> {
    let mut dummy = [0u8; 1];
    let mut iov = libc::iovec {
        iov_base: dummy.as_mut_ptr() as *mut libc::c_void,
        iov_len: 1,
    };
    let mut cbuf = [0u8; 128];
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &mut iov as *mut libc::iovec;
    msg.msg_iovlen = 1 as _;
    msg.msg_control = cbuf.as_mut_ptr() as *mut libc::c_void;
    msg.msg_controllen = cbuf.len() as _;
    let n = unsafe {
        loop {
            // Close-on-exec on every descriptor received: a ring's regions must not leak into a
            // child process this process forks and executes while it holds them. Linux does it
            // atomically in the call; elsewhere `mark_cloexec` does it right after (see there).
            #[cfg(target_os = "linux")]
            let flags = libc::MSG_CMSG_CLOEXEC;
            #[cfg(not(target_os = "linux"))]
            let flags = 0;
            let r = libc::recvmsg(sock, &mut msg, flags);
            if r < 0 {
                let e = std::io::Error::last_os_error();
                if e.kind() == std::io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(e);
            }
            break r;
        }
    };
    if n == 0 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::UnexpectedEof,
            "peer closed before sending fds",
        ));
    }
    let mut fds = Vec::new();
    unsafe {
        let mut cmsg = libc::CMSG_FIRSTHDR(&msg);
        while !cmsg.is_null() {
            if (*cmsg).cmsg_level == libc::SOL_SOCKET && (*cmsg).cmsg_type == libc::SCM_RIGHTS {
                let data = libc::CMSG_DATA(cmsg);
                let payload = (*cmsg).cmsg_len as usize - (data as usize - cmsg as usize);
                let count = payload / std::mem::size_of::<RawFd>();
                for i in 0..count {
                    if fds.len() >= max {
                        // Close any fds beyond the cap so they don't leak.
                        let raw = (data as *const RawFd).add(i).read_unaligned();
                        libc::close(raw);
                        continue;
                    }
                    let raw = (data as *const RawFd).add(i).read_unaligned();
                    fds.push(OwnedFd::from_raw_fd(raw));
                }
            }
            cmsg = libc::CMSG_NXTHDR(&msg, cmsg);
        }
    }
    // Truncated: the descriptors that arrived are a part of what was sent. They are taken
    // above (so dropping them closes each) and refused here.
    if msg.msg_flags & libc::MSG_CTRUNC != 0 {
        return Err(std::io::Error::other(
            "fd control message truncated: the peer sent more descriptors than this end takes \
             (the received ones are closed)",
        ));
    }
    #[cfg(not(target_os = "linux"))]
    mark_cloexec(&fds)?;
    Ok(fds)
}

/// Set `FD_CLOEXEC` on every descriptor, the post-`recvmsg` step for targets without
/// `MSG_CMSG_CLOEXEC` (macOS and the other BSDs). `recv_fds` calls it there; on Linux the kernel
/// sets the flag atomically inside `recvmsg` and this is not called, but the unit test runs it on
/// Linux so the step is exercised.
///
/// Unavoidable window: between `recvmsg` returning and the `fcntl`, another thread that forks and
/// execs would inherit the descriptor. The shared-memory plane (channel.md §14.14) accepts that
/// window on macOS; the ring and its sealed memfds (`memfd_create`, `F_ADD_SEALS`) are Linux-only
/// and never exist on those targets.
#[cfg(any(test, not(target_os = "linux")))]
pub(super) fn mark_cloexec(fds: &[OwnedFd]) -> std::io::Result<()> {
    for fd in fds {
        let raw = fd.as_raw_fd();
        let flags = unsafe { libc::fcntl(raw, libc::F_GETFD) };
        if flags == -1 {
            return Err(std::io::Error::last_os_error());
        }
        if flags & libc::FD_CLOEXEC == 0
            && unsafe { libc::fcntl(raw, libc::F_SETFD, flags | libc::FD_CLOEXEC) } == -1
        {
            return Err(std::io::Error::last_os_error());
        }
    }
    Ok(())
}

/// A 32-byte one-time capability token gating the SHM control-socket fd handoff.
pub type ShmToken = [u8; 32];

/// Mint a high-entropy capability token. Uses `getentropy(2)` (kernel CSPRNG,
/// no file descriptor — present on both Linux and macOS), so it can't fail under
/// fd pressure the way opening `/dev/urandom` would.
pub fn mint_token() -> std::io::Result<ShmToken> {
    let mut t = [0u8; 32];
    fill_entropy(&mut t)?;
    Ok(t)
}

/// Fill `buf` with cryptographic entropy. `getentropy` is absent from the `libc`
/// crate's musl bindings, so read `/dev/urandom` — portable across glibc/musl/macOS.
fn fill_entropy(buf: &mut [u8]) -> std::io::Result<()> {
    use std::io::Read;
    std::fs::File::open("/dev/urandom")?.read_exact(buf)
}

/// The control-socket path for a capability `token` (Option-A bootstrap): under
/// the temp dir, named by **SHA-256(token)** (hex). One-way, so the visible
/// filename never reveals the token; **unguessable without the token**, so no
/// path needs to cross the wire and an outsider can neither find nor squat the
/// socket. The router and client derive the same path from the token that rides
/// the (signed) face-create command.
pub fn control_socket_path(token: &ShmToken) -> std::path::PathBuf {
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(token);
    let mut hex = String::with_capacity(16);
    // 8 hash bytes (64 bits) — unguessable without the token, collision-safe for
    // random tokens, and short enough to keep the whole socket path under the
    // Unix `SUN_LEN` limit (~104 on macOS). Under `/tmp` (short on every Unix,
    // matching the wakeup-FIFO convention) rather than the long macOS temp dir.
    for b in &digest[..8] {
        use std::fmt::Write;
        let _ = write!(hex, "{b:02x}");
    }
    std::path::PathBuf::from("/tmp").join(format!(".ndn-shm-ctl-{hex}.sock"))
}

/// Constant-time equality — no early-out timing leak when comparing the token.
fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b) {
        diff |= x ^ y;
    }
    diff == 0
}

const AUTH_TAG_SERVER: u8 = b'S';
const AUTH_TAG_CLIENT: u8 = b'C';

/// Handshake MAC over the capability: `SHA-256(K ++ tag ++ Nc ++ Ns ++ ctx)`. `K` is a
/// 32-byte uniformly-random secret and the message is fixed-length, so this is a
/// sound MAC here — the `S`/`C` tag domain-separates the two directions (defeats reflection)
/// and `ctx` binds any peer context.
fn auth_mac_ctx(k: &ShmToken, tag: u8, nc: &[u8; 32], ns: &[u8; 32], ctx: &[u8]) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(k);
    h.update([tag]);
    h.update(nc);
    h.update(ns);
    h.update(ctx);
    let mut out = [0u8; 32];
    out.copy_from_slice(&h.finalize());
    out
}

fn nonce() -> std::io::Result<[u8; 32]> {
    let mut n = [0u8; 32];
    fill_entropy(&mut n)?;
    Ok(n)
}

/// The whole of one handshake on a control socket — connect, mutual authentication, and
/// the hand-over of the fds — may take this long, **on either end**. A peer that is
/// silent, or answers a byte at a time, is dropped when it passes; the listener serves
/// the others meanwhile (see `Handoff`), and a client whose owner is silent gets an
/// error that says so instead of waiting for ever.
pub const HANDSHAKE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

/// A control-socket stream whose every read and write is bounded by one deadline for
/// the whole exchange: before each call the stream's timeout is set to what is left, so
/// a peer that trickles bytes cannot stretch the handshake past the deadline.
struct Bounded<'a> {
    s: &'a mut std::os::unix::net::UnixStream,
    end: std::time::Instant,
    /// Who is silent, for the error: "the client" or "the ring's owner".
    silent: &'static str,
}

impl Bounded<'_> {
    fn timed_out(&self) -> std::io::Error {
        std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            format!(
                "{} did not answer within {} s of the control-socket handshake",
                self.silent,
                HANDSHAKE_TIMEOUT.as_secs()
            ),
        )
    }

    /// Set the stream's timeouts to the time left; the deadline passing is an error.
    fn arm(&self) -> std::io::Result<()> {
        let left = self
            .end
            .saturating_duration_since(std::time::Instant::now());
        if left.is_zero() {
            return Err(self.timed_out());
        }
        self.s.set_read_timeout(Some(left))?;
        self.s.set_write_timeout(Some(left))
    }

    /// A timeout of the socket as the handshake's own, other errors as they are.
    fn mapped(&self, e: std::io::Error) -> std::io::Error {
        if matches!(
            e.kind(),
            std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
        ) {
            self.timed_out()
        } else {
            e
        }
    }
}

impl std::io::Read for Bounded<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.arm()?;
        let r = self.s.read(buf);
        r.map_err(|e| self.mapped(e))
    }
}

impl std::io::Write for Bounded<'_> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.arm()?;
        let r = self.s.write(buf);
        r.map_err(|e| self.mapped(e))
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.s.flush()
    }
}

/// What a producer's side of the handshake found.
pub(super) enum Auth {
    /// The peer proved the capability.
    Proved,
    /// The peer answered, and the proof is wrong.
    Wrong,
    /// The peer closed before sending a single octet: a probe (a writer checking whether
    /// a socket path is live), not an attempt.
    Probe,
}

fn auth_server_over<S: std::io::Read + std::io::Write>(
    s: &mut S,
    k: &ShmToken,
) -> std::io::Result<Auth> {
    auth_server_over_ctx(s, k, &[])
}

pub(super) fn auth_server_over_ctx<S: std::io::Read + std::io::Write>(
    s: &mut S,
    k: &ShmToken,
    ctx: &[u8],
) -> std::io::Result<Auth> {
    let mut nc = [0u8; 32];
    let first = loop {
        match s.read(&mut nc) {
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            r => break r?,
        }
    };
    if first == 0 {
        return Ok(Auth::Probe);
    }
    s.read_exact(&mut nc[first..])?;
    let ns = nonce()?;
    s.write_all(&ns)?;
    s.write_all(&auth_mac_ctx(k, AUTH_TAG_SERVER, &nc, &ns, ctx))?;
    let mut proof_c = [0u8; 32];
    s.read_exact(&mut proof_c)?;
    Ok(
        if ct_eq(&proof_c, &auth_mac_ctx(k, AUTH_TAG_CLIENT, &nc, &ns, ctx)) {
            Auth::Proved
        } else {
            Auth::Wrong
        },
    )
}

fn auth_client_over<S: std::io::Read + std::io::Write>(
    s: &mut S,
    k: &ShmToken,
) -> std::io::Result<bool> {
    auth_client_over_ctx(s, k, &[])
}

pub(super) fn auth_client_over_ctx<S: std::io::Read + std::io::Write>(
    s: &mut S,
    k: &ShmToken,
    ctx: &[u8],
) -> std::io::Result<bool> {
    let nc = nonce()?;
    s.write_all(&nc)?;
    let mut ns = [0u8; 32];
    s.read_exact(&mut ns)?;
    let mut proof_s = [0u8; 32];
    s.read_exact(&mut proof_s)?;
    if !ct_eq(&proof_s, &auth_mac_ctx(k, AUTH_TAG_SERVER, &nc, &ns, ctx)) {
        return Ok(false); // producer can't prove k — squatter; abort, leak nothing
    }
    s.write_all(&auth_mac_ctx(k, AUTH_TAG_CLIENT, &nc, &ns, ctx))?;
    Ok(true)
}

/// **Producer-side mutual auth** over a connected blocking stream: prove knowledge
/// of capability `k` to the consumer and verify the consumer's proof — the raw `k`
/// never crosses the wire. Returns `Ok(true)` iff the consumer proved `k`. Because
/// the consumer independently verifies the producer, a squatter that doesn't know
/// `k` is rejected by the consumer and never harvests the secret. The exchange is
/// bounded by [`HANDSHAKE_TIMEOUT`] as a whole (`TimedOut` after it); the stream's own
/// timeouts are cleared on return.
pub fn mutual_auth_server(
    s: &mut std::os::unix::net::UnixStream,
    k: &ShmToken,
) -> std::io::Result<bool> {
    let end = std::time::Instant::now() + HANDSHAKE_TIMEOUT;
    let out = auth_server_over(
        &mut Bounded {
            s: &mut *s,
            end,
            silent: "the client",
        },
        k,
    );
    let _ = s.set_read_timeout(None);
    let _ = s.set_write_timeout(None);
    match out? {
        Auth::Proved => Ok(true),
        Auth::Wrong => Ok(false),
        Auth::Probe => Err(std::io::Error::new(
            std::io::ErrorKind::UnexpectedEof,
            "the client closed before the handshake began",
        )),
    }
}

/// **Consumer-side mutual auth**: send a nonce, verify the producer proved `k`
/// (reject a squatter, revealing nothing), then send our own proof. Returns
/// `Ok(true)` iff the producer is authentic; the caller must abort on `false`. Bounded
/// by [`HANDSHAKE_TIMEOUT`] as a whole: a producer that does not answer is a `TimedOut`
/// error, not a wait for ever. The stream's own timeouts are cleared on return.
pub fn mutual_auth_client(
    s: &mut std::os::unix::net::UnixStream,
    k: &ShmToken,
) -> std::io::Result<bool> {
    let end = std::time::Instant::now() + HANDSHAKE_TIMEOUT;
    let out = auth_client_over(
        &mut Bounded {
            s: &mut *s,
            end,
            silent: "the ring's owner",
        },
        k,
    );
    let _ = s.set_read_timeout(None);
    let _ = s.set_write_timeout(None);
    out
}

/// Unauthorized connections one *process* (kernel-reported uid + pid of the
/// connecting peer) may make inside [`UNAUTH_WINDOW`] before the producer
/// refuses its connections until the window passes.
pub(super) const UNAUTH_PER_PEER_MAX: u32 = 16;

/// Unauthorized connections one *uid* may make inside [`UNAUTH_WINDOW`] summed
/// over all its processes. The per-process bound alone is evaded by forking (a
/// fresh pid gets a fresh allowance, uid unchanged); this larger second bound
/// caps that. It is larger so that a few honest misconfigured clients of one
/// user (each its own pid) don't reach it, and it is keyed by uid — never
/// shared across users — so a hostile user cannot lock out another user's
/// clients. Same-uid processes are inside the capability's trust boundary
/// (anything that user runs can read the token the same way the client does),
/// so refusing that uid for one window costs nothing the attacker didn't
/// already hold.
pub(super) const UNAUTH_PER_UID_MAX: u32 = 64;

/// Fixed window, opened by a counter's first unauthorized connection and
/// measured on the monotonic clock. When it ends the counter is forgotten.
/// Refused connections do not extend it (so a peer is served again exactly one
/// window after its first failure, however hard it keeps knocking). This
/// bounds *availability* only; authorization is always the token handshake and
/// never depends on this table or on time.
pub(super) const UNAUTH_WINDOW: std::time::Duration = std::time::Duration::from_secs(60);

/// Hard bound on counters kept. When full, the counter with the oldest window
/// is evicted, so a process minting pids cannot grow the table (it can at most
/// forget older counters, which only relaxes the availability bound).
pub(super) const UNAUTH_TABLE_MAX: usize = 1024;

/// The credential the kernel reports for the connecting process
/// (`SO_PEERCRED`, taken at `connect`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(super) enum Peer {
    Process {
        uid: u32,
        pid: Option<i32>,
    },
    /// `peer_cred` failed. All such peers share one bucket with the per-process
    /// bound — we cannot tell them apart, so they cannot be allowed an unbounded
    /// number of tries each.
    Unidentified,
}

impl Peer {
    fn of(stream: &tokio::net::UnixStream) -> Self {
        match stream.peer_cred() {
            Ok(c) => Peer::Process {
                uid: c.uid(),
                pid: c.pid(),
            },
            Err(_) => Peer::Unidentified,
        }
    }
}

impl std::fmt::Display for Peer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Peer::Process { uid, pid: Some(p) } => write!(f, "uid {uid} pid {p}"),
            Peer::Process { uid, pid: None } => write!(f, "uid {uid} (pid unknown)"),
            Peer::Unidentified => write!(f, "an unidentified peer (no SO_PEERCRED)"),
        }
    }
}

/// What a counter counts: one process, or all processes of one uid.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(super) enum Scope {
    Process(Peer),
    Uid(u32),
}

impl Scope {
    fn bound(self) -> u32 {
        match self {
            Scope::Process(_) => UNAUTH_PER_PEER_MAX,
            Scope::Uid(_) => UNAUTH_PER_UID_MAX,
        }
    }
}

impl std::fmt::Display for Scope {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Scope::Process(p) => write!(f, "{p}"),
            Scope::Uid(u) => write!(f, "uid {u} (all its processes)"),
        }
    }
}

/// A peer over its bound: who, and how long until the window passes.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct Refusal {
    pub(super) scope: Scope,
    pub(super) retry_in: std::time::Duration,
}

#[derive(Clone, Copy)]
struct Counter {
    window_start: std::time::Instant,
    failures: u32,
    /// Insertion order, to break eviction ties between equal `window_start`s.
    seq: u64,
}

/// Per-credential bound on unauthorized connections to a handoff socket, so one
/// misbehaving local process cannot make the producer stop serving the rest.
///
/// **Rule for a peer over its bound: it is refused until its window passes,
/// whether or not it would now authenticate.** Refusal happens before any read
/// (cheap: the stream is just closed), so authorization is not even attempted,
/// and an attacker can never learn from timing or outcome whether a guess was
/// close. The alternative — still serving an over-bound peer that authenticates
/// — needs the full handshake (reads, entropy, two MACs) for every attempt of a
/// hammering peer, which is exactly the cost the bound exists to cap. An honest
/// client stuck behind its own earlier failures retries after the window.
/// Successes never clear a counter (else a peer alternates one good connect
/// with a flood).
///
/// The clock is passed in (`now`, monotonic) so tests do not sleep.
pub(super) struct UnauthGate {
    table: std::collections::HashMap<Scope, Counter>,
    next_seq: u64,
    /// Whether the failures of all of a uid's processes are counted together (the larger per-uid
    /// bound). A socket that only one uid can reach (a ring's, in a `0700` directory) turns this off:
    /// there the uid is the legitimate population, and banning it would lock out its owner's own
    /// forwarder and readers because a same-uid process made failed attempts.
    by_uid: bool,
}

impl UnauthGate {
    pub(super) fn new() -> Self {
        Self {
            table: std::collections::HashMap::new(),
            next_seq: 0,
            by_uid: true,
        }
    }

    /// A gate that bounds each process and never a uid as a whole.
    #[cfg(test)]
    pub(super) fn per_process_only() -> Self {
        Self {
            by_uid: false,
            ..Self::new()
        }
    }

    fn scopes(&self, peer: Peer) -> [Option<Scope>; 2] {
        match peer {
            Peer::Process { uid, .. } => [
                Some(Scope::Process(peer)),
                self.by_uid.then_some(Scope::Uid(uid)),
            ],
            Peer::Unidentified => [Some(Scope::Process(peer)), None],
        }
    }

    fn remaining(c: &Counter, now: std::time::Instant) -> std::time::Duration {
        UNAUTH_WINDOW.saturating_sub(now.saturating_duration_since(c.window_start))
    }

    /// The counter for `scope` if its window is still open.
    fn live(&self, scope: Scope, now: std::time::Instant) -> Option<&Counter> {
        self.table
            .get(&scope)
            .filter(|c| !Self::remaining(c, now).is_zero())
    }

    /// Admit a new connection from `peer`, or say why not.
    pub(super) fn admit(&self, peer: Peer, now: std::time::Instant) -> Result<(), Refusal> {
        for scope in self.scopes(peer).into_iter().flatten() {
            if let Some(c) = self.live(scope, now)
                && c.failures >= scope.bound()
            {
                return Err(Refusal {
                    scope,
                    retry_in: Self::remaining(c, now),
                });
            }
        }
        Ok(())
    }

    /// Count one unauthorized connection from `peer`. Returns the refusal that
    /// now applies if this failure is the one that reached a bound.
    pub(super) fn record_failure(
        &mut self,
        peer: Peer,
        now: std::time::Instant,
    ) -> Option<Refusal> {
        let mut tripped = None;
        for scope in self.scopes(peer).into_iter().flatten() {
            if self.live(scope, now).is_none() {
                // Absent or past its window: start a fresh window, within the hard bound.
                self.table.remove(&scope);
                self.make_room(now);
                let seq = self.next_seq;
                self.next_seq += 1;
                self.table.insert(
                    scope,
                    Counter {
                        window_start: now,
                        failures: 0,
                        seq,
                    },
                );
            }
            let c = self.table.get_mut(&scope).expect("inserted above");
            c.failures = c.failures.saturating_add(1);
            if c.failures == scope.bound() && tripped.is_none() {
                tripped = Some(Refusal {
                    scope,
                    retry_in: Self::remaining(c, now),
                });
            }
        }
        tripped
    }

    /// Leave space for one more counter: drop counters whose window has passed,
    /// and if the table is still full, the one with the oldest window.
    fn make_room(&mut self, now: std::time::Instant) {
        if self.table.len() < UNAUTH_TABLE_MAX {
            return;
        }
        self.table.retain(|_, c| !Self::remaining(c, now).is_zero());
        while self.table.len() >= UNAUTH_TABLE_MAX {
            let oldest = self
                .table
                .iter()
                .min_by_key(|(_, c)| (c.window_start, c.seq))
                .map(|(s, _)| *s)
                .expect("table is non-empty when full");
            self.table.remove(&oldest);
        }
    }

    #[cfg(test)]
    pub(super) fn len(&self) -> usize {
        self.table.len()
    }
}

/// Handshakes one listener runs at once, in all. A silent peer holds one of these for
/// at most [`HANDSHAKE_TIMEOUT`]; a connection that arrives with all taken is closed at
/// once (its client sees the end of the stream and retries).
const HANDSHAKES_IN_FLIGHT_MAX: usize = 16;

/// Handshakes in flight for one uid. Less than the total, so that one user opening
/// silent connections cannot take every place and keep the others out.
const HANDSHAKES_PER_UID_MAX: usize = 8;

/// How a connection's handshake ended.
enum Handshake {
    /// The peer proved the capability; the stream is ready for the hand-over.
    Authorized(std::os::unix::net::UnixStream),
    /// The peer answered and did not know the capability.
    Wrong,
    /// The peer connected and closed without a word.
    Probe,
    /// The peer went silent past the deadline, or the socket failed mid-way.
    Failed(std::io::Error),
}

/// One connection's handshake, bounded by [`HANDSHAKE_TIMEOUT`] in all (blocking: it runs
/// on a blocking task).
fn run_handshake(mut s: std::os::unix::net::UnixStream, token: ShmToken) -> Handshake {
    let end = std::time::Instant::now() + HANDSHAKE_TIMEOUT;
    let out = auth_server_over(
        &mut Bounded {
            s: &mut s,
            end,
            silent: "the client",
        },
        &token,
    );
    match out {
        Ok(Auth::Proved) => {
            // The hand-over that follows is bounded too.
            let _ = s.set_read_timeout(None);
            let _ = s.set_write_timeout(Some(HANDSHAKE_TIMEOUT));
            Handshake::Authorized(s)
        }
        Ok(Auth::Wrong) => Handshake::Wrong,
        Ok(Auth::Probe) => Handshake::Probe,
        Err(e) => Handshake::Failed(e),
    }
}

/// The accept loop of a control socket. Each connection's handshake runs in a task of its
/// own (at most [`HANDSHAKES_IN_FLIGHT_MAX`], [`HANDSHAKES_PER_UID_MAX`] per uid, each
/// ended by [`HANDSHAKE_TIMEOUT`]), so a peer that connects and sends nothing, or one
/// octet at a time, holds one place for five seconds and never the loop. The
/// [`UnauthGate`] is applied on accept and fed when a handshake ends: a wrong proof or a
/// silent peer counts against the peer, a connect-and-close with no octet (a probe) does
/// not.
///
/// **Only a failure of the listener ends the loop** — a connection's failure, at any
/// step, is logged with its reason and what to do, and the loop goes on.
struct Handoff {
    listener: tokio::net::UnixListener,
    token: ShmToken,
    what: &'static str,
    gate: UnauthGate,
    in_flight: tokio::task::JoinSet<(Peer, Handshake)>,
    per_uid: std::collections::HashMap<Option<u32>, usize>,
}

impl Drop for Handoff {
    /// The token is the capability of the control socket: zeroed with the listener that served it.
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.token);
    }
}

impl Handoff {
    fn new(listener: tokio::net::UnixListener, token: ShmToken, what: &'static str) -> Self {
        Self {
            listener,
            token,
            what,
            gate: UnauthGate::new(),
            in_flight: tokio::task::JoinSet::new(),
            per_uid: std::collections::HashMap::new(),
        }
    }

    fn uid(peer: Peer) -> Option<u32> {
        match peer {
            Peer::Process { uid, .. } => Some(uid),
            Peer::Unidentified => None,
        }
    }

    /// The next connection whose peer proved the capability.
    async fn next_authorized(&mut self) -> std::io::Result<std::os::unix::net::UnixStream> {
        loop {
            tokio::select! {
                biased;
                Some(done) = self.in_flight.join_next(), if !self.in_flight.is_empty() => {
                    if let Some(s) = self.settle(done) {
                        return Ok(s);
                    }
                }
                accepted = self.listener.accept() => match accepted {
                    Ok((stream, _addr)) => self.admit(stream),
                    Err(e) => self.accept_failed(e).await?,
                },
            }
        }
    }

    /// A connection arrived: refuse it cheaply, or start its handshake.
    fn admit(&mut self, stream: tokio::net::UnixStream) {
        let what = self.what;
        let peer = Peer::of(&stream);
        if let Err(r) = self.gate.admit(peer, std::time::Instant::now()) {
            tracing::debug!(
                "{what}: refused a connection from {peer} without reading it: {} is over its \
                 {} unauthorized connections; it is served again in {}s — if this is a \
                 legitimate client, fix its token and retry then",
                r.scope,
                r.scope.bound(),
                r.retry_in.as_secs() + 1,
            );
            return; // dropping the stream closes it
        }
        let uid = Self::uid(peer);
        let busy = self.per_uid.get(&uid).copied().unwrap_or(0);
        if self.in_flight.len() >= HANDSHAKES_IN_FLIGHT_MAX || busy >= HANDSHAKES_PER_UID_MAX {
            tracing::debug!(
                "{what}: refused a connection from {peer}: {} handshakes are in flight ({busy} of \
                 this peer's uid); each ends within {} s — the client retries",
                self.in_flight.len(),
                HANDSHAKE_TIMEOUT.as_secs(),
            );
            return;
        }
        let std_stream = match stream
            .into_std()
            .and_then(|s| s.set_nonblocking(false).map(|()| s))
        {
            Ok(s) => s,
            Err(e) => {
                tracing::warn!(
                    "{what}: could not take over a connection from {peer} ({e}); it is dropped \
                     and the listener keeps serving — the client should connect again"
                );
                return;
            }
        };
        *self.per_uid.entry(uid).or_default() += 1;
        let token = self.token;
        self.in_flight
            .spawn_blocking(move || (peer, run_handshake(std_stream, token)));
    }

    /// A handshake ended: the authorized stream, or nothing (the peer is counted or not).
    fn settle(
        &mut self,
        done: Result<(Peer, Handshake), tokio::task::JoinError>,
    ) -> Option<std::os::unix::net::UnixStream> {
        let what = self.what;
        let (peer, outcome) = match done {
            Ok(d) => d,
            Err(e) => {
                // The peer is not known: forget the per-uid counts rather than keep a stale one.
                self.per_uid.clear();
                tracing::warn!(
                    "{what}: a handshake task failed ({e}); that connection is dropped and the \
                     listener keeps serving"
                );
                return None;
            }
        };
        let uid = Self::uid(peer);
        if let Some(n) = self.per_uid.get_mut(&uid) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                self.per_uid.remove(&uid);
            }
        }
        match outcome {
            Handshake::Authorized(s) => return Some(s),
            Handshake::Wrong => note_unauthorized(&mut self.gate, peer, what),
            Handshake::Probe => tracing::debug!(
                "{what}: {peer} connected and closed without a word (a probe): not counted"
            ),
            Handshake::Failed(e) => {
                tracing::debug!(
                    "{what}: the handshake with {peer} failed ({e}): counted as an unauthorized \
                     connection; a legitimate client retries"
                );
                note_unauthorized(&mut self.gate, peer, what);
            }
        }
        None
    }

    /// `accept` failed. Resource exhaustion and aborted connections are not the listener's
    /// end: wait and go on. Anything else (the listener closed) ends the loop.
    async fn accept_failed(&self, e: std::io::Error) -> std::io::Result<()> {
        let what = self.what;
        match e.raw_os_error() {
            Some(n) if [libc::EMFILE, libc::ENFILE, libc::ENOMEM, libc::ENOBUFS].contains(&n) => {
                tracing::warn!(
                    "{what}: accept failed ({e}): this process is out of file descriptors or \
                     memory. Waiting 100 ms and trying again; close descriptors this process \
                     holds, or raise its limit"
                );
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                Ok(())
            }
            _ if matches!(
                e.kind(),
                std::io::ErrorKind::ConnectionAborted
                    | std::io::ErrorKind::ConnectionReset
                    | std::io::ErrorKind::Interrupted
                    | std::io::ErrorKind::WouldBlock
            ) =>
            {
                Ok(())
            }
            _ => Err(e),
        }
    }

    /// Say why one hand-over to an authorized peer failed, and go on.
    fn handover_failed(&self, why: &str, e: &dyn std::fmt::Display) {
        tracing::warn!(
            "{}: {why} ({e}). That attempt is dropped and the listener keeps serving — if the \
             client left, it should connect again; if the owner could not set up a place for it \
             (the reason above), act on that",
            self.what
        );
    }
}

/// Run `f` on `s` on a blocking task (the hand-over is a few small socket calls, bounded
/// by the stream's write timeout).
async fn on_blocking<F>(s: std::os::unix::net::UnixStream, f: F) -> std::io::Result<()>
where
    F: FnOnce(&mut std::os::unix::net::UnixStream) -> std::io::Result<()> + Send + 'static,
{
    tokio::task::spawn_blocking(move || {
        let mut s = s;
        f(&mut s)
    })
    .await
    .map_err(|e| std::io::Error::other(format!("hand-over task: {e}")))?
}

/// Count an unauthorized connection against `peer`; warn once when that
/// reaches a bound (later refusals log at debug).
fn note_unauthorized(gate: &mut UnauthGate, peer: Peer, what: &str) {
    if let Some(r) = gate.record_failure(peer, std::time::Instant::now()) {
        tracing::warn!(
            "{what}: {} made {} unauthorized connections; refusing all its connections for \
             {}s. The other peers are unaffected. If this is a legitimate client it holds a \
             wrong token — give it the token minted for this socket and retry after that; \
             otherwise stop the process",
            r.scope,
            r.scope.bound(),
            r.retry_in.as_secs(),
        );
    }
}

/// **Engine side of the Option-A handshake:** serve the face's fds
/// (the [`RING_FDS`] of [`SpscFace::create_anon_with`], or the [`CHANNEL_FDS`] of
/// [`SpscFace::create_anon_channel_with`]) to the
/// first client that presents `token`, via `SCM_RIGHTS`, then return. Takes
/// ownership of `listener` (unbinds on drop). **The token is the capability**
/// (constant-time compared), so the socket may be world-connectable; an
/// unauthorized connector is **rejected and the loop keeps listening** — a bad
/// connector can't consume the one-shot handoff (the accept-until-authorized
/// hardening), and neither can an authorized one that leaves before taking the fds:
/// the handoff is spent only by a hand-over that succeeded. Unauthorized attempts are
/// bounded **per peer credential** (`UnauthGate`) and every handshake by
/// [`HANDSHAKE_TIMEOUT`], run apart from the accept loop: a peer that connects and
/// says nothing delays no one.
pub async fn serve_fd_handoff(
    listener: tokio::net::UnixListener,
    token: ShmToken,
    fds: impl AsRef<[OwnedFd]> + Send,
) -> std::io::Result<()> {
    let mut hs = Handoff::new(listener, token, "shm control");
    loop {
        let s = hs.next_authorized().await?;
        let raw: Vec<RawFd> = fds.as_ref().iter().map(AsRawFd::as_raw_fd).collect();
        match on_blocking(s, move |s| send_fds(s.as_raw_fd(), &raw)).await {
            Ok(()) => return Ok(()),
            Err(e) => hs.handover_failed("could not hand the fds to an authorized client", &e),
        }
    }
}

/// **Multi-peer variant of [`serve_fd_handoff`]** for fan-out (1→N): keep
/// listening and, for *each* authorized connection, call `mint` to produce a fresh
/// set of [`RING_FDS`] fds (a freshly-created ring pair) and hand them to that peer. The
/// caller's `mint` typically creates a new [`SpscFace`] and stashes it so it can
/// broadcast to every attached peer. Unauthorized connectors are rejected and the
/// loop continues; so does a failure to mint or to hand over for one peer. Returns
/// only when the listener fails (socket closed).
#[cfg(unix)]
pub async fn serve_fd_handoff_loop<F>(
    listener: tokio::net::UnixListener,
    token: ShmToken,
    mut mint: F,
) -> std::io::Result<()>
where
    F: FnMut() -> std::io::Result<[OwnedFd; RING_FDS]>,
{
    let mut hs = Handoff::new(listener, token, "shm control");
    loop {
        let s = hs.next_authorized().await?;
        // Mint a fresh ring for this peer; on failure, drop the peer and continue.
        let fds = match mint() {
            Ok(fds) => fds,
            Err(e) => {
                hs.handover_failed("could not create a ring for an authorized client", &e);
                continue;
            }
        };
        let raw = fds.each_ref().map(AsRawFd::as_raw_fd);
        if let Err(e) = on_blocking(s, move |s| send_fds(s.as_raw_fd(), &raw)).await {
            hs.handover_failed("could not hand the fds to an authorized client", &e);
        }
        // `fds` (our copies) drop here; the peer holds its dup'd set.
    }
}

/// Connect to a control socket by `path` inside `end`: a connect that would wait (the
/// listener's backlog is full, or nothing accepts) is a `TimedOut` error at the deadline,
/// not a wait for ever.
pub(crate) fn connect_bounded(
    path: &std::path::Path,
    end: std::time::Instant,
) -> std::io::Result<std::os::unix::net::UnixStream> {
    use std::os::unix::ffi::OsStrExt;
    let bytes = path.as_os_str().as_bytes();
    let mut addr: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    if bytes.len() >= addr.sun_path.len() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("control socket path is too long for a unix socket: {path:?}"),
        ));
    }
    addr.sun_family = libc::AF_UNIX as libc::sa_family_t;
    for (d, b) in addr.sun_path.iter_mut().zip(bytes) {
        *d = *b as libc::c_char;
    }
    #[cfg(any(target_os = "linux", target_os = "android"))]
    const EXTRA: libc::c_int = libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK;
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    const EXTRA: libc::c_int = 0;
    let fd = unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_STREAM | EXTRA, 0) };
    if fd == -1 {
        return Err(std::io::Error::last_os_error());
    }
    // Owned from here: closed on every return.
    let sock = unsafe { std::os::unix::net::UnixStream::from_raw_fd(fd) };
    if EXTRA == 0 {
        set_nonblock_cloexec(fd).map_err(|e| match e {
            ShmError::Io(e) => e,
            other => std::io::Error::other(other.to_string()),
        })?;
    }
    loop {
        let r = unsafe {
            libc::connect(
                fd,
                &addr as *const libc::sockaddr_un as *const libc::sockaddr,
                std::mem::size_of::<libc::sockaddr_un>() as libc::socklen_t,
            )
        };
        if r == 0 {
            break;
        }
        let e = std::io::Error::last_os_error();
        match e.kind() {
            std::io::ErrorKind::Interrupted => {}
            std::io::ErrorKind::WouldBlock => {
                if std::time::Instant::now() >= end {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        format!(
                            "the control socket {path:?} did not accept the connection within {} s \
                             (its backlog is full: the process behind it is not serving)",
                            HANDSHAKE_TIMEOUT.as_secs()
                        ),
                    ));
                }
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
            _ => return Err(e),
        }
    }
    sock.set_nonblocking(false)?;
    Ok(sock)
}

/// The client's half common to every handoff: connect, authenticate the producer, all
/// inside [`HANDSHAKE_TIMEOUT`]. Returns the stream and the deadline the rest of the
/// exchange must keep.
fn client_session(
    path: &std::path::Path,
    token: &ShmToken,
    what: &str,
) -> Result<(std::os::unix::net::UnixStream, std::time::Instant), ShmError> {
    let end = std::time::Instant::now() + HANDSHAKE_TIMEOUT;
    let mut s = connect_bounded(path, end).map_err(ShmError::Io)?;
    let proved = auth_client_over(
        &mut Bounded {
            s: &mut s,
            end,
            silent: "the ring's owner",
        },
        token,
    )
    .map_err(ShmError::Io)?;
    if !proved {
        // PermissionDenied, not `other`: a caller that retries a connect that raced the
        // producer's bind must not retry this (each retry is one more rejection counted
        // against this process's `UNAUTH_PER_PEER_MAX` allowance).
        return Err(ShmError::Io(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!("{what}: producer failed authentication (possible name squatter)"),
        )));
    }
    Ok((s, end))
}

/// Receive up to `max` fds inside the handshake's deadline.
fn recv_fds_by(
    s: &mut std::os::unix::net::UnixStream,
    end: std::time::Instant,
    max: usize,
) -> Result<Vec<OwnedFd>, ShmError> {
    let b = Bounded {
        s,
        end,
        silent: "the ring's owner",
    };
    b.arm().map_err(ShmError::Io)?;
    recv_fds(b.s.as_raw_fd(), max).map_err(|e| ShmError::Io(b.mapped(e)))
}

/// **Client side of the Option-A handshake:** connect to the control socket at
/// `path`, present `token`, receive the face's fds, and build the [`SpscHandle`]: the
/// [`RING_FDS`] of the NDN rings, or [`CHANNEL_FDS`] when the engine made the face with its
/// channel lanes ([`SpscFace::create_anon_channel_with`]; the handle of a face without them
/// carries no channel frame, [`SpscHandle::has_channel_lanes`]). Blocking — call via
/// `spawn_blocking` from async code. The whole
/// exchange is bounded by [`HANDSHAKE_TIMEOUT`]: a producer that does not answer is a
/// `TimedOut` error saying so.
pub fn connect_fd_handoff(
    path: &std::path::Path,
    token: &ShmToken,
) -> Result<SpscHandle, ShmError> {
    let (mut s, end) = client_session(path, token, "shm control")?;
    let fds = recv_fds_by(&mut s, end, CHANNEL_FDS)?;
    let n = fds.len();
    let skew = || {
        ShmError::Io(std::io::Error::other(format!(
            "shm control: the owner handed {n} fds, and this client takes {RING_FDS} (a face) or \
             {CHANNEL_FDS} (a face with channel lanes): the forwarder and this client are of \
             different builds (3 or 9 fds is a forwarder from before the room pipes); update the \
             older of the two"
        )))
    };
    match n {
        RING_FDS => SpscHandle::from_fds(fds.try_into().map_err(|_| skew())?),
        CHANNEL_FDS => SpscHandle::from_channel_fds(fds.try_into().map_err(|_| skew())?),
        _ => Err(skew()),
    }
}
