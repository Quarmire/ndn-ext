//! One UDP socket for this device's QUIC links: it dials, and (when the
//! device listens) accepts, with this device's NDN key as its TLS identity.
//! The same socket sends and receives the probes of direct-path punches,
//! and a socket that does not listen accepts the direct paths of a punch
//! from the punched device's candidate addresses only, while that punch
//! runs.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError, Weak};
use std::time::{Duration, Instant};

use rustls::crypto::CryptoProvider;
use sha2::{Digest, Sha256};

use crate::key::{KeyFingerprint, LinkKey, LinkKeySource};
use crate::link::{Direction, Handshaken, LinkError};
use crate::message::{CloseReason, PathSession};
use crate::probe::{ProbeSocket, ProbeTap, ProbeWatch};
use crate::socket::LinkSocket;
use crate::verify::{DialerKeyVerifier, KeyResolver, ListenerKeyVerifier, Presented};

/// ALPN of the link protocol. A listener speaking anything else (an older
/// stream-framed `ndn` QUIC face, an HTTP/3 server) fails the handshake.
pub const ALPN_LINK: &[u8] = b"ndn-link/1";

/// The TLS server name a dial sends. Nothing checks it: the listener is
/// identified by its key, not a host name, and SNI is not sent.
const SERVER_NAME: &str = "ndn-link";

/// What each link socket is asked for, in bytes, of its receive buffer and of its send buffer
/// (the kernel grants up to its `rmem_max` / `wmem_max`). A window of pieces of the data layer
/// reaches a device as some 600 datagrams in a burst (128 Data of 4,096 bytes, fragmented):
/// the kernel's default of 208 KiB holds about 90, and each datagram it drops there costs the
/// asker a re-expression timer. 4 MiB holds a window of 128 pieces several times over. It is
/// asked of the one socket of an endpoint, not of each connection (whose datagram queues keep
/// quinn's default: `transport_config`).
pub const LINK_SOCKET_BUFFER: usize = 4 * 1024 * 1024;

/// Transport settings of every link of an endpoint.
#[derive(Clone, Debug)]
pub struct LinkTransportConfig {
    /// How often an idle link sends a keep-alive, so NAT and firewall
    /// bindings on the path stay open (most expire UDP state after 30 s or
    /// more).
    pub keep_alive: Duration,
    /// How long a link may hear nothing before it counts as lost.
    pub idle_timeout: Duration,
    /// How long a dial waits for the handshake. An address where nothing
    /// listens answers nothing (QUIC ignores ICMP), so without it a dial
    /// would wait out the idle timeout.
    pub handshake_timeout: Duration,
    /// Keep-alive of a direct path this device dials. Shorter than
    /// `keep_alive`: a direct path crosses NATs that keep a mapping only
    /// while packets flow, and its loss is noticed sooner, so traffic falls
    /// back to the relay sooner.
    pub direct_keep_alive: Duration,
    /// Idle timeout a dialled direct path offers; a connection takes the
    /// smaller of both sides' offers, so it applies to both sides.
    pub direct_idle_timeout: Duration,
    /// Bounds on inbound attempts and admitted links.
    pub limits: HandshakeLimits,
    /// How long a link another device dialed here may carry no NDN packet
    /// while nothing on this side routes to it and it carries no namespace
    /// in transit, before the link layer closes it: its keep-alives would
    /// otherwise hold it open for ever.
    pub quiet_close: Duration,
    /// The largest UDP payload a link's path-MTU discovery may reach, and the largest the
    /// endpoint takes: quinn's `MtuDiscoveryConfig::upper_bound` and the endpoint's
    /// `max_udp_payload_size` (which caps what the peer may probe), both, or the search stops
    /// at the lower. The default is 9,000, the usual jumbo frame. It is a bound, not a size:
    /// discovery probes upward from 1,200 and settles on what the path acknowledges, so an
    /// Ethernet path still ends near 1,452 (1,500 less IP and UDP headers; quinn's own bound,
    /// which this default replaces), a jumbo-frame LAN near 9,000, and loopback or a same-host
    /// path at the bound. A bound above the path costs about a dozen probes. The gain is on
    /// the paths that carry more: at 9,000 a loopback link carries 2.9 times the 1 KiB
    /// datagrams and 2.4 times the 8 KiB stream messages a second that it does at 1,452.
    /// The bound costs little memory: 200 idle loopback links held 17 KB more resident memory
    /// each at 9,000 than at 1,452 (90 KB against 73 KB for both ends of a link), and after a
    /// burst and a 1 MiB stream on each, 206 KB more (1.74 MB against 1.53 MB; the examples'
    /// `link_rss`, median of three runs); the decision rule was that more than 1 MiB more per
    /// connection would keep 1,452. quinn allocates,
    /// zeroed, one receive buffer of this bound times 64 GRO segments times 32 packets for the
    /// endpoint (18 MB at 9,000): one per socket, not per link, and untouched pages of it are
    /// not resident. A bound above 3,680 also raises the connection's first congestion window
    /// to four datagrams of it (quinn's own 14,720 octets leave no room beside a probe of
    /// 8,000, and a connection that cannot send, its close too, cannot tell a dialer why it
    /// refused it). Clamped to 1,200–65,527.
    pub path_mtu_max: u16,
}

impl Default for LinkTransportConfig {
    fn default() -> Self {
        Self {
            keep_alive: Duration::from_secs(10),
            idle_timeout: Duration::from_secs(30),
            handshake_timeout: Duration::from_secs(5),
            direct_keep_alive: Duration::from_secs(2),
            direct_idle_timeout: Duration::from_secs(8),
            limits: HandshakeLimits::default(),
            quiet_close: Duration::from_secs(300),
            path_mtu_max: DEFAULT_PATH_MTU_MAX,
        }
    }
}

/// The default bound of path-MTU discovery: a jumbo frame (the memory this costs per connection
/// is on [`LinkTransportConfig::path_mtu_max`]).
const DEFAULT_PATH_MTU_MAX: u16 = 9000;
/// quinn's own initial congestion window (RFC 9002 §7.2: 14,720 octets), the floor of the one
/// a connection starts with.
const MIN_INITIAL_WINDOW: u64 = 14_720;

/// The congestion window a connection starts with: quinn-proto sends nothing while the bytes
/// in flight plus one datagram of the current size reach the window, a connection close
/// included. Its own 14,720 octets leave no room beside one probe of several kilobytes in
/// flight, so a connection refused soon after its handshake could not tell the dialer why (the
/// dialer read a stateless reset). The window keeps room for a datagram of the largest size
/// beside a probe of it, and is quinn's own value when that is less (what a bound of 1,452 or
/// below gets).
fn initial_window(path_mtu_max: u16) -> u64 {
    MIN_INITIAL_WINDOW.max(4 * u64::from(path_mtu_max))
}

/// What every QUIC path carries (the floor of `path_mtu_max`), and the most a QUIC packet may
/// be (its ceiling).
const PATH_MTU_FLOOR: u16 = 1200;
const PATH_MTU_CEILING: u16 = 65_527;
/// The most one UDP datagram carries over IPv4 (65,535 less the 8-octet UDP and 20-octet IP
/// headers). One GSO `sendmsg` is one such datagram's worth of segments.
const MAX_UDP_PAYLOAD_IPV4: usize = 65_507;

/// Safe bounds of a link's keep-alive: under the floor, keep-alives cost
/// battery and data for nothing; over the ceiling, NAT bindings expire.
const KEEP_ALIVE_MIN: Duration = Duration::from_secs(2);
const KEEP_ALIVE_MAX: Duration = Duration::from_secs(60);
/// The idle timeout outlasts this many keep-alives, so a lost one or two
/// do not count the link as lost.
const IDLE_KEEP_ALIVES: u32 = 3;
const IDLE_TIMEOUT_MAX: Duration = Duration::from_secs(600);

impl LinkTransportConfig {
    /// The default settings with this keep-alive and idle timeout, if they
    /// are within safe bounds: a keep-alive of 2–60 s, an idle timeout of at
    /// least 3 keep-alives and at most 600 s. A longer keep-alive saves
    /// battery and data on a phone; a shorter one keeps a link through NATs
    /// that forget sooner. The refusal says which bound and why.
    pub fn bounded(keep_alive: Duration, idle_timeout: Duration) -> Result<Self, String> {
        let secs = |d: Duration| d.as_secs_f64();
        if keep_alive < KEEP_ALIVE_MIN {
            return Err(format!(
                "a keep-alive every {} s is under the {} s floor: each keep-alive wakes the radio \
                 and costs battery and data, and no NAT needs them that often; use {}–{} s",
                secs(keep_alive),
                KEEP_ALIVE_MIN.as_secs(),
                KEEP_ALIVE_MIN.as_secs(),
                KEEP_ALIVE_MAX.as_secs()
            ));
        }
        if keep_alive > KEEP_ALIVE_MAX {
            return Err(format!(
                "a keep-alive every {} s is over the {} s ceiling: most NATs drop a UDP binding \
                 after 30 s or more without traffic, some sooner, and a link whose binding is gone \
                 receives nothing until it is dialled again; use {}–{} s (a longer keep-alive \
                 saves battery and data where the NATs on the path allow it)",
                secs(keep_alive),
                KEEP_ALIVE_MAX.as_secs(),
                KEEP_ALIVE_MIN.as_secs(),
                KEEP_ALIVE_MAX.as_secs()
            ));
        }
        let floor = keep_alive * IDLE_KEEP_ALIVES;
        if idle_timeout < floor {
            return Err(format!(
                "an idle timeout of {} s is under {IDLE_KEEP_ALIVES} keep-alives ({} s): a lost \
                 keep-alive or two would count a working link as lost; raise it to at least {} s \
                 or shorten the keep-alive",
                secs(idle_timeout),
                secs(floor),
                secs(floor)
            ));
        }
        if idle_timeout > IDLE_TIMEOUT_MAX {
            return Err(format!(
                "an idle timeout of {} s is over the {} s ceiling: a link whose path broke would \
                 count as up that long, and traffic sent over it would be lost meanwhile; use at \
                 most {} s",
                secs(idle_timeout),
                IDLE_TIMEOUT_MAX.as_secs(),
                IDLE_TIMEOUT_MAX.as_secs()
            ));
        }
        Ok(Self {
            keep_alive,
            idle_timeout,
            ..Self::default()
        })
    }
}

/// Bounds on inbound connections: an unauthenticated attempt costs a
/// handshake, so the attempts not yet admitted as links are capped in total
/// and per source address, and a source refused again and again is refused
/// outright for a while; the links admitted and still up are capped too, so
/// keys an open serving policy admits cannot hold links without end.
#[derive(Clone, Debug)]
pub struct HandshakeLimits {
    /// Inbound connections in their handshake or admission at once.
    pub max_in_flight: usize,
    /// Of those, from one source address.
    pub max_in_flight_per_source: usize,
    /// Refusals of one source address within `refusal_window` before it is
    /// refused outright…
    pub refusals_before_cooldown: u32,
    /// …for this long, but for one attempt each `opened_every` while the
    /// host awaits a stranger ([`LinkEndpoint::let_in_while`]).
    pub cooldown: Duration,
    /// Those attempts, `opened_burst` of them at once.
    pub opened_every: Duration,
    pub opened_burst: u32,
    /// Refusals older than this are forgotten: the count starts again at
    /// the first refusal after the window of the previous first one ends.
    pub refusal_window: Duration,
    /// Inbound links admitted and still up, with the attempts in progress:
    /// an attempt beyond it is refused before its handshake until a link
    /// closes. Links this device dials do not count.
    pub max_links: usize,
}

impl Default for HandshakeLimits {
    fn default() -> Self {
        Self {
            max_in_flight: 64,
            max_in_flight_per_source: 4,
            refusals_before_cooldown: 8,
            cooldown: Duration::from_secs(60),
            opened_every: Duration::from_secs(1),
            opened_burst: 4,
            refusal_window: Duration::from_secs(60),
            max_links: 1024,
        }
    }
}

#[derive(Default)]
struct Source {
    in_flight: usize,
    refusals: u32,
    /// When the first of `refusals` was counted.
    window_start: Option<Instant>,
    cooldown_until: Option<Instant>,
    /// When the attempts let in during the cooldown are paid for.
    opened_until: Option<Instant>,
}

/// Whether the host awaits a stranger now.
type Awaits = Box<dyn Fn() -> bool + Send + Sync>;

pub(crate) struct Gate {
    limits: HandshakeLimits,
    in_flight: AtomicUsize,
    /// Inbound links admitted whose connection is still up.
    links: AtomicUsize,
    sources: Mutex<HashMap<IpAddr, Source>>,
    awaits: OnceLock<Awaits>,
}

/// One inbound connection's place under the [`HandshakeLimits`], held until
/// the link is admitted or refused.
pub(crate) struct Permit {
    gate: Arc<Gate>,
    source: IpAddr,
}

impl Permit {
    /// The link was refused: count it against the source.
    pub(crate) fn refused(&self) {
        self.gate.refused(self.source, Instant::now());
    }

    /// The link over `connection` was admitted: it counts against
    /// [`HandshakeLimits::max_links`] until the connection closes.
    pub(crate) fn admitted(self, connection: quinn::Connection) {
        let gate = Arc::clone(&self.gate);
        // Counted as a link before it stops counting as an attempt.
        gate.links.fetch_add(1, Ordering::SeqCst);
        drop(self);
        tokio::spawn(async move {
            connection.closed().await;
            gate.links.fetch_sub(1, Ordering::SeqCst);
        });
    }
}

impl Drop for Permit {
    fn drop(&mut self) {
        self.gate.in_flight.fetch_sub(1, Ordering::SeqCst);
        let mut sources = self
            .gate
            .sources
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(source) = sources.get_mut(&self.source) {
            source.in_flight = source.in_flight.saturating_sub(1);
            if source.in_flight == 0 && source.refusals == 0 && source.cooldown_until.is_none() {
                sources.remove(&self.source);
            }
        }
    }
}

impl Gate {
    fn new(limits: HandshakeLimits) -> Arc<Self> {
        Arc::new(Self {
            limits,
            in_flight: AtomicUsize::new(0),
            links: AtomicUsize::new(0),
            sources: Mutex::new(HashMap::new()),
            awaits: OnceLock::new(),
        })
    }

    /// Count a refusal of `ip` at `now`; at `refusals_before_cooldown` within
    /// `refusal_window`, refuse that source outright for `cooldown`.
    fn refused(&self, ip: IpAddr, now: Instant) {
        let limits = &self.limits;
        let mut sources = self.sources.lock().unwrap_or_else(PoisonError::into_inner);
        let source = sources.entry(ip).or_default();
        if source
            .window_start
            .is_none_or(|start| now.saturating_duration_since(start) >= limits.refusal_window)
        {
            source.refusals = 0;
            source.window_start = Some(now);
        }
        source.refusals += 1;
        if source.refusals >= limits.refusals_before_cooldown {
            source.refusals = 0;
            source.window_start = None;
            source.cooldown_until = Some(now + limits.cooldown);
            tracing::warn!(
                target: "face.quic",
                source = %ip,
                cooldown_secs = limits.cooldown.as_secs(),
                "refusing link attempts from this address for a while: too many were refused"
            );
        }
    }

    fn admit(self: &Arc<Self>, ip: IpAddr) -> Result<Permit, &'static str> {
        self.admit_at(ip, Instant::now())
    }

    fn admit_at(self: &Arc<Self>, ip: IpAddr, now: Instant) -> Result<Permit, &'static str> {
        // Asked before the lock is taken: it is the host's.
        let awaited = self.awaits.get().is_some_and(|awaits| awaits());
        let mut sources = self.sources.lock().unwrap_or_else(PoisonError::into_inner);
        if sources.len() > 4096 {
            sources.retain(|_, s| s.in_flight > 0 || s.cooldown_until.is_some_and(|t| t > now));
        }
        let source = sources.entry(ip).or_default();
        let mut opened = None;
        if let Some(until) = source.cooldown_until {
            if until > now {
                let every = self.limits.opened_every;
                let paid = source.opened_until.map_or(now, |t| t.max(now)) + every;
                if !awaited || paid > now + every * self.limits.opened_burst {
                    return Err("too many of its link attempts were refused recently");
                }
                opened = Some(paid);
            } else {
                source.cooldown_until = None;
                source.opened_until = None;
            }
        }
        if source.in_flight >= self.limits.max_in_flight_per_source {
            return Err("too many of its link attempts are in progress");
        }
        let in_flight = self.in_flight.load(Ordering::SeqCst);
        if in_flight >= self.limits.max_in_flight {
            return Err("this device has too many link attempts in progress");
        }
        if self.links.load(Ordering::SeqCst) + in_flight >= self.limits.max_links {
            return Err(
                "this device holds as many inbound links as it admits: attempts are refused \
                 until one of them closes (raise the host's link cap to admit more devices)",
            );
        }
        source.opened_until = opened.or(source.opened_until);
        source.in_flight += 1;
        self.in_flight.fetch_add(1, Ordering::SeqCst);
        Ok(Permit {
            gate: Arc::clone(self),
            source: ip,
        })
    }

    fn busy(&self) -> bool {
        self.in_flight.load(Ordering::SeqCst) * 2 >= self.limits.max_in_flight
    }
}

fn provider() -> Arc<CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

/// Which addresses a socket that does not listen accepts direct paths from,
/// while punches run: each address with the number of punches expecting it.
#[derive(Default)]
struct Expected {
    from: HashMap<SocketAddr, usize>,
    windows: usize,
}

/// The sockets of an endpoint: the one it uses, and those it moved off that
/// quinn may still read (it keeps the last one until a packet arrives on the
/// new one).
struct Sockets {
    current: Arc<ProbeSocket>,
    left: Vec<Weak<ProbeSocket>>,
    /// Closed ([`LinkEndpoint::close`]): it takes no socket again.
    closed: bool,
}

/// A link endpoint: one UDP socket that dials links and, when bound as a
/// listener, accepts them.
pub struct LinkEndpoint {
    endpoint: quinn::Endpoint,
    sockets: Mutex<Sockets>,
    probes: Arc<ProbeTap>,
    key: Arc<dyn LinkKeySource>,
    transport: Arc<quinn::TransportConfig>,
    direct_transport: Arc<quinn::TransportConfig>,
    handshake_timeout: Duration,
    gate: Arc<Gate>,
    listening: bool,
    /// The server side of a direct path: a socket that does not listen
    /// accepts with it only while an [`InboundWindow`] is open.
    direct_server: quinn::ServerConfig,
    expected: Arc<Mutex<Expected>>,
    /// Whether inbound attempts are taken at all ([`set_accepting`](Self::set_accepting)).
    accepting: AtomicBool,
    /// Segments one GSO batch may hold ([`LinkSocket`]), fixed by `path_mtu_max`.
    gso_segments: usize,
}

impl LinkEndpoint {
    /// Bind `addr`: [`from_socket`](Self::from_socket) with a socket bound
    /// there.
    pub fn bind(
        addr: SocketAddr,
        key: Arc<dyn LinkKeySource>,
        config: &LinkTransportConfig,
        listen: bool,
    ) -> Result<Self, LinkError> {
        Self::from_socket(std::net::UdpSocket::bind(addr)?, key, config, listen)
    }

    /// Use `socket`, bound by the caller — to a network interface or a
    /// network (a phone's Wi-Fi or cellular network), say. With `listen`,
    /// inbound links are accepted ([`accept`](Self::accept)); without, the
    /// socket dials, and accepts only the direct paths of the punches it
    /// runs ([`allow_inbound`](Self::allow_inbound)). The socket is made
    /// non-blocking.
    pub fn from_socket(
        socket: std::net::UdpSocket,
        key: Arc<dyn LinkKeySource>,
        config: &LinkTransportConfig,
        listen: bool,
    ) -> Result<Self, LinkError> {
        // Fail at bind, with the reason, when this device has no usable key.
        let current = key
            .current()
            .map_err(|e| LinkError::NoLinkKey(e.to_string()))?;
        let path_mtu_max = config.path_mtu_max.clamp(PATH_MTU_FLOOR, PATH_MTU_CEILING);
        // quinn 0.11 does not bound a GSO batch by what one UDP datagram carries: ten segments
        // of more than 6,550 octets make a `sendmsg` over 65,507 octets, which the kernel
        // refuses (EMSGSIZE) and quinn-udp counts as sent, so every packet of the batch is
        // lost and the loss reads as an MTU black hole. A batch holds as many segments of the
        // largest size discovery may reach as one datagram carries.
        let gso_segments = (MAX_UDP_PAYLOAD_IPV4 / usize::from(path_mtu_max)).max(1);
        let transport = Arc::new(transport_config(
            config.keep_alive,
            config.idle_timeout,
            path_mtu_max,
        ));
        let direct_transport = Arc::new(transport_config(
            config.direct_keep_alive,
            config.direct_idle_timeout,
            path_mtu_max,
        ));
        let server = listen
            .then(|| server_config(Arc::clone(&key), Arc::clone(&transport)))
            .transpose()?;
        let direct_server = server_config(Arc::clone(&key), Arc::clone(&direct_transport))?;
        let runtime: Arc<dyn quinn::Runtime> = Arc::new(quinn::TokioRuntime);
        let probes = Arc::new(ProbeTap::default());
        size_buffers(&socket);
        // quinn's socket state sets the socket non-blocking.
        let socket = wrap_socket(socket, Arc::clone(&probes), gso_segments)?;
        let endpoint = quinn::Endpoint::new_with_abstract_socket(
            endpoint_config(&current, path_mtu_max),
            server,
            Arc::clone(&socket) as Arc<dyn quinn::AsyncUdpSocket>,
            runtime,
        )?;
        Ok(Self {
            endpoint,
            sockets: Mutex::new(Sockets {
                current: socket,
                left: Vec::new(),
                closed: false,
            }),
            probes,
            key,
            transport,
            direct_transport,
            handshake_timeout: config.handshake_timeout,
            gate: Gate::new(config.limits.clone()),
            listening: listen,
            direct_server,
            expected: Arc::new(Mutex::new(Expected::default())),
            accepting: AtomicBool::new(true),
            gso_segments,
        })
    }

    /// The address of the socket; an error once the endpoint is closed.
    pub fn local_addr(&self) -> std::io::Result<SocketAddr> {
        self.endpoint.local_addr()
    }

    fn sockets(&self) -> MutexGuard<'_, Sockets> {
        self.sockets.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn is_listening(&self) -> bool {
        self.listening
    }

    /// Take inbound attempts (`true`, the default) or none (`false`): while
    /// off, every attempt that reaches the socket is dropped unanswered
    /// (`Incoming::ignore`, not a refusal: nothing leaves this device), links
    /// already up are the caller's to close. A device that went offline
    /// (ndn-link.md §17D) turns it off.
    pub fn set_accepting(&self, accepting: bool) {
        self.accepting.store(accepting, Ordering::SeqCst);
    }

    /// While `awaits` says so, the host awaits a device it doesn't know (a
    /// code of its is open): an address whose attempts were refused too often
    /// ([`HandshakeLimits::cooldown`]) then still gets a handshake now and
    /// then, since that device may be behind the same router, or be the one
    /// that was refused. Asked for each attempt, so it must be cheap. The
    /// first call counts.
    pub fn let_in_while(&self, awaits: impl Fn() -> bool + Send + Sync + 'static) {
        let _ = self.gate.awaits.set(Box::new(awaits));
    }

    /// Dial `addr`. With `expected`, the handshake fails unless the listener
    /// presents exactly that key.
    pub async fn connect(
        &self,
        addr: SocketAddr,
        expected: Option<KeyFingerprint>,
    ) -> Result<Handshaken, LinkError> {
        self.connect_with(addr, expected, Arc::clone(&self.transport))
            .await
    }

    /// Dial a direct path to `addr`, a candidate address of the device with
    /// key `expected`, whose punch opened the way: the handshake fails
    /// unless that device answers, and the path keeps itself alive with
    /// the direct-path keep-alive and idle timeout.
    pub async fn connect_direct(
        &self,
        addr: SocketAddr,
        expected: KeyFingerprint,
    ) -> Result<Handshaken, LinkError> {
        self.connect_with(addr, Some(expected), Arc::clone(&self.direct_transport))
            .await
    }

    async fn connect_with(
        &self,
        addr: SocketAddr,
        expected: Option<KeyFingerprint>,
        transport: Arc<quinn::TransportConfig>,
    ) -> Result<Handshaken, LinkError> {
        let presented = Arc::new(Presented::default());
        // The key this connection presents, fixed for its handshake: the
        // memberships its hello shows are bound to it.
        let key = self
            .key
            .current()
            .map_err(|e| LinkError::NoLinkKey(e.to_string()))?;
        let config = self.client_config(expected, Arc::clone(&presented), transport, &key)?;
        let connecting = self
            .endpoint
            .connect_with(config, addr, SERVER_NAME)
            .map_err(|e| LinkError::Connect(e.to_string()))?;
        let Ok(handshake) = tokio::time::timeout(self.handshake_timeout, connecting).await else {
            return Err(LinkError::Connect(format!(
                "no answer from {addr} within {} s (is the device running and reachable?)",
                self.handshake_timeout.as_secs()
            )));
        };
        let connection = match handshake {
            Ok(c) => c,
            Err(e) => {
                return Err(match (expected, presented.get()) {
                    (Some(expected), Some(key)) if key.fingerprint() != expected => {
                        LinkError::UnexpectedKey {
                            expected,
                            presented: key.fingerprint(),
                        }
                    }
                    _ => LinkError::from_connection(e),
                });
            }
        };
        Handshaken::new(
            connection,
            Direction::Dialed,
            None,
            self.endpoint.clone(),
            key,
        )
    }

    /// Send the probe of a punch's `session` to `to` from this socket.
    /// Delivery is best effort, like any UDP datagram's. An error once the
    /// endpoint is closed.
    pub async fn send_probe(&self, to: SocketAddr, session: &PathSession) -> std::io::Result<()> {
        let socket = Arc::clone(&self.sockets().current);
        socket.send_probe(to, session).await
    }

    /// The probes of `session` this socket receives, until the watch is
    /// dropped. Probes of sessions nobody watches are dropped.
    pub fn watch_probes(&self, session: PathSession) -> ProbeWatch {
        self.probes.watch(session)
    }

    /// Accept the direct paths of a punch from `from` (the punched device's
    /// candidate addresses) while the returned window is open. A socket
    /// that listens accepts every link anyway; one that does not answers
    /// nothing else, not even a refusal.
    pub fn allow_inbound(&self, from: &[SocketAddr]) -> InboundWindow {
        let from: Vec<SocketAddr> = from.iter().map(|a| canonical(*a)).collect();
        let mut expected = self.expected.lock().unwrap_or_else(PoisonError::into_inner);
        for addr in &from {
            *expected.from.entry(*addr).or_default() += 1;
        }
        expected.windows += 1;
        if !self.listening && expected.windows == 1 {
            self.endpoint
                .set_server_config(Some(self.direct_server.clone()));
        }
        InboundWindow {
            endpoint: self.endpoint.clone(),
            expected: Arc::clone(&self.expected),
            listening: self.listening,
            from,
        }
    }

    /// Whether a socket that does not listen takes a connection from
    /// `remote` now: a punch expects it.
    fn expects(&self, remote: SocketAddr) -> bool {
        self.expected
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .from
            .contains_key(&canonical(remote))
    }

    /// The next inbound link that completed its handshake. Attempts over the
    /// [`HandshakeLimits`] are refused before their handshake; a handshake
    /// that fails is logged and skipped. `None` once the endpoint is closed.
    pub async fn accept(&self) -> Option<Incoming> {
        loop {
            let incoming = self.endpoint.accept().await?;
            let remote = incoming.remote_address();
            let punched = self.expects(remote);
            if !self.accepting.load(Ordering::SeqCst) {
                incoming.ignore();
                continue;
            }
            if !self.listening && !punched {
                // Not listening: as if nothing were here.
                incoming.ignore();
                continue;
            }
            // Under load, make a source prove its address (a Retry round
            // trip) before it costs a handshake.
            if self.gate.busy() && !incoming.remote_address_validated() && incoming.may_retry() {
                if let Err(e) = incoming.retry() {
                    tracing::debug!(target: "face.quic", source = %remote, error = %e, "retry failed");
                }
                continue;
            }
            match self.gate.admit(remote.ip()) {
                Ok(permit) => {
                    // The key this connection presents, fixed for its
                    // handshake: the memberships its hello shows are bound
                    // to it. A punch expects it: the connection is kept
                    // alive as a direct path.
                    let transport = if punched {
                        &self.direct_transport
                    } else {
                        &self.transport
                    };
                    let fixed = self
                        .key
                        .current()
                        .map_err(|e| LinkError::NoLinkKey(e.to_string()))
                        .and_then(|key| {
                            Ok((
                                server_config(Arc::new(key.clone()), Arc::clone(transport))?,
                                key,
                            ))
                        });
                    match fixed {
                        Ok((server, key)) => {
                            return Some(Incoming {
                                incoming,
                                permit,
                                endpoint: self.endpoint.clone(),
                                server: Arc::new(server),
                                key,
                            });
                        }
                        Err(e) => {
                            tracing::warn!(target: "face.quic", source = %remote, error = %e, "cannot take a link");
                            incoming.refuse();
                        }
                    }
                }
                Err(why) => {
                    tracing::info!(
                        target: "face.quic",
                        source = %remote,
                        reason = why,
                        "refused a link attempt before its handshake"
                    );
                    incoming.refuse();
                }
            }
        }
    }

    /// Move the endpoint to another socket (an address change of this
    /// device): its links migrate with it. An error, and `socket` closed,
    /// once the endpoint is closed.
    pub fn rebind(&self, socket: std::net::UdpSocket) -> std::io::Result<()> {
        let mut sockets = self.sockets();
        if sockets.closed {
            return Err(std::io::Error::new(
                std::io::ErrorKind::NotConnected,
                "the link endpoint is closed",
            ));
        }
        size_buffers(&socket);
        let wrapped = wrap_socket(socket, Arc::clone(&self.probes), self.gso_segments)?;
        self.endpoint
            .rebind_abstract(Arc::clone(&wrapped) as Arc<dyn quinn::AsyncUdpSocket>)?;
        let left = std::mem::replace(&mut sockets.current, wrapped);
        sockets.left.retain(|s| s.strong_count() > 0);
        sockets.left.push(Arc::downgrade(&left));
        Ok(())
    }

    /// Close the endpoint for good: close every link with `reason`, wait (up
    /// to `grace`) until the peers were told, then close the socket. On
    /// return the address can be bound again, whoever still holds this
    /// endpoint or a handle of one of its links (a socket the host gave and
    /// kept a duplicate of stays bound by that duplicate). Closing the socket
    /// waits for nothing, so `grace` bounds the call.
    ///
    /// A closed endpoint dials nothing, accepts nothing
    /// ([`accept`](Self::accept) ends), sends no probe and takes no other
    /// socket ([`rebind`](Self::rebind)): each is refused.
    pub async fn close(&self, reason: CloseReason, text: &str, grace: Duration) {
        self.endpoint
            .close(quinn::VarInt::from_u32(reason.code()), text.as_bytes());
        if tokio::time::timeout(grace, self.endpoint.wait_idle())
            .await
            .is_err()
        {
            tracing::debug!(
                target: "face.quic",
                "a link was still closing after {grace:?}: its peer may not have been told"
            );
        }
        let mut sockets = self.sockets();
        sockets.closed = true;
        sockets.current.release();
        for left in sockets.left.drain(..).filter_map(|s| s.upgrade()) {
            left.release();
        }
    }

    fn client_config(
        &self,
        expected: Option<KeyFingerprint>,
        presented: Arc<Presented>,
        transport: Arc<quinn::TransportConfig>,
        key: &LinkKey,
    ) -> Result<quinn::ClientConfig, LinkError> {
        let provider = provider();
        let mut tls = rustls::ClientConfig::builder_with_provider(Arc::clone(&provider))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|e| LinkError::Tls(e.to_string()))?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(ListenerKeyVerifier {
                expected,
                presented,
                provider,
            }))
            .with_client_cert_resolver(Arc::new(KeyResolver(Arc::new(key.clone()))));
        tls.alpn_protocols = vec![ALPN_LINK.to_vec()];
        tls.enable_sni = false;
        // Every link proves its key with a full handshake.
        tls.resumption = rustls::client::Resumption::disabled();
        let quic = quinn::crypto::rustls::QuicClientConfig::try_from(tls)
            .map_err(|e| LinkError::Tls(e.to_string()))?;
        let mut config = quinn::ClientConfig::new(Arc::new(quic));
        config.transport_config(transport);
        Ok(config)
    }
}

/// An address as sockets compare it: an IPv4-mapped IPv6 address as IPv4.
fn canonical(addr: SocketAddr) -> SocketAddr {
    SocketAddr::new(addr.ip().to_canonical(), addr.port())
}

/// A punch's permission for its direct paths to come in
/// ([`LinkEndpoint::allow_inbound`]); closed when dropped.
pub struct InboundWindow {
    endpoint: quinn::Endpoint,
    expected: Arc<Mutex<Expected>>,
    listening: bool,
    from: Vec<SocketAddr>,
}

impl Drop for InboundWindow {
    fn drop(&mut self) {
        let mut expected = self.expected.lock().unwrap_or_else(PoisonError::into_inner);
        for addr in &self.from {
            if let Some(n) = expected.from.get_mut(addr) {
                *n -= 1;
                if *n == 0 {
                    expected.from.remove(addr);
                }
            }
        }
        expected.windows -= 1;
        if !self.listening && expected.windows == 0 {
            self.endpoint.set_server_config(None);
        }
    }
}

/// An inbound connection, before its handshake, under the endpoint's
/// [`HandshakeLimits`].
pub struct Incoming {
    incoming: quinn::Incoming,
    permit: Permit,
    endpoint: quinn::Endpoint,
    server: Arc<quinn::ServerConfig>,
    /// The key this connection presents.
    key: LinkKey,
}

impl Incoming {
    pub fn remote_address(&self) -> SocketAddr {
        self.incoming.remote_address()
    }

    /// Complete the handshake.
    pub async fn handshake(self) -> Result<Handshaken, LinkError> {
        let accepted = self.incoming.accept_with(self.server);
        let connecting = accepted.map_err(LinkError::from_connection)?;
        match connecting.await {
            Ok(connection) => Handshaken::new(
                connection,
                Direction::Accepted,
                Some(self.permit),
                self.endpoint,
                self.key,
            ),
            Err(e) => {
                self.permit.refused();
                Err(LinkError::from_connection(e))
            }
        }
    }
}

/// Ask the kernel for [`LINK_SOCKET_BUFFER`] of `socket`'s receive and send buffers. The kernel
/// grants up to its `rmem_max` / `wmem_max` and says nothing when that is less, so a request
/// that was cut is reported (once per socket, at info) with what the socket got.
fn size_buffers(socket: &std::net::UdpSocket) {
    let socket = socket2::SockRef::from(socket);
    let results = [
        (
            "receive",
            socket.set_recv_buffer_size(LINK_SOCKET_BUFFER),
            socket.recv_buffer_size(),
        ),
        (
            "send",
            socket.set_send_buffer_size(LINK_SOCKET_BUFFER),
            socket.send_buffer_size(),
        ),
    ];
    for (which, set, got) in results {
        match (set, got) {
            (Err(e), _) => {
                tracing::warn!(target: "face.quic", "cannot size the link socket's {which} buffer: {e}");
            }
            // Linux reports twice what it granted (it counts its own bookkeeping).
            (Ok(()), Ok(got)) if got < LINK_SOCKET_BUFFER => {
                tracing::info!(
                    target: "face.quic",
                    "the link socket's {which} buffer is {got} bytes, under the {LINK_SOCKET_BUFFER} asked: the kernel's limit (net.core.rmem_max, wmem_max) is lower, and a burst of pieces may be dropped before it is read"
                );
            }
            _ => {}
        }
    }
}

/// quinn's socket for `socket`, under the probe tap, with GSO batches of at most
/// `gso_segments` segments, and ours to close.
fn wrap_socket(
    socket: std::net::UdpSocket,
    probes: Arc<ProbeTap>,
    gso_segments: usize,
) -> std::io::Result<Arc<ProbeSocket>> {
    let udp = quinn::Runtime::wrap_udp_socket(&quinn::TokioRuntime, socket)?;
    Ok(Arc::new(ProbeSocket::new(
        Arc::new(LinkSocket::new(udp, gso_segments)),
        probes,
    )))
}

fn transport_config(
    keep_alive: Duration,
    idle_timeout: Duration,
    path_mtu_max: u16,
) -> quinn::TransportConfig {
    let mut t = quinn::TransportConfig::default();
    t.keep_alive_interval(Some(keep_alive));
    t.max_idle_timeout(Some(
        quinn::IdleTimeout::try_from(idle_timeout)
            .unwrap_or(quinn::VarInt::from_u32(30_000).into()),
    ));
    // NDN packets ride datagrams; the one bidirectional stream is the link's
    // control stream, and no peer needs more.
    t.max_concurrent_bidi_streams(quinn::VarInt::from_u32(1));
    t.max_concurrent_uni_streams(quinn::VarInt::from_u32(0));
    // Path-MTU discovery runs on every connection after its handshake, up to `path_mtu_max`.
    let mut discovery = quinn::MtuDiscoveryConfig::default();
    discovery.upper_bound(path_mtu_max);
    t.mtu_discovery_config(Some(discovery));
    // The first congestion window keeps room beside a probe of the largest size (see
    // `initial_window`).
    let mut congestion = quinn::congestion::CubicConfig::default();
    congestion.initial_window(initial_window(path_mtu_max));
    t.congestion_controller_factory(Arc::new(congestion));
    // The datagram queues of a connection stay at quinn's own budget: datagrams flow before
    // the verdict, so a larger one is memory any dialer may fill (see the test). The send
    // buffer is set to the figure the link's headroom is measured against, so that the one
    // constant is both: `side::DATAGRAM_SEND_BUFFER`.
    t.datagram_send_buffer_size(crate::side::DATAGRAM_SEND_BUFFER);
    t
}

fn server_config(
    key: Arc<dyn LinkKeySource>,
    transport: Arc<quinn::TransportConfig>,
) -> Result<quinn::ServerConfig, LinkError> {
    let provider = provider();
    let mut tls = rustls::ServerConfig::builder_with_provider(Arc::clone(&provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| LinkError::Tls(e.to_string()))?
        .with_client_cert_verifier(Arc::new(DialerKeyVerifier { provider }))
        .with_cert_resolver(Arc::new(KeyResolver(key)));
    tls.alpn_protocols = vec![ALPN_LINK.to_vec()];
    // No resumption and no 0-RTT: every link proves its key with a full
    // handshake.
    tls.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
    tls.send_tls13_tickets = 0;
    tls.max_early_data_size = 0;
    let quic = quinn::crypto::rustls::QuicServerConfig::try_from(tls)
        .map_err(|e| LinkError::Tls(e.to_string()))?;
    let mut config = quinn::ServerConfig::with_crypto(Arc::new(quic));
    config.transport_config(transport);
    Ok(config)
}

/// The stateless-reset key, derived from this device's key so it is the
/// same after a restart: a peer still holding a link from before a crash is
/// told at its next packet that the link is gone (a QUIC stateless reset),
/// and dials again at once instead of waiting out the idle timeout. Both
/// device key types sign deterministically (Ed25519; P-256 per RFC 6979);
/// the label starts with a byte no NDN packet or TLS signature input starts
/// with.
fn endpoint_config(key: &crate::key::LinkKey, path_mtu_max: u16) -> quinn::EndpointConfig {
    let label = b"ndn-link stateless reset key v1";
    let mut config = match key.sign_label(label) {
        Some(signature) => {
            let seed = Sha256::new()
                .chain_update(label)
                .chain_update(&signature)
                .finalize();
            quinn::EndpointConfig::new(Arc::new(ring::hmac::Key::new(
                ring::hmac::HMAC_SHA256,
                &seed,
            )))
        }
        None => quinn::EndpointConfig::default(),
    };
    // What this endpoint advertises as the largest datagram it takes, which caps what the peer
    // may probe: quinn's default of 1,472 would stop a search that `path_mtu_max` raised.
    config
        .max_udp_payload_size(path_mtu_max)
        .expect("path_mtu_max is clamped to 1,200 or more");
    config
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cooling(gate: &Gate, ip: IpAddr) -> bool {
        let sources = gate.sources.lock().unwrap_or_else(PoisonError::into_inner);
        sources.get(&ip).is_some_and(|s| s.cooldown_until.is_some())
    }

    #[test]
    fn refusals_spread_beyond_the_window_never_cool_a_source_down() {
        let gate = Gate::new(HandshakeLimits::default());
        let ip: IpAddr = "192.0.2.1".parse().unwrap();
        let t0 = Instant::now();
        // 7 refusals, then the window passes: the count starts over.
        for _ in 0..7 {
            gate.refused(ip, t0);
        }
        let later = t0 + gate.limits.refusal_window;
        for _ in 0..7 {
            gate.refused(ip, later);
        }
        assert!(
            !cooling(&gate, ip),
            "refusals older than the window are forgotten"
        );
        gate.refused(ip, later + Duration::from_secs(1));
        assert!(
            cooling(&gate, ip),
            "8 refusals within the window cool the source down"
        );
    }

    /// A device cut off by a recovery dials until its address is refused outright. A code made
    /// for it must still work from there; without one the address stays refused, and with one
    /// it gets a handshake a second and no more.
    #[test]
    fn a_source_cooling_down_gets_some_handshakes_while_a_stranger_is_awaited() {
        let gate = Gate::new(HandshakeLimits::default());
        let awaited = Arc::new(AtomicBool::new(false));
        let asked = Arc::clone(&awaited);
        let awaits: Awaits = Box::new(move || asked.load(Ordering::SeqCst));
        assert!(gate.awaits.set(awaits).is_ok());
        let ip: IpAddr = "192.0.2.1".parse().unwrap();
        let now = Instant::now();
        for _ in 0..gate.limits.refusals_before_cooldown {
            gate.refused(ip, now);
        }
        assert!(gate.admit_at(ip, now).is_err());
        awaited.store(true, Ordering::SeqCst);
        let let_in = |at: Instant| (0..20).filter(|_| gate.admit_at(ip, at).is_ok()).count();
        assert_eq!(let_in(now), 4);
        assert_eq!(let_in(now + Duration::from_secs(2)), 2);
        awaited.store(false, Ordering::SeqCst);
        assert_eq!(let_in(now + Duration::from_secs(30)), 0);
    }

    #[test]
    fn transport_settings_stay_within_nat_safe_bounds() {
        let s = Duration::from_secs;
        assert!(LinkTransportConfig::bounded(s(10), s(30)).is_ok());
        assert!(LinkTransportConfig::bounded(s(2), s(6)).is_ok());
        assert!(LinkTransportConfig::bounded(s(60), s(600)).is_ok());
        for (keep_alive, idle) in [
            (Duration::from_millis(1500), s(30)),
            (s(61), s(600)),
            (s(10), s(29)),
            (s(10), s(601)),
        ] {
            assert!(
                LinkTransportConfig::bounded(keep_alive, idle).is_err(),
                "{keep_alive:?}, {idle:?}"
            );
        }
    }

    /// Datagrams flow before a link's verdict, from any dialer whose key the handshake
    /// proves, so what one connection may buffer before admission is memory a stranger can
    /// fill: with 64 handshakes in flight and 1,024 links, 4 MiB each way is 8 GiB at the
    /// links and 512 MiB before them. A connection keeps quinn's own budget of datagram
    /// queues (1.25 MB to receive, 1 MiB to send); a burst of a 128-piece window is 512 KiB
    /// of content and fits it. The burst the kernel must hold is what
    /// [`LINK_SOCKET_BUFFER`] raises, on the one socket, not per connection.
    #[test]
    fn a_connections_datagram_queues_keep_quinns_default_budget() {
        let (ours, quinns) = (
            format!(
                "{:?}",
                transport_config(
                    Duration::from_secs(10),
                    Duration::from_secs(30),
                    DEFAULT_PATH_MTU_MAX
                )
            ),
            format!("{:?}", quinn::TransportConfig::default()),
        );
        for field in ["datagram_receive_buffer_size", "datagram_send_buffer_size"] {
            let value = |debug: &str| {
                let at = debug.find(field).expect("the field is in the Debug output");
                debug[at..].split([',', '\n']).next().unwrap().to_owned()
            };
            assert_eq!(
                value(&ours),
                value(&quinns),
                "a connection's datagram queue is not quinn's default"
            );
        }
    }

    /// A connection must be able to send its close beside a probe of the largest size in
    /// flight: quinn-proto sends only while the bytes in flight plus one datagram of the
    /// current size are under the congestion window. A bound of 1,452 or below keeps quinn's
    /// own window, which a lower bound already leaves room in.
    #[test]
    fn the_first_window_leaves_room_beside_a_probe_of_the_largest_size() {
        for bound in [
            PATH_MTU_FLOOR,
            1452,
            4000,
            DEFAULT_PATH_MTU_MAX,
            PATH_MTU_CEILING,
        ] {
            let (probe, datagram) = (u64::from(bound), u64::from(bound));
            assert!(
                probe + datagram < initial_window(bound),
                "a window of {} octets is blocked by one probe at a bound of {bound}",
                initial_window(bound)
            );
        }
        assert_eq!(initial_window(1452), MIN_INITIAL_WINDOW);
        assert_eq!(initial_window(PATH_MTU_FLOOR), MIN_INITIAL_WINDOW);
    }
}
