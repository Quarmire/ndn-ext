//! The Linux half of the host: offering a ring (bound at the host's forwarder when it has one) and
//! attaching one over the control socket, and what the delegated seams of `crate::delegated` share.

use std::future::Future;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use ndn_engine::side::SideId;
use ndn_face_shm::ring_carrier::{control_path, served_here};
use ndn_face_shm::ring_dir::{RING_LEAF, RingDir, SocketName};
use ndn_face_shm::{
    FDS_PER_RING_PLACE, FDS_PER_RING_READER, FDS_PER_RING_WRITER, RingBudget, RingConfig,
    RingError, RingFace,
};
use ndn_foundation_types::Name;
use ndn_heap::{RingAttached, RingOffered, RingRefused};
use ndn_transport::FaceId;
use tokio_util::sync::CancellationToken;
use zeroize::Zeroizing;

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

// The descriptors a ring costs are `ndn-face-shm`'s (`FDS_PER_RING_*`).
/// Descriptors kept free for everything else the process opens.
const FD_MARGIN: u64 = 64;
/// How long a refused attach waits before the one retry of an owner that did not answer.
pub(crate) const RETRY_PAUSE: Duration = Duration::from_millis(100);

/// What a host keeps beyond its configuration.
pub(crate) struct State {
    pub(crate) budget: Arc<RingBudget>,
    pub(crate) rings: Rings,
    pub(crate) closed: AtomicBool,
    next_ingress: AtomicU64,
    /// The unusable ring directory was logged.
    dir_logged: AtomicBool,
}

impl State {
    pub(crate) fn new(config: &RingHostConfig) -> State {
        State {
            budget: RingBudget::new(config.budget),
            rings: Rings::default(),
            closed: AtomicBool::new(false),
            next_ingress: AtomicU64::new(INGRESS_BASE),
            dir_logged: AtomicBool::new(false),
        }
    }

    /// Say once that the ring directory cannot be used, why, and what that means.
    fn note_unusable_dir(&self, reason: &str) {
        if !self.dir_logged.swap(true, Ordering::Relaxed) {
            tracing::warn!(
                "no ring can be attached on this host: {} (the sessions that offer a ring are \
                 received over their route instead)",
                log_safe(reason)
            );
        }
    }
}

/// `text` as a log line may carry it: the heap's one cleaner of a peer's words
/// ([`ndn_heap::peer_words`]: escape sequences, controls and bidirectional marks removed, one line)
/// cut to 255 characters. Owner-supplied text (a ring's refusal) is cleaned the same way where the
/// heap shows it to a person (`RingRefused`'s `Display`), and logged only through this.
pub(crate) fn log_safe(text: &str) -> String {
    ndn_heap::peer_words(text).chars().take(255).collect()
}

pub(crate) fn random() -> Result<Zeroizing<[u8; 32]>, RingRefused> {
    let mut bytes = Zeroizing::new([0u8; 32]);
    getrandom::getrandom(&mut bytes[..]).map_err(|e| {
        RingRefused::Unavailable(format!(
            "the system's randomness is unavailable ({e}), so a ring's secret cannot be made: \
             fix this host's entropy source (getrandom)"
        ))
    })?;
    Ok(bytes)
}

/// The soft limit on open descriptors, from `/proc/self/limits` (`Max open files  <soft> <hard>`).
fn fd_soft_limit() -> Option<u64> {
    let limits = std::fs::read_to_string("/proc/self/limits").ok()?;
    parse_soft_limit(&limits)
}

fn parse_soft_limit(limits: &str) -> Option<u64> {
    let line = limits.lines().find(|l| l.starts_with("Max open files"))?;
    let soft = line
        .trim_start_matches("Max open files")
        .split_whitespace()
        .next()?;
    if soft == "unlimited" {
        Some(u64::MAX)
    } else {
        soft.parse().ok()
    }
}

/// Descriptors this process has open now.
fn fds_in_use() -> Option<u64> {
    Some(std::fs::read_dir("/proc/self/fd").ok()?.count() as u64)
}

/// What a ring that costs `cost` descriptors is refused for when `used` of `limit` are open.
fn fds_refusal(used: u64, limit: u64, cost: u64) -> Option<RingRefused> {
    (used.saturating_add(cost).saturating_add(FD_MARGIN) > limit).then(|| {
        RingRefused::Unavailable(format!(
            "the process is near its file descriptor limit ({used} of {limit}): close channels or \
             raise RLIMIT_NOFILE (a ring holds up to {cost} descriptors here, and {FD_MARGIN} are \
             kept free for the rest of the process)"
        ))
    })
}

/// Why the host did not offer a ring.
pub(crate) fn offer_refused(error: RingError) -> RingRefused {
    match error {
        RingError::BudgetSpent { used, limit, asked } => RingRefused::Unavailable(format!(
            "the host's ring budget is spent: close channels or raise RingHostConfig::budget \
             ({used} of {limit} octets of ring capacity are held and this ring needs {asked})"
        )),
        other => RingRefused::Unavailable(format!("the ring could not be offered: {other}")),
    }
}

/// Why the host did not attach a ring, in the heap's words.
pub(crate) fn attach_refused(error: RingError) -> RingRefused {
    match error {
        RingError::NotHere(_) => RingRefused::NotHere,
        RingError::Refused => RingRefused::Refused,
        // The owner's reason: the heap cleans it where it shows it to a person
        // (`RingRefused`'s `Display`), and the log has it through `log_safe`.
        RingError::Declined(why) => {
            tracing::debug!("a ring's owner declined the attach: {}", log_safe(&why));
            RingRefused::Declined(why)
        }
        // The owner's decline of a second forwarder, a kind of its own in the face: in the host's
        // words it is the same, and the text says so.
        RingError::RelaySlotTaken => RingRefused::Declined(RingError::RelaySlotTaken.to_string()),
        // An owner that is found and does not answer (twice) is not serving: the sender's process
        // is stuck or gone, and the receiver is an ordinary one of the route.
        RingError::NotServing { ms, last } => {
            tracing::debug!(
                "a ring's owner did not take the attach in {ms} ms: {}",
                log_safe(&last)
            );
            RingRefused::NotHere
        }
        RingError::RuntimeDir(why) => RingRefused::Unavailable(why.to_string()),
        other => RingRefused::Unavailable(format!("the ring could not be attached: {other}")),
    }
}

/// `attempt`, and once more after `pause` if the owner did not answer it: a briefly stalled owner
/// is not a sender that is elsewhere.
pub(crate) async fn with_one_retry<T, F, Fut>(
    pause: Duration,
    mut attempt: F,
) -> Result<T, RingError>
where
    F: FnMut() -> Fut,
    Fut: Future<Output = Result<T, RingError>>,
{
    match attempt().await {
        Err(RingError::NotServing { .. }) => {
            tokio::time::sleep(pause).await;
            attempt().await
        }
        other => other,
    }
}

/// `side` refused to bind the ring.
pub(crate) fn binding_refused(refusal: ndn_engine::side::SideRefusal) -> RingRefused {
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
    ensure_open(host)?;
    // A ring nobody carries onward strands every receiver that is not on it: refuse, so that the
    // channel stays on the node's fixed carrier, unless the host is told it is local-only.
    if host.binding().is_none() && !host.config().local_only {
        return Err(RingRefused::Unavailable(
            "no forwarder reads this host's rings: build the RingHost with an EngineBinding (the \
             engine that carries your links), or set RingHostConfig::local_only for a node whose \
             frames are read only by local readers"
                .to_owned(),
        ));
    }
    // The writer's end, and, with the host's forwarder reading the ring as its relay, that
    // reader's end here and its place on the writer's side.
    check_descriptors(
        host,
        FDS_PER_RING_WRITER as u64
            + if host.binding().is_some() {
                (FDS_PER_RING_PLACE + FDS_PER_RING_READER) as u64
            } else {
                0
            },
    )?;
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
        relay_secret: relay_secret.as_deref().copied(),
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
            let reader = RingFace::attach_relay(face, ring, &secret[..], &relay[..])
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
    // The heap's `RingOffered` holds the secrets by value; this function's copies are zeroed on drop.
    Ok(RingOffered {
        secret: *secret,
        relay_secret: relay_secret.as_deref().copied().unwrap_or([0; 32]),
        carrier,
    })
}

/// The host takes no more rings once it was closed.
pub(crate) fn ensure_open(host: &RingHost) -> Result<(), RingRefused> {
    if host.state().closed.load(Ordering::Acquire) {
        return Err(RingRefused::Unavailable(
            "this ring host was closed and offers no ring any more: make a new RingHost".to_owned(),
        ));
    }
    Ok(())
}

/// Refuse what would leave fewer than [`FD_MARGIN`] descriptors free after the `cost` of a ring's
/// end in this process: `used + cost + 64 > limit`, `limit` being the host's `fd_limit` or the
/// process's soft limit.
pub(crate) fn check_descriptors(host: &RingHost, cost: u64) -> Result<(), RingRefused> {
    if let Some(limit) = host.config().fd_limit.or_else(fd_soft_limit)
        && let Some(used) = fds_in_use()
        && let Some(refusal) = fds_refusal(used, limit, cost)
    {
        return Err(refusal);
    }
    Ok(())
}

/// Whether `ring` is served on this host and somebody listens at its socket: `NotHere` if not.
///
/// One look at the ring directory, and no connect at all if not: a ring of another host has no
/// socket in this one's directory. A directory this process cannot use (unset, relative, a
/// symlink, the wrong mode) is the same answer: the sender may be remote, and then its route works;
/// the reason is logged once. A socket is there: one connect says whether anybody listens at it (a
/// crashed owner leaves its file behind, and the attach's own retry loop, for an owner that is not
/// accepting yet, would spend two seconds on it before it said the same).
pub(crate) async fn reachable(host: &RingHost, ring: &Name) -> Result<(), RingRefused> {
    match served_here(ring) {
        Ok(true) => {}
        Ok(false) => return Err(RingRefused::NotHere),
        Err(e) => {
            host.state().note_unusable_dir(&e.to_string());
            return Err(RingRefused::NotHere);
        }
    }
    if !listening(ring).await {
        return Err(RingRefused::NotHere);
    }
    Ok(())
}

/// Attach to `ring` iff it is served on this host.
pub(crate) async fn attach(
    host: &RingHost,
    ring: &Name,
    secret: [u8; 32],
) -> Result<RingAttached, RingRefused> {
    attach_as(host, ring, secret, false).await
}

/// [`attach`] as the holder's **witness** of an attached app's ring: the owner gives it a reader's
/// place and does not count it as an attach, so the ring's welcome gate does not take it for a
/// receiver that came (`ndn_face_shm::RingRole::Witness`).
pub(crate) async fn attach_witness(
    host: &RingHost,
    ring: &Name,
    secret: [u8; 32],
) -> Result<RingAttached, RingRefused> {
    attach_as(host, ring, secret, true).await
}

async fn attach_as(
    host: &RingHost,
    ring: &Name,
    secret: [u8; 32],
    witness: bool,
) -> Result<RingAttached, RingRefused> {
    let secret = Zeroizing::new(secret);
    reachable(host, ring).await?;
    let ingress = host.state().next_ingress.fetch_add(1, Ordering::Relaxed);
    let face = with_one_retry(RETRY_PAUSE, || {
        let id = FaceId(ingress);
        let secret = &secret;
        async move {
            if witness {
                RingFace::attach_witness(id, ring, &secret[..]).await
            } else {
                RingFace::attach(id, ring, &secret[..]).await
            }
        }
    })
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
    let Some(file) = path
        .file_name()
        .and_then(|f| f.to_str())
        .and_then(|f| SocketName::new(f).ok())
    else {
        return true;
    };
    let Ok(Some(dir)) = RingDir::open(RING_LEAF, false) else {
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

#[cfg(test)]
mod tests {
    use std::sync::atomic::AtomicU32;

    use super::*;

    /// F8: what goes into a log line has no control characters and is at most 255 characters.
    #[test]
    fn owner_text_is_cleaned_for_the_log() {
        assert_eq!(log_safe("a\u{1b}[31mb\nc\u{7}d"), "ab cd");
        let long = "x".repeat(1_000);
        assert_eq!(log_safe(&long).len(), 255);
        assert_eq!(log_safe("plain words"), "plain words");
    }

    /// The owner of a ring is another program: what it says it declined with reaches a person
    /// through the heap's words of `RingRefused`, clean of escapes and controls.
    #[test]
    fn an_owners_decline_reaches_a_person_clean() {
        let refused = attach_refused(RingError::Declined(
            "no\u{1b}[31m thanks\u{1b}]0;title\u{7}\u{202e}!\nreader slots".into(),
        ));
        let words = refused.to_string();
        assert!(!words.chars().any(char::is_control), "{words:?}");
        assert!(!words.contains('\u{202e}'), "{words:?}");
        assert!(words.contains("no thanks!"), "{words:?}");
    }

    /// F10: refused when the descriptors in use, the ring's and the margin pass the limit.
    #[test]
    fn the_descriptor_check_keeps_a_margin() {
        assert!(fds_refusal(100, 1_024, 12).is_none());
        assert!(
            fds_refusal(1_024 - FD_MARGIN - 12, 1_024, 12).is_none(),
            "exactly fits"
        );
        let refused = fds_refusal(1_024 - FD_MARGIN - 11, 1_024, 12);
        match refused {
            Some(RingRefused::Unavailable(why)) => {
                assert!(
                    why.contains("(949 of 1024)") && why.contains("RLIMIT_NOFILE"),
                    "{why}"
                );
            }
            other => panic!("{other:?}"),
        }
        assert!(fds_refusal(u64::MAX, 1_000, 12).is_some(), "no overflow");
        assert!(
            fds_refusal(1_000, u64::MAX, 12).is_none(),
            "an unlimited process is never near it"
        );
    }

    #[test]
    fn the_soft_limit_is_read_from_the_limits_file() {
        let file = "Limit                     Soft Limit           Hard Limit           Units\n\
                    Max open files            1024                 524288               files\n";
        assert_eq!(parse_soft_limit(file), Some(1_024));
        assert_eq!(
            parse_soft_limit(
                "Max open files            unlimited            unlimited            files\n"
            ),
            Some(u64::MAX)
        );
        assert_eq!(parse_soft_limit("nothing"), None);
        assert!(fd_soft_limit().is_some(), "this process has a limit");
    }

    fn quiet() -> RingError {
        RingError::NotServing {
            ms: 5_000,
            last: "silent".into(),
        }
    }

    /// F4: an owner that did not answer is tried once more before it is "not here".
    #[tokio::test]
    async fn a_silent_owner_is_tried_once_more() {
        let calls = AtomicU32::new(0);
        let both: Result<(), RingError> = with_one_retry(Duration::from_millis(1), || {
            calls.fetch_add(1, Ordering::SeqCst);
            std::future::ready(Err(quiet()))
        })
        .await;
        assert!(matches!(both, Err(RingError::NotServing { .. })));
        assert_eq!(calls.load(Ordering::SeqCst), 2, "twice, not more");
        assert_eq!(attach_refused(both.unwrap_err()), RingRefused::NotHere);

        let calls = AtomicU32::new(0);
        let second = with_one_retry(Duration::from_millis(1), || {
            let n = calls.fetch_add(1, Ordering::SeqCst);
            std::future::ready(if n == 0 { Err(quiet()) } else { Ok(7) })
        })
        .await;
        assert_eq!(
            second.ok(),
            Some(7),
            "a stalled owner that answers the second time"
        );

        // Any other refusal is final at once.
        let calls = AtomicU32::new(0);
        let refused: Result<(), RingError> = with_one_retry(Duration::from_millis(1), || {
            calls.fetch_add(1, Ordering::SeqCst);
            std::future::ready(Err(RingError::Refused))
        })
        .await;
        assert!(matches!(refused, Err(RingError::Refused)));
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }
}
