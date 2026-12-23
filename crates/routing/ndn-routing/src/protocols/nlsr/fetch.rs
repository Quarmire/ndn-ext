//! Fetching the LSAs sync announces.
//!
//! One task per LSA expresses its Interest, verifies the Data
//! ([`NlsrSecurity`]) and only then installs it; an LSA whose certificate is
//! not held waits in its task while the certificate is fetched. As in the
//! reference (`Lsdb::expressInterest`, `Lsdb::onFetchLsaError`), one that
//! cannot be had or does not verify is asked for again.
//!
//! What sync announces is not authenticated, by the reference either: its
//! routers and numbers may be invented. So at most [`MAX_PENDING`] LSAs are
//! pursued at a time, those of routers known to exist before others, and of
//! each router and type one number, with at most one other waiting its turn:
//! no announcement interrupts an attempt. One turned away is not lost: sync
//! announces a number again and again until its LSA is installed
//! (`PSyncConfig::confirm_learned`).

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use ndn_app::{AppError, Connection, Consumer, DemuxConnection};
use ndn_engine::observability::targets as t;
use ndn_packet::encode::InterestBuilder;
use ndn_packet::{Data, Name, NameComponent};
use ndn_transport::FaceId;
use tokio::sync::mpsc;
use tokio::task::{AbortHandle, JoinSet};
use tokio_util::sync::CancellationToken;
use tracing::{debug, warn};

use super::lsa::{Lsa, LsaType};
use super::lsdb::{InstallResult, LsaKey, Lsdb};
use super::security::NlsrSecurity;
use super::sync::encode_nni_minimal;

/// LSAs pursued at once.
const MAX_PENDING: usize = 256;
/// `LSA_INTEREST_LIFETIME_DEFAULT` (`NLSR/src/conf-parameter.hpp`): also the
/// pause before asking again after anything but a timeout.
const LSA_INTEREST_LIFETIME: Duration = Duration::from_secs(4);
/// How often a refused answer is asked for again at once before a pause: the
/// genuine one was lost to it, but answers forged one after the other must
/// not have this router flood its neighbour.
const PROMPT_RETRIES: u32 = 3;
/// Between any two attempts, of whatever LSAs: a hundred a second, so that
/// announcements of ever more routers do not have this router flood its
/// neighbour. The LSAs of 500 routers take ten seconds.
const PACE: Duration = Duration::from_millis(10);
/// `LSA_REFRESH_TIME_MAX` (`NLSR/src/conf-parameter.hpp`).
const FETCH_DEADLINE: Duration = Duration::from_secs(7200);

pub(super) struct LsaFetcher {
    pub lsa_prefix: Name,
    pub network: Name,
    pub lsdb: Arc<Lsdb>,
    pub security: Arc<NlsrSecurity>,
    /// The neighbour asked, for the LSA and for the certificates it needs.
    pub neighbor: Option<FaceId>,
    /// The routers configured as neighbours.
    pub neighbors: Vec<Name>,
    pub conn: Arc<DemuxConnection>,
    pub pending: Pending,
    pub pace: Pace,
}

/// Lets attempts through, in turn, [`PACE`] apart.
pub(super) struct Pace(tokio::sync::Mutex<tokio::time::Interval>);

impl Pace {
    pub fn new() -> Self {
        let mut interval = tokio::time::interval(PACE);
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        Self(tokio::sync::Mutex::new(interval))
    }
}

/// The LSAs being fetched, one per router and type.
#[derive(Default)]
pub(super) struct Pending(Mutex<HashMap<LsaKey, Fetch>>);

struct Fetch {
    /// The number asked for.
    seq_no: u64,
    /// Another announced since, asked for when that one fails.
    next: Option<u64>,
    /// Of a router known to exist, as of when that was last asked.
    known: bool,
    /// Attempts that brought no LSA to install.
    failures: u32,
    task: AbortHandle,
}

impl Pending {
    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<LsaKey, Fetch>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// Why an attempt brought no LSA to install, and how long to wait before the
/// next.
struct Miss(Duration, String);

impl LsaFetcher {
    pub async fn run(
        self: Arc<Self>,
        mut announced: mpsc::Receiver<(Name, LsaType, u64)>,
        cancel: CancellationToken,
    ) {
        // Dropped with this future: no fetch outlives it.
        let mut tasks = JoinSet::new();
        loop {
            tokio::select! {
                biased;
                _ = cancel.cancelled() => break,
                Some(_) = tasks.join_next() => {}
                Some((origin_router, lsa_type, seq_no)) = announced.recv() => {
                    self.begin(&mut tasks, LsaKey { origin_router, lsa_type }, seq_no);
                }
            }
        }
    }

    /// Whether `router` exists: it is a neighbour, or an LSA of it is held.
    fn knows(&self, router: &Name) -> bool {
        self.neighbors.contains(router)
            || [LsaType::Adjacency, LsaType::Name]
                .into_iter()
                .any(|t| self.lsdb.lookup(router, t).is_some())
    }

    fn begin(self: &Arc<Self>, tasks: &mut JoinSet<()>, key: LsaKey, seq_no: u64) {
        if !self
            .lsdb
            .is_lsa_new(&key.origin_router, key.lsa_type, seq_no)
        {
            return;
        }
        let known = self.knows(&key.origin_router);
        let mut pending = self.pending.lock();
        // Either number may be the invented one: each has its turn.
        if let Some(current) = pending.get_mut(&key) {
            if current.seq_no != seq_no {
                current.next.get_or_insert(seq_no);
            }
            return;
        }
        if pending.len() >= MAX_PENDING {
            // Room is made first of routers only sync has named, which it
            // may have invented, then of what has failed most: a router
            // that exists usually answers the first time.
            let worst = loop {
                let worst = pending
                    .iter_mut()
                    .max_by_key(|(_, f)| (!f.known, f.failures));
                let Some((k, f)) = worst else { break None };
                // It may have become known since it was last asked.
                if !f.known && self.knows(&k.origin_router) {
                    f.known = true;
                    continue;
                }
                break ((!f.known, f.failures) > (!known, 0)).then(|| k.clone());
            };
            let Some(dropped) = worst.and_then(|k| pending.remove_entry(&k)) else {
                debug!(
                    target: t::ROUTING_NLSR,
                    router = %key.origin_router, lsa_type = ?key.lsa_type, seq_no,
                    "NLSR: {MAX_PENDING} LSAs are being fetched; this one is not"
                );
                return;
            };
            dropped.1.task.abort();
            debug!(
                target: t::ROUTING_NLSR,
                router = %dropped.0.origin_router, lsa_type = ?dropped.0.lsa_type,
                "NLSR: {MAX_PENDING} LSAs are being fetched; gave this one up"
            );
        }
        let task = tasks.spawn(Arc::clone(self).pursue(key.clone(), seq_no));
        pending.insert(
            key,
            Fetch {
                seq_no,
                next: None,
                known,
                failures: 0,
                task,
            },
        );
    }

    /// Ask for the LSA until it, or another of its key announced meanwhile,
    /// is installed or given up.
    async fn pursue(self: Arc<Self>, key: LsaKey, mut seq_no: u64) {
        let mut prompt = 0;
        let deadline = tokio::time::Instant::now() + FETCH_DEADLINE;
        let mut said = false;
        loop {
            let Err(Miss(pause, why)) = self.attempt(&key, seq_no).await else {
                break;
            };
            // Once per LSA: a neighbour can keep one failing.
            if !said {
                warn!(
                    target: t::ROUTING_NLSR,
                    router = %key.origin_router, lsa_type = ?key.lsa_type, seq_no, %why,
                    "NLSR: LSA not installed"
                );
                said = true;
            } else {
                debug!(
                    target: t::ROUTING_NLSR,
                    router = %key.origin_router, lsa_type = ?key.lsa_type, seq_no, %why,
                    "NLSR: LSA still not installed"
                );
            }
            if tokio::time::Instant::now() + pause >= deadline {
                break;
            }
            if let Some(fetch) = self.pending.lock().get_mut(&key) {
                fetch.failures += 1;
                if let Some(next) = fetch.next.take() {
                    fetch.seq_no = next;
                    seq_no = next;
                }
            }
            if prompt < PROMPT_RETRIES {
                prompt += 1;
            } else {
                prompt = 0;
                tokio::time::sleep(pause).await;
            }
        }
        self.pending.lock().remove(&key);
    }

    async fn attempt(&self, key: &LsaKey, seq_no: u64) -> Result<(), Miss> {
        let name = self.lsa_name(key, seq_no);
        // As ndn-cxx's `SegmentFetcher` asks. This forwarder's own cache is
        // not consulted at all (`NlsrIo`).
        let interest = InterestBuilder::new(name.clone())
            .lifetime(LSA_INTEREST_LIFETIME)
            .must_be_fresh()
            .can_be_prefix();
        self.pace.0.lock().await.tick().await;
        let mut consumer = Consumer::new(Arc::clone(&self.conn) as Arc<dyn Connection>);
        let fetched = match self.neighbor {
            Some(face) => consumer.fetch_with_on(face, interest).await,
            None => consumer.fetch_with(interest).await,
        };
        let data = fetched.map_err(|e| {
            let pause = match e {
                AppError::Timeout => Duration::ZERO,
                _ => LSA_INTEREST_LIFETIME,
            };
            Miss(pause, e.to_string())
        })?;
        let refused = |why| Miss(LSA_INTEREST_LIFETIME, why);
        if !is_first_segment_of(&data, &name) {
            return Err(refused(format!("{} answered for it", data.name)));
        }
        self.security
            .check(&data, &key.origin_router, self.neighbor)
            .await
            .map_err(refused)?;
        let content = data.content().cloned().unwrap_or_default();
        let lsa = Lsa::wire_decode(key.lsa_type, content)
            .map_err(|e| refused(format!("it does not decode: {e}")))?;
        // The signature binds the Data's name to its router; the LSA inside
        // must be that router's too, or one router could speak for another.
        // The reference installs whatever origin the content claims.
        if *lsa.origin_router() != key.origin_router {
            return Err(refused(format!(
                "its content is an LSA of {}",
                lsa.origin_router()
            )));
        }
        // Its name's number is its own (`Lsdb::processInterestForLsa`).
        if lsa.seq_no() != seq_no {
            return Err(refused(format!("its content is number {}", lsa.seq_no())));
        }
        let result = self.lsdb.install(lsa);
        if result == InstallResult::Invalid {
            return Err(refused("it has expired".to_owned()));
        }
        debug!(
            target: t::ROUTING_NLSR,
            router = %key.origin_router, lsa_type = ?key.lsa_type, seq_no, ?result,
            "NLSR: LSA fetched"
        );
        Ok(())
    }

    /// `<lsa_prefix>/<router without the network>/<TYPE>/<seqNo>`
    /// (`Lsdb::processUpdateFromSync`).
    fn lsa_name(&self, key: &LsaKey, seq_no: u64) -> Name {
        let mut name = self.lsa_prefix.clone();
        for comp in &key.origin_router.components()[self.network.len()..] {
            name = name.append_component(comp.clone());
        }
        name.append(key.lsa_type.component())
            .append_component(NameComponent::generic(encode_nni_minimal(seq_no)))
    }
}

/// Whether `data` is `<lsa>/<version>/<segment 0>`, the name an LSA's Data
/// carries (`Lsdb::processInterestForLsa`).
fn is_first_segment_of(data: &Data, lsa: &Name) -> bool {
    let comps = data.name.components();
    comps.len() == lsa.len() + 2
        && comps[lsa.len()].as_version().is_some()
        && comps[lsa.len() + 1].as_segment() == Some(0)
}

#[cfg(test)]
mod tests {
    use ndn_app::InProcConnection;
    use ndn_face::local::InProcFace;

    use super::*;

    fn key(router: usize) -> LsaKey {
        LsaKey {
            origin_router: format!("/net/r{router}").parse().unwrap(),
            lsa_type: LsaType::Name,
        }
    }

    /// A fetcher and its face, to be kept, on which nothing answers.
    fn fetcher() -> (InProcFace, Arc<LsaFetcher>) {
        let (face, handle) = InProcFace::new(FaceId(1), 1024);
        let network: Name = "/net".parse().unwrap();
        let fetcher = Arc::new(LsaFetcher {
            lsa_prefix: "/localhop/net/nlsr/LSA".parse().unwrap(),
            lsdb: Arc::new(Lsdb::new("/net/own".parse().unwrap())),
            network,
            security: Arc::new(NlsrSecurity::Unverified { key: None }),
            neighbor: Some(FaceId(2)),
            neighbors: vec![],
            conn: DemuxConnection::new(Arc::new(InProcConnection::new(handle))),
            pending: Pending::default(),
            pace: Pace::new(),
        });
        (face, fetcher)
    }

    /// Sync is not authenticated: however many routers it announces, at most
    /// `MAX_PENDING` LSAs are pursued. One that failed makes room; none that
    /// has not yet been tried does.
    #[tokio::test(start_paused = true)]
    async fn announcements_cannot_grow_the_queue() {
        let (_face, fetcher) = fetcher();
        let mut tasks = JoinSet::new();
        for router in 0..MAX_PENDING + 10 {
            fetcher.begin(&mut tasks, key(router), 1);
        }
        assert_eq!(fetcher.pending.lock().len(), MAX_PENDING);
        assert!(!fetcher.pending.lock().contains_key(&key(MAX_PENDING)));

        fetcher.pending.lock().get_mut(&key(7)).unwrap().failures = 1;
        fetcher.begin(&mut tasks, key(MAX_PENDING), 1);
        let pending = fetcher.pending.lock();
        assert_eq!(pending.len(), MAX_PENDING);
        assert!(pending.contains_key(&key(MAX_PENDING)));
        assert!(!pending.contains_key(&key(7)), "the failed one made room");

        // A router whose LSAs are held is no invention of the announcer's:
        // its newer one is fetched whatever fills the queue.
        drop(pending);
        let known = key(9999);
        fetcher.lsdb.install(Lsa::Name(super::super::lsa::NameLsa {
            origin_router: known.origin_router.clone(),
            seq_no: 1,
            // 2100-01-01
            expiration_ms: 4_102_444_800_000,
            prefixes: vec![],
        }));
        fetcher.begin(&mut tasks, known.clone(), 2);
        let pending = fetcher.pending.lock();
        assert_eq!(pending.len(), MAX_PENDING);
        assert!(pending.contains_key(&known));

        // Nor is one whose first LSA came while another was being fetched.
        drop(pending);
        let proven = key(8);
        fetcher.pending.lock().get_mut(&proven).unwrap().failures = 9;
        fetcher
            .lsdb
            .install(Lsa::Adjacency(super::super::lsa::AdjacencyLsa {
                origin_router: proven.origin_router.clone(),
                seq_no: 1,
                expiration_ms: 4_102_444_800_000,
                adjacencies: vec![],
            }));
        fetcher.pending.lock().get_mut(&key(9)).unwrap().failures = 1;
        fetcher.begin(&mut tasks, key(MAX_PENDING + 1), 1);
        let pending = fetcher.pending.lock();
        assert!(pending.contains_key(&proven));
        assert!(!pending.contains_key(&key(9)));
    }

    /// A number sync invents for a router does not displace the genuine one
    /// being fetched, nor keep it out once it has failed itself.
    #[tokio::test(start_paused = true)]
    async fn an_invented_number_does_not_keep_out_the_genuine_one() {
        let (_face, fetcher) = fetcher();
        let mut tasks = JoinSet::new();
        let seq_no = |k| fetcher.pending.lock().get(&key(k)).unwrap().seq_no;
        fetcher.begin(&mut tasks, key(1), 5);
        fetcher.begin(&mut tasks, key(2), u64::MAX);
        for invented in 100..200 {
            fetcher.begin(&mut tasks, key(1), invented);
        }
        fetcher.begin(&mut tasks, key(2), 5);
        assert_eq!(seq_no(1), 5, "the genuine fetch goes on");
        assert_eq!(tasks.len(), 2, "one fetch for each router's LSA");

        // An Interest goes unanswered for its lifetime (and a margin).
        tokio::time::sleep(2 * LSA_INTEREST_LIFETIME).await;
        assert_eq!(seq_no(2), 5, "the invented one had its turn");
        fetcher.begin(&mut tasks, key(1), 5);
        tokio::time::sleep(2 * LSA_INTEREST_LIFETIME).await;
        assert_eq!(seq_no(1), 5, "and announced again, it has another");
    }

    /// Nor do announcements of ever more routers.
    #[tokio::test(start_paused = true)]
    async fn attempts_are_paced_overall() {
        use ndn_transport::Transport as _;
        let (face, fetcher) = fetcher();
        let mut tasks = JoinSet::new();
        for router in 0..MAX_PENDING {
            fetcher.begin(&mut tasks, key(router), 1);
        }
        let started = tokio::time::Instant::now();
        for _ in 0..200 {
            face.recv_bytes().await.unwrap();
        }
        assert!(started.elapsed() >= Duration::from_secs(1));
    }

    /// A refused answer is asked for again at once, and forgeries however
    /// fast do not make this router flood the neighbour.
    #[tokio::test(start_paused = true)]
    async fn refusals_are_answered_promptly_but_not_endlessly() {
        use ndn_transport::Transport as _;
        let (face, fetcher) = fetcher();
        let mut tasks = JoinSet::new();
        fetcher.begin(&mut tasks, key(1), 5);
        let started = tokio::time::Instant::now();
        let mut asked = Vec::new();
        while asked.len() < 9 {
            let lp = ndn_packet::lp::LpPacket::decode(face.recv_bytes().await.unwrap()).unwrap();
            let interest = ndn_packet::Interest::decode(lp.fragment.unwrap()).unwrap();
            asked.push(started.elapsed().as_secs());
            let name = (*interest.name).clone().append("forged");
            let forged = ndn_packet::encode::DataBuilder::new(name, b"").sign_digest_sha256();
            face.send_bytes(forged).await.unwrap();
        }
        assert_eq!(asked, [0, 0, 0, 0, 4, 4, 4, 4, 8]);
    }
}
