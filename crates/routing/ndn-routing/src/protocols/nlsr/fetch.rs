//! Fetching the LSAs sync announces.
//!
//! One task per LSA expresses its Interest, verifies the Data
//! ([`NlsrSecurity`]) and only then installs it; an LSA whose certificate is
//! not held waits in its task while the certificate is fetched. As in the
//! reference (`Lsdb::expressInterest`, `Lsdb::onFetchLsaError`), one that
//! cannot be had or does not verify is asked for again, until a newer one of
//! the router is announced or [`FETCH_DEADLINE`] passes: sync announces a
//! sequence number once.
//!
//! What sync announces is not authenticated, by the reference either, so at
//! most [`MAX_PENDING`] LSAs are pursued at a time, those of routers known
//! to exist before others.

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
use super::lsdb::{LsaKey, Lsdb};
use super::security::NlsrSecurity;
use super::sync::encode_nni_minimal;

/// LSAs pursued at once.
const MAX_PENDING: usize = 256;
/// `LSA_INTEREST_LIFETIME_DEFAULT` (`NLSR/src/conf-parameter.hpp`): also the
/// pause before asking again after anything but a timeout.
const LSA_INTEREST_LIFETIME: Duration = Duration::from_secs(4);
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
}

/// The LSAs being fetched, one per router and type.
#[derive(Default)]
pub(super) struct Pending(Mutex<HashMap<LsaKey, Fetch>>);

struct Fetch {
    seq_no: u64,
    /// Of a neighbour, or of a router an LSA of which is held.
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

/// Why an attempt brought no LSA to install.
enum Miss {
    /// Ask again after this long.
    Retry(Duration, String),
    /// The LSA itself is unusable; asking again brings the same one.
    Unusable(String),
}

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

    /// Whether any LSA of `key`'s router is held: it exists.
    fn holds_lsa_of(&self, key: &LsaKey) -> bool {
        [LsaType::Adjacency, LsaType::Name, LsaType::Coordinate]
            .into_iter()
            .any(|t| self.lsdb.lookup(&key.origin_router, t).is_some())
    }

    fn begin(self: &Arc<Self>, tasks: &mut JoinSet<()>, key: LsaKey, seq_no: u64) {
        if !self
            .lsdb
            .is_lsa_new(&key.origin_router, key.lsa_type, seq_no)
        {
            return;
        }
        let known = self.neighbors.contains(&key.origin_router) || self.holds_lsa_of(&key);
        let mut pending = self.pending.lock();
        match pending.get(&key) {
            Some(current) if current.seq_no >= seq_no => return,
            Some(older) => older.task.abort(),
            None if pending.len() >= MAX_PENDING => {
                // Room is made first of routers only sync has named, which it
                // may have invented, then of what has failed most: a router
                // that exists usually answers the first time.
                let expendable = |known: bool, failures: u32| (!known, failures);
                let worst = pending
                    .iter()
                    .map(|(k, f)| (expendable(f.known, f.failures), k))
                    .max_by_key(|(rank, _)| *rank)
                    .filter(|(rank, _)| *rank > expendable(known, 0))
                    .map(|(_, k)| k.clone());
                let Some(dropped) = worst.and_then(|k| pending.remove_entry(&k)) else {
                    warn!(
                        target: t::ROUTING_NLSR,
                        router = %key.origin_router, lsa_type = ?key.lsa_type, seq_no,
                        "NLSR: {MAX_PENDING} LSAs are being fetched; this one is not"
                    );
                    return;
                };
                dropped.1.task.abort();
                warn!(
                    target: t::ROUTING_NLSR,
                    router = %dropped.0.origin_router, lsa_type = ?dropped.0.lsa_type,
                    "NLSR: {MAX_PENDING} LSAs are being fetched; gave this one up"
                );
            }
            None => {}
        }
        let task = tasks.spawn(Arc::clone(self).pursue(key.clone(), seq_no));
        pending.insert(
            key,
            Fetch {
                seq_no,
                known,
                failures: 0,
                task,
            },
        );
    }

    /// Ask for the LSA until it is installed, unusable or given up.
    async fn pursue(self: Arc<Self>, key: LsaKey, seq_no: u64) {
        let deadline = tokio::time::Instant::now() + FETCH_DEADLINE;
        let mut said = false;
        loop {
            let (pause, why) = match self.attempt(&key, seq_no).await {
                Ok(()) => break,
                Err(Miss::Retry(pause, why)) => (Some(pause), why),
                Err(Miss::Unusable(why)) => (None, why),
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
            let Some(pause) = pause else { break };
            if tokio::time::Instant::now() + pause >= deadline {
                break;
            }
            if let Some(fetch) = self.pending.lock().get_mut(&key) {
                fetch.failures += 1;
            }
            tokio::time::sleep(pause).await;
        }
        let mut pending = self.pending.lock();
        if pending.get(&key).is_some_and(|f| f.seq_no == seq_no) {
            pending.remove(&key);
        }
    }

    async fn attempt(&self, key: &LsaKey, seq_no: u64) -> Result<(), Miss> {
        let name = self.lsa_name(key, seq_no);
        // A forgery cached on the way is not had again once it is stale
        // (ndn-cxx `SegmentFetcher` asks the same).
        let interest = InterestBuilder::new(name.clone())
            .lifetime(LSA_INTEREST_LIFETIME)
            .must_be_fresh()
            .can_be_prefix();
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
            Miss::Retry(pause, e.to_string())
        })?;
        let refused = |why| Miss::Retry(LSA_INTEREST_LIFETIME, why);
        if !is_first_segment_of(&data, &name) {
            return Err(refused(format!("{} answered for it", data.name)));
        }
        self.security
            .check(&data, &key.origin_router, self.neighbor)
            .await
            .map_err(refused)?;
        let content = data.content().cloned().unwrap_or_default();
        let lsa = Lsa::wire_decode(key.lsa_type, content)
            .map_err(|e| Miss::Unusable(format!("it does not decode: {e}")))?;
        // The signature binds the Data's name to its router; the LSA inside
        // must be that router's too, or one router could speak for another.
        // The reference installs whatever origin the content claims.
        if *lsa.origin_router() != key.origin_router {
            return Err(refused(format!(
                "its content is an LSA of {}",
                lsa.origin_router()
            )));
        }
        let result = self.lsdb.install(lsa);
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

    /// Sync is not authenticated: however many routers it announces, at most
    /// `MAX_PENDING` LSAs are pursued. One that failed makes room; none that
    /// has not yet been tried does.
    #[tokio::test(start_paused = true)]
    async fn announcements_cannot_grow_the_queue() {
        // Nothing answers on the face, which is kept.
        let (_face, handle) = InProcFace::new(FaceId(1), 1024);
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
        });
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
    }
}
