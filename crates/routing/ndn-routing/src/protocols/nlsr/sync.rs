//! PSync adapter for LSA flooding.
//!
//! Maps NLSR's three LSA namespaces (NAME, ADJACENCY, COORDINATE) onto
//! a generic sync protocol. User prefixes follow:
//!
//! ```text
//! <lsa_prefix>/<router_components…>/<LSA_TYPE>/<seq_no>
//! ```
//!
//! `NlsrSync` subscribes to LSDB events and:
//! - on every LSA install/update, publishes user prefix + seq_no to PSync;
//! - on a PSync `SyncUpdate`, has the LSA it names fetched
//!   (`super::fetch`). Sync Data itself is not authenticated, by the
//!   reference either (`PSync/full-producer.cpp` accepts any signer), so it
//!   carries no LSA, and what it names enters this router's sync state only
//!   with the LSA, once that verified and was installed
//!   (`PSyncConfig::confirm_learned`). The reference takes any number in at
//!   once, and an invented one then hides the router's genuine LSAs.
//!
//! C++ ref: `NLSR/src/communication/sync-{logic-handler,protocol-adapter}.{hpp,cpp}`.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use ndn_engine::observability::targets as t;
use ndn_packet::Name;
use ndn_sync::SyncHandle;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;
use tracing::debug;

use crate::protocols::nlsr::lsa::{Lsa, LsaType};
use crate::protocols::nlsr::lsdb::{Lsdb, LsdbUpdate};

/// How often at most this router goes on from its own numbers seen in sync,
/// originating new LSAs: anybody can put them there.
const OWN_SEQ_INTERVAL: Duration = Duration::from_secs(5);

/// Drives LSDB synchronization: reconciles LSA sequence numbers with peers and
/// requests the LSAs this router is missing.
pub struct NlsrSync {
    own_router: Name,
    /// C++ NLSR excludes the network component from the IBLT user
    /// prefix but includes it in origin router names stored in the
    /// LSDB (`ConfParameter::getNetwork()`, NLSR/src/conf-parameter.hpp:115).
    network: Name,
    lsa_prefix: Name,
    lsdb: Arc<Lsdb>,
    route_notify: Arc<tokio::sync::Notify>,
    /// Receives the `(origin_router, lsa_type, seq_no)` PSync announces.
    lsa_fetch_tx: mpsc::Sender<(Name, LsaType, u64)>,
}

impl NlsrSync {
    /// Returns the sync object and an `Arc<Notify>` that fires after
    /// each LSDB adjacency or name LSA change — callers await it to
    /// trigger Dijkstra recomputation.
    pub fn new(
        own_router: Name,
        network: Name,
        lsa_prefix: Name,
        lsdb: Arc<Lsdb>,
        lsa_fetch_tx: mpsc::Sender<(Name, LsaType, u64)>,
    ) -> (Self, Arc<tokio::sync::Notify>) {
        let notify = Arc::new(tokio::sync::Notify::new());
        (
            Self {
                own_router,
                network,
                lsa_prefix,
                lsdb,
                route_notify: notify.clone(),
                lsa_fetch_tx,
            },
            notify,
        )
    }

    /// `<lsa_prefix>/<router_suffix>/<LSA_TYPE>` where `router_suffix`
    /// is `router` with leading network components stripped — C++
    /// NLSR stores only `siteName + routerName` in the IBLT
    /// (`makeLsaUserPrefix`, NLSR/src/communication/sync-logic-handler.hpp:47).
    pub fn user_prefix_for(&self, router: &Name, lsa_type: LsaType) -> Name {
        let network_len = self.network.components().len();
        let mut name = self.lsa_prefix.clone();
        for comp in router.components().iter().skip(network_len) {
            name = name.append_component(comp.clone());
        }
        name.append(lsa_type.component())
    }

    /// Put `lsa` in the sync state: this router originated or verified it.
    /// The number is a GenericNameComponent (0x08) with minimal NNI encoding
    /// (C++ `appendNumber()`, NLSR/src/communication/sync-logic-handler.cpp:49);
    /// `append_sequence_num()` (0x3A) would hash differently and break
    /// reconciliation.
    async fn publish(&self, sync: &SyncHandle, lsa: &Lsa) {
        let seq = ndn_packet::NameComponent::generic(encode_nni_minimal(lsa.seq_no()));
        let name = self
            .user_prefix_for(lsa.origin_router(), lsa.lsa_type())
            .append_component(seq);
        let _ = sync.publish(name).await;
    }

    /// Act on `router`'s LSA number `seq_no` being announced. The highest of
    /// this router's own goes to `own_seen`.
    async fn on_announced(
        &self,
        sync: &SyncHandle,
        own_seen: &mut HashMap<LsaType, u64>,
        router: Name,
        lsa_type: LsaType,
        seq_no: u64,
    ) {
        // Hyperbolic routing is not implemented; with it off the reference
        // ignores these too (`Lsdb::processUpdateFromSync`).
        if lsa_type == LsaType::Coordinate {
            return;
        }
        // A router does not fetch its own LSAs.
        if router == self.own_router {
            if self.lsdb.own_seq_reaches(lsa_type, seq_no) {
                let highest = own_seen.entry(lsa_type).or_default();
                *highest = seq_no.max(*highest);
            }
            return;
        }
        match self.lsdb.lookup(&router, lsa_type) {
            // Held already, and its event missed.
            Some(held) if held.seq_no() >= seq_no => self.publish(sync, &held).await,
            _ => {
                let _ = self.lsa_fetch_tx.send((router, lsa_type, seq_no)).await;
            }
        }
    }

    /// Parses `<lsa_prefix>/<router_components…>/<LSA_TYPE>/<seq_no>`.
    /// C++: `SyncLogicHandler::processUpdate`
    /// (NLSR/src/communication/sync-logic-handler.cpp:55).
    pub fn parse_update_name(&self, update_name: &Name) -> Option<(Name, LsaType, u64)> {
        let comps = update_name.components();
        let prefix_len = self.lsa_prefix.components().len();

        if comps.len() < prefix_len + 3 {
            return None;
        }

        for (a, b) in comps[..prefix_len].iter().zip(self.lsa_prefix.components()) {
            if a != b {
                return None;
            }
        }

        let seq_comp = comps.last()?;
        let seq_no = seq_comp
            .as_sequence_num()
            .or_else(|| parse_u64_component(&seq_comp.value))?;

        let type_comp = &comps[comps.len() - 2];
        let lsa_type = LsaType::from_component(&type_comp.value)?;

        // Prepend `network` to reconstruct the full origin router
        // name stored in the LSDB (C++ NLSR/src/lsdb.cpp:241).
        let router_comps = &comps[prefix_len..comps.len() - 2];
        if router_comps.is_empty() {
            return None;
        }
        let origin_router = Name::from_components(
            self.network
                .components()
                .iter()
                .chain(router_comps.iter())
                .cloned(),
        );

        Some((origin_router, lsa_type, seq_no))
    }

    /// Background task: LSA installs/updates publish user-prefix + seq_no to
    /// PSync; what PSync announces is queued for fetching; any AdjLSA /
    /// NameLSA change fires `route_notify`.
    pub async fn run(self: Arc<Self>, mut sync_handle: SyncHandle, cancel: CancellationToken) {
        let mut events = self.lsdb.event_stream();

        // Bootstrap: publish own LSAs that pre-existed before this task
        // subscribed (e.g. `lsdb.build_own_name_lsa()` runs at NLSR
        // startup), or peers never see our state and reconciliation
        // gets stuck at `we_have=0, they_have=0`.
        let snap = self.lsdb.snapshot();
        for lsa in snap
            .adjacency
            .iter()
            .chain(snap.name.iter())
            .chain(snap.coordinate.iter())
        {
            self.publish(&sync_handle, lsa).await;
        }

        let mut own_seen = HashMap::new();
        let mut go_on = tokio::time::interval(OWN_SEQ_INTERVAL);
        go_on.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                _ = cancel.cancelled() => break,

                _ = go_on.tick(), if !own_seen.is_empty() => {
                    for (lsa_type, seen) in own_seen.drain() {
                        self.lsdb.continue_own_seq(lsa_type, seen);
                    }
                }

                Ok(event) = events.recv() => {
                    if matches!(event.update, LsdbUpdate::Installed | LsdbUpdate::Updated) {
                        self.publish(&sync_handle, &event.lsa).await;
                    }

                    if matches!(event.lsa.lsa_type(), LsaType::Adjacency | LsaType::Name) {
                        self.route_notify.notify_one();
                    }
                }

                Some(update) = sync_handle.recv() => {
                    // Sync says only what exists: the LSA is fetched, and
                    // verified, by name (NLSR/src/lsdb.cpp:137).
                    match self.parse_update_name(&update.name) {
                        None => {
                            debug!(
                                target: t::ROUTING_NLSR,
                                name = %update.name,
                                "NlsrSync: malformed sync update name, skipping"
                            );
                        }
                        Some((router, lsa_type, seq_no)) => {
                            self.on_announced(&sync_handle, &mut own_seen, router, lsa_type, seq_no)
                                .await;
                        }
                    }
                }
            }
        }
    }
}

/// Matches C++ `appendNumber()` output
/// (NLSR/src/communication/sync-logic-handler.cpp:49).
pub(super) fn encode_nni_minimal(n: u64) -> bytes::Bytes {
    let b = n.to_be_bytes();
    bytes::Bytes::copy_from_slice(match n {
        0..=0xFF => &b[7..],
        0x100..=0xFFFF => &b[6..],
        0x10000..=0xFFFF_FFFF => &b[4..],
        _ => &b,
    })
}

fn parse_u64_component(value: &[u8]) -> Option<u64> {
    match value.len() {
        1 => Some(value[0] as u64),
        2 => Some(u16::from_be_bytes([value[0], value[1]]) as u64),
        4 => Some(u32::from_be_bytes([value[0], value[1], value[2], value[3]]) as u64),
        8 => Some(u64::from_be_bytes(value.try_into().ok()?)),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use std::time::{SystemTime, UNIX_EPOCH};

    use ndn_packet::Name;

    use super::*;
    use crate::protocols::nlsr::lsa::{
        Lsa, LsaType,
        name::{NameLsa, PrefixInfo},
    };
    use crate::protocols::nlsr::lsdb::{InstallResult, Lsdb};

    fn name(s: &str) -> Name {
        s.parse().unwrap()
    }

    fn future_ms() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64
            + 300_000
    }

    fn make_sync(own_router: &str, network: &str) -> NlsrSync {
        let (tx, _rx) = mpsc::channel(1);
        let lsdb = Arc::new(Lsdb::new(name(own_router)));
        let (sync, _) = NlsrSync::new(
            name(own_router),
            name(network),
            name("/ndn/nlsr/LSA"),
            lsdb,
            tx,
        );
        sync
    }

    /// A router whose sequence numbers start over (a restart) learns from
    /// sync what it had reached and goes on from there, as in the reference
    /// (`Lsdb::processUpdateFromSync`): lower ones are old LSAs to everybody.
    #[tokio::test]
    async fn own_lsas_go_on_from_what_sync_remembers() {
        let sync = make_sync("/ndn/site/routerA", "/ndn");
        let own = name("/ndn/site/routerA");
        let lsdb = Arc::clone(&sync.lsdb);
        lsdb.build_own_name_lsa(&[name("/of/a")], 300_000);
        let mine = sync.user_prefix_for(&own, LsaType::Name);
        let (update_tx, update_rx) = mpsc::channel(1);
        let (publish_tx, mut published) = mpsc::channel(8);
        let cancel = CancellationToken::new();
        let handle = SyncHandle::new(update_rx, publish_tx, cancel.clone());
        tokio::spawn(Arc::new(sync).run(handle, cancel.clone()));
        let numbered = |n| {
            mine.clone()
                .append_component(ndn_packet::NameComponent::generic(encode_nni_minimal(n)))
        };
        assert_eq!(published.recv().await.unwrap().0, numbered(1));

        let update = ndn_sync::SyncUpdate {
            publisher: mine.to_string(),
            name: numbered(57),
            low_seq: 57,
            high_seq: 57,
            mapping: None,
            serving_party: None,
        };
        update_tx.send(update).await.unwrap();
        let next = tokio::time::timeout(std::time::Duration::from_secs(5), published.recv());
        assert_eq!(next.await.expect("published").unwrap().0, numbered(58));
        let Some(Lsa::Name(lsa)) = lsdb.lookup(&own, LsaType::Name) else {
            panic!("no own name LSA");
        };
        assert_eq!(lsa.seq_no, 58);
        assert_eq!(lsa.prefixes[0].name, name("/of/a"));
        cancel.cancel();
    }

    /// Numbers of its own anybody can invent do not have a router originate
    /// an LSA for each: it goes on from the highest, once an interval.
    #[tokio::test(start_paused = true)]
    async fn own_numbers_seen_are_gone_on_from_once_an_interval() {
        let sync = make_sync("/ndn/site/routerA", "/ndn");
        let own = name("/ndn/site/routerA");
        let lsdb = Arc::clone(&sync.lsdb);
        lsdb.build_own_name_lsa(&[name("/of/a")], 300_000);
        let mine = sync.user_prefix_for(&own, LsaType::Name);
        let (update_tx, update_rx) = mpsc::channel(256);
        let (publish_tx, mut published) = mpsc::channel(256);
        let cancel = CancellationToken::new();
        let handle = SyncHandle::new(update_rx, publish_tx, cancel.clone());
        tokio::spawn(Arc::new(sync).run(handle, cancel.clone()));
        for seq in (100..300u64).chain([u64::MAX]) {
            let seq_comp = ndn_packet::NameComponent::generic(encode_nni_minimal(seq));
            let update = ndn_sync::SyncUpdate {
                publisher: mine.to_string(),
                name: mine.clone().append_component(seq_comp),
                low_seq: seq,
                high_seq: seq,
                mapping: None,
                serving_party: None,
            };
            update_tx.send(update).await.unwrap();
        }
        tokio::time::sleep(std::time::Duration::from_secs(60)).await;
        let originated = std::iter::from_fn(|| published.try_recv().ok()).count();
        assert!(originated <= 3, "{originated} LSAs, the first included");
        let held = lsdb.lookup(&own, LsaType::Name).unwrap();
        assert_eq!(held.seq_no(), 300);
    }

    /// Anybody can put a number into sync. One no router reaches is not gone
    /// on from: after the last there is none for a newer LSA.
    #[test]
    fn a_number_no_router_reaches_is_not_gone_on_from() {
        let lsdb = Lsdb::new(name("/ndn/site/routerA"));
        lsdb.build_own_name_lsa(&[name("/of/a")], 300_000);
        lsdb.continue_own_seq(LsaType::Name, u64::MAX);
        let newer = lsdb.build_own_name_lsa(&[name("/of/a"), name("/of/b")], 300_000);
        assert_eq!(newer, InstallResult::Newer);
        lsdb.continue_own_seq(LsaType::Name, u64::MAX - 1);
        let newer = lsdb.build_own_name_lsa(&[name("/of/b")], 300_000);
        assert_eq!(newer, InstallResult::Newer);
        lsdb.continue_own_seq(LsaType::Name, u64::MAX);
        let newer = lsdb.build_own_name_lsa(&[], 300_000);
        assert_eq!(newer, InstallResult::Newer);
    }

    #[test]
    fn user_prefix_for_name_lsa() {
        // network=/ndn (1 component) — router suffix = /site/routerA (skip /ndn)
        let sync = make_sync("/ndn/site/routerA", "/ndn");
        let prefix = sync.user_prefix_for(&name("/ndn/site/routerA"), LsaType::Name);
        assert_eq!(prefix.to_string(), "/ndn/nlsr/LSA/site/routerA/NAME");
    }

    #[test]
    fn user_prefix_for_adjacency_lsa() {
        let sync = make_sync("/ndn/site/routerA", "/ndn");
        let prefix = sync.user_prefix_for(&name("/ndn/site/routerA"), LsaType::Adjacency);
        assert_eq!(prefix.to_string(), "/ndn/nlsr/LSA/site/routerA/ADJACENCY");
    }

    #[test]
    fn parse_update_name_roundtrip() {
        let sync = make_sync("/ndn/site/routerA", "/ndn");

        // PSync update name from routerB: lsa_prefix/routerB_suffix/NAME/seq=5
        // routerB suffix = /site/routerB (without network /ndn)
        let update_name = name("/ndn/nlsr/LSA/site/routerB/NAME").append_sequence_num(5);

        let (origin, lsa_type, seq_no) = sync
            .parse_update_name(&update_name)
            .expect("valid update name must parse");

        // origin_router should include the network prefix prepended back.
        assert_eq!(origin.to_string(), "/ndn/site/routerB");
        assert_eq!(lsa_type, LsaType::Name);
        assert_eq!(seq_no, 5);
    }

    /// G.04 sync loop — three-node LSDB convergence.
    ///
    /// Simulates one sync round: each node wire-encodes its own NameLSA and
    /// installs it directly into the other two nodes' LSDBs.  Verifies that
    /// all three LSDBs converge to holding three NameLSAs each.
    ///
    /// In a real deployment the PSync protocol drives this exchange; here we
    /// use direct wire-byte installation to isolate the LSDB logic from the
    /// network layer.  The PSync end-to-end path is tested in phase 6.
    #[test]
    fn sync_loop_three_node_convergence() {
        let router_a = name("/ndn/site/A");
        let router_b = name("/ndn/site/B");
        let router_c = name("/ndn/site/C");

        let lsdb_a = Lsdb::new(router_a.clone());
        let lsdb_b = Lsdb::new(router_b.clone());
        let lsdb_c = Lsdb::new(router_c.clone());

        let exp = future_ms();

        // Each node builds and installs its own NameLSA.
        let lsa_a = Lsa::Name(NameLsa {
            origin_router: router_a.clone(),
            seq_no: 1,
            expiration_ms: exp,
            prefixes: vec![PrefixInfo {
                name: name("/ndn/site/A/prefix"),
                cost: 0.0,
            }],
        });
        let lsa_b = Lsa::Name(NameLsa {
            origin_router: router_b.clone(),
            seq_no: 1,
            expiration_ms: exp,
            prefixes: vec![PrefixInfo {
                name: name("/ndn/site/B/prefix"),
                cost: 0.0,
            }],
        });
        let lsa_c = Lsa::Name(NameLsa {
            origin_router: router_c.clone(),
            seq_no: 1,
            expiration_ms: exp,
            prefixes: vec![PrefixInfo {
                name: name("/ndn/site/C/prefix"),
                cost: 0.0,
            }],
        });

        lsdb_a.install(lsa_a.clone());
        lsdb_b.install(lsa_b.clone());
        lsdb_c.install(lsa_c.clone());

        // Sync round: wire-encode each LSA and install into the other nodes' LSDBs.
        let wire_a = lsa_a.wire_encode();
        let wire_b = lsa_b.wire_encode();
        let wire_c = lsa_c.wire_encode();

        let decode_name = |bytes: bytes::Bytes| {
            Lsa::wire_decode(LsaType::Name, bytes).expect("valid NameLSA wire bytes")
        };

        assert_eq!(
            lsdb_b.install(decode_name(wire_a.clone())),
            InstallResult::Newer
        );
        assert_eq!(lsdb_c.install(decode_name(wire_a)), InstallResult::Newer);
        assert_eq!(
            lsdb_a.install(decode_name(wire_b.clone())),
            InstallResult::Newer
        );
        assert_eq!(lsdb_c.install(decode_name(wire_b)), InstallResult::Newer);
        assert_eq!(
            lsdb_a.install(decode_name(wire_c.clone())),
            InstallResult::Newer
        );
        assert_eq!(lsdb_b.install(decode_name(wire_c)), InstallResult::Newer);

        // After one sync round, all three LSDBs hold all three NameLSAs.
        let count_a = lsdb_a.iter_by_type(LsaType::Name).count();
        let count_b = lsdb_b.iter_by_type(LsaType::Name).count();
        let count_c = lsdb_c.iter_by_type(LsaType::Name).count();
        assert_eq!(count_a, 3, "LSDB_A: expected 3 NameLSAs, got {count_a}");
        assert_eq!(count_b, 3, "LSDB_B: expected 3 NameLSAs, got {count_b}");
        assert_eq!(count_c, 3, "LSDB_C: expected 3 NameLSAs, got {count_c}");
    }
}
