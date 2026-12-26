//! What ndn-dv takes from whom when it verifies. Only a router's own DV key
//! speaks for it: a digest, a stranger's key and another router's key change
//! no binding, no sequence number, no route and no prefix. What a trusted
//! router says of a third is hearsay until that router's own Data bears it
//! out.

use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use ndn_packet::encode::{DataBuilder, InterestBuilder};
use ndn_packet::{Data, Interest, Name};
use ndn_routing::protocols::dv::pfx_sync::DvPfxSync;
use ndn_routing::protocols::dv::signing::{DvTrust, DvTrustHandle, TrustedKey};
use ndn_routing::protocols::dv::sync::{DvSync, SyncKind};
use ndn_security::{Ed25519Signer, SignWith, Signer};
use ndn_sync::{StateEntry, decode_svs_data, encode_svs_data};
use ndn_transport::FaceId;

fn name(s: &str) -> Name {
    s.parse().expect("valid name")
}

/// The DV key of router `/net/<id>`.
fn key(id: &str) -> Arc<Ed25519Signer> {
    let seed = [id.as_bytes()[0]; 32];
    let key = name(&format!("/net/{id}/32=DV/KEY/k"));
    Arc::new(Ed25519Signer::from_seed(&seed, key))
}

/// Router `/net/<own>`'s `static` trust in the keys of `others`.
fn trust(own: &str, others: &[&str]) -> DvTrustHandle {
    let trusted = others.iter().map(|id| {
        let key = key(id);
        TrustedKey {
            name: key.key_name().clone(),
            public_key: key.public_key().unwrap(),
        }
    });
    DvTrust::verified(key(own), trusted, None).into()
}

/// Router `/net/a`, trusting b and c.
fn adv_sync() -> DvSync {
    DvSync::with_trust(name("/net"), name("/net/a"), 1, trust("a", &["b", "c"]))
}

fn pfx_sync() -> DvPfxSync {
    DvPfxSync::with_trust(name("/net"), name("/net/a"), 1, trust("a", &["b", "c"]))
}

fn entry(id: &str, boot: u64, seq: u64) -> StateEntry {
    StateEntry {
        name: name(&format!("/net/{id}")),
        boot,
        seq,
    }
}

/// The Data of a Sync Interest: `named`, signed by `signer` (`None`: a
/// digest), saying `entries`.
fn sync_data(named: Name, signer: Option<&Ed25519Signer>, entries: &[StateEntry]) -> Bytes {
    let data = DataBuilder::new(named, &encode_svs_data(entries));
    match signer {
        Some(signer) => data.sign_with_sync(signer).unwrap(),
        None => data.sign_digest_sha256(),
    }
}

/// An Advertisement Sync Interest named as `/net/<from>`'s.
fn adv_interest(from: &str, signer: Option<&Ed25519Signer>, entries: &[StateEntry]) -> Bytes {
    let named = name(&format!("/localhop/net/{from}/32=DV/32=ADV/32=SYNC"));
    InterestBuilder::new(name("/localhop/net/32=DV/32=ADS/32=ACT"))
        .app_parameters(sync_data(named, signer, entries).to_vec())
        .build()
}

/// The state vector of a Prefix Sync Interest named as `/net/<from>`'s.
fn pfx_data(from: &str, signer: Option<&Ed25519Signer>, entries: &[StateEntry]) -> Bytes {
    let named = name(&format!("/net/32=DV/32=PFS/net/{from}/t=5/32=svs/v=3"));
    sync_data(named, signer, entries)
}

fn hear(sync: &DvSync, wire: &Bytes, face: u64) {
    let _ = sync.process_sync_interest(wire, FaceId(face), SyncKind::Active);
}

const B: &str = "/net/b";

#[track_caller]
fn assert_unknown(sync: &DvSync, router: &str, why: &str) {
    assert_eq!(sync.neighbor_face(&name(router)), None, "{why}: bound");
    assert_eq!(sync.neighbor_seq(&name(router)), None, "{why}: tracked");
}

#[test]
fn only_a_routers_own_trusted_key_makes_it_a_neighbour() {
    let sync = adv_sync();
    let says_b = [entry("b", 5, 1)];
    hear(&sync, &adv_interest("b", None, &says_b), 7);
    assert_unknown(&sync, B, "a digest");
    hear(&sync, &adv_interest("b", Some(&key("x")), &says_b), 7);
    assert_unknown(&sync, B, "a stranger's key");
    // A stranger naming b's key.
    let forged = Ed25519Signer::from_seed(&[1; 32], key("b").key_name().clone());
    hear(&sync, &adv_interest("b", Some(&forged), &says_b), 7);
    assert_unknown(&sync, B, "a forged signature");
    hear(&sync, &adv_interest("b", Some(&key("c")), &says_b), 7);
    assert_unknown(&sync, B, "another router's key");

    hear(&sync, &adv_interest("b", Some(&key("b")), &says_b), 7);
    assert_eq!(sync.neighbor_face(&name(B)), Some((FaceId(7), true)));
    assert_eq!(sync.neighbor_seq(&name(B)), Some((5, 1)));
}

/// The reference takes every entry of a neighbour's vector, whoever it names
/// (`advert_sync.go` `onStateVector`), though a router sends only its own.
#[test]
fn a_neighbour_announces_no_advertisement_but_its_own() {
    let sync = adv_sync();
    let wire = adv_interest(
        "b",
        Some(&key("b")),
        &[entry("b", 5, 1), entry("c", 9, u64::MAX)],
    );
    hear(&sync, &wire, 7);
    assert_eq!(sync.neighbor_seq(&name(B)), Some((5, 1)));
    assert_unknown(&sync, "/net/c", "b's word for c");
}

/// Whether a Sync Interest is active is said outside what is signed, and the
/// same one may be sent again: neither draws a live neighbour's routes to
/// another face. A newer number does, the neighbour having moved.
#[test]
fn a_replay_moves_no_live_neighbour() {
    let sync = adv_sync();
    let says = |seq| adv_interest("b", Some(&key("b")), &[entry("b", 5, seq)]);
    let _ = sync.process_sync_interest(&says(1), FaceId(7), SyncKind::Passive);
    hear(&sync, &says(1), 9);
    assert_eq!(sync.neighbor_face(&name(B)), Some((FaceId(7), false)));

    hear(&sync, &says(2), 9);
    assert_eq!(sync.neighbor_face(&name(B)), Some((FaceId(9), true)));
    // Face 9 was a stranger's, who called b's Sync Interest active: b, which
    // sends none that are, comes back all the same.
    let _ = sync.process_sync_interest(&says(3), FaceId(7), SyncKind::Passive);
    assert_eq!(sync.neighbor_face(&name(B)), Some((FaceId(7), false)));
}

/// An LVS schema can only narrow what a router's key says of its router: one
/// that lets b sign under any name makes it none of them.
#[test]
fn whatever_the_schema_a_key_speaks_for_its_own_router_only() {
    let schema = ndn_security::compile_lvs_to_binary(
        r#"
        #router: /_/_/"32=DV"/"KEY"/_
        #sync: /"net"/"32=DV"/"32=PFS"/"net"/_/_/_ <= #router
        #deeper: /"net"/"32=DV"/"32=PFS"/"net"/_/_/_/_ <= #router
    "#,
    )
    .unwrap();
    let schema = ndn_security::LvsModel::decode(&schema).unwrap();
    let trusted = ["b", "c"].map(|id| TrustedKey {
        name: key(id).key_name().clone(),
        public_key: key(id).public_key().unwrap(),
    });
    let trust = DvTrust::verified(key("a"), trusted, Some(schema));
    let sync = DvPfxSync::with_trust(name("/net"), name("/net/a"), 1, trust.into());
    let says = [entry("c", 5, 1)];
    let takes = |from, signer| {
        sync.process_sync_app_param(&pfx_data(from, Some(&key(signer)), &says))
            .is_ok()
    };
    assert!(takes("b", "b"));
    assert!(!takes("b", "c"), "c spoke for b");
    assert!(!takes("made-up/b", "b"), "b spoke for a router it made up");
}

/// A number of a start far ahead would outrank all the router's own for as
/// long; ndnd refuses it in Prefix Sync (`std/sync/svs.go`).
#[test]
fn a_start_time_more_than_a_day_ahead_is_refused() {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    for (boot, taken) in [(now + 2 * 86_400, false), (now + 3600, true)] {
        let says = [entry("b", boot, 1)];
        let sync = adv_sync();
        hear(&sync, &adv_interest("b", Some(&key("b")), &says), 7);
        assert_eq!(sync.neighbor_face(&name(B)).is_some(), taken);
        let sync = pfx_sync();
        let _ = sync.process_sync_app_param(&pfx_data("b", Some(&key("b")), &says));
        assert_eq!(!sync.queue_unfetched().is_empty(), taken);
    }
}

/// b, trusted, makes up routers: nobody could verify theirs, so nothing is
/// kept of them.
#[test]
fn made_up_routers_are_not_heard_of() {
    let sync = pfx_sync();
    let says = [entry("x", 5, 1), entry("y", 5, 1), entry("c", 5, 1)];
    let _ = sync.process_sync_app_param(&pfx_data("b", Some(&key("b")), &says));
    assert_eq!(sync.queue_unfetched(), [name("/net/c")]);
}

/// Of those with a fetch due the one tried least recently, whatever is said
/// of the others; never one no route leads to, nor one that nobody speaks of
/// any more.
#[test]
fn prefixes_are_fetched_in_turn() {
    let sync = pfx_sync();
    let hear = |says: &[StateEntry]| {
        let _ = sync.process_sync_app_param(&pfx_data("b", Some(&key("b")), says));
        sync.queue_unfetched();
    };
    let (b, c) = (name(B), name("/net/c"));
    hear(&[entry("b", 5, 1), entry("c", 5, 1)]);
    assert_eq!(sync.next_fetch(|router| *router == c), Some(c.clone()));
    sync.start_fetch(&c).unwrap();
    hear(&[entry("b", 5, 1), entry("c", 5, 1)]);
    assert_eq!(sync.next_fetch(|_| true), Some(b.clone()), "c had its turn");
    let fetch = sync.start_fetch(&b).unwrap();
    sync.mark_fetched(&fetch);
    hear(&[entry("b", 5, 2), entry("c", 5, 1)]);
    assert_eq!(sync.next_fetch(|_| true), Some(c.clone()), "b had its turn");
    sync.start_fetch(&c).unwrap();
    hear(&[]);
    assert_eq!(sync.next_fetch(|_| true), None, "taken back");
    hear(&[entry("b", 5, 2), entry("c", 5, 2)]);
    assert_eq!(sync.next_fetch(|_| true), Some(b), "c, named anew, waits");
}

/// b names a number of c's, and none, by turns: its word is not the first to
/// be tried each time.
#[test]
fn a_word_taken_back_and_given_anew_waits_its_turn() {
    let sync = pfx_sync();
    let c = name("/net/c");
    let hear = |from: &str, says: &[StateEntry]| {
        let _ = sync.process_sync_app_param(&pfx_data(from, Some(&key(from)), says));
        sync.queue_unfetched();
    };
    hear("c", &[entry("c", 5, 3)]);
    let tried_c = (0..4).any(|round| {
        hear("b", &[]);
        hear("b", &[entry("c", 5, 1000 + round)]);
        sync.start_fetch(&c).unwrap().seq == 3
    });
    assert!(tried_c, "c's own number was never tried");
}

/// Forged Sync Interests in a trusted neighbour's name leave its binding,
/// its number and its liveness as they are.
#[test]
fn a_forgery_leaves_a_neighbour_as_it_is() {
    let sync = adv_sync();
    let genuine = adv_interest("b", Some(&key("b")), &[entry("b", 5, 1)]);
    hear(&sync, &genuine, 7);
    let forgery = [entry("b", u64::MAX, u64::MAX)];
    hear(&sync, &adv_interest("b", None, &forgery), 9);
    hear(&sync, &adv_interest("b", Some(&key("c")), &forgery), 9);
    assert_eq!(sync.neighbor_face(&name(B)), Some((FaceId(7), true)));
    assert_eq!(sync.neighbor_seq(&name(B)), Some((5, 1)));

    std::thread::sleep(Duration::from_millis(20));
    hear(&sync, &adv_interest("b", None, &forgery), 7);
    let dead = sync.dead_neighbors(std::time::Instant::now(), Duration::from_millis(20));
    assert_eq!(dead, [name(B)], "a forgery kept a silent neighbour alive");
}

/// Sync Interests carry no time, so one from before a restart verifies
/// still: replayed from elsewhere it must not draw the neighbour's routes
/// there. Once the neighbour is given up, any number starts it anew: its
/// clock may have gone back.
#[test]
fn a_replay_from_before_a_restart_moves_nothing() {
    let sync = adv_sync();
    let before = adv_interest("b", Some(&key("b")), &[entry("b", 5, 50)]);
    let after = adv_interest("b", Some(&key("b")), &[entry("b", 6, 1)]);
    hear(&sync, &after, 7);
    hear(&sync, &before, 9);
    assert_eq!(sync.neighbor_face(&name(B)), Some((FaceId(7), true)));
    assert_eq!(sync.neighbor_seq(&name(B)), Some((6, 1)));

    sync.forget_neighbor(&name(B));
    hear(&sync, &before, 9);
    assert_eq!(sync.neighbor_seq(&name(B)), Some((5, 50)));
}

#[test]
fn only_a_trusted_router_is_heard_in_prefix_sync() {
    let sync = pfx_sync();
    let says = [entry("b", 5, 1), entry("c", 5, 1)];
    for (signer, why) in [
        (None, "a digest"),
        (Some(key("x")), "a stranger's key"),
        (Some(key("c")), "another router's key"),
    ] {
        let _ = sync.process_sync_app_param(&pfx_data("b", signer.as_deref(), &says));
        assert!(sync.queue_unfetched().is_empty(), "{why} was heard");
    }
    let _ = sync.process_sync_app_param(&pfx_data("b", Some(&key("b")), &says));
    assert_eq!(sync.queue_unfetched().len(), 2);
}

/// What `sync` tells the others it holds of `/net/<id>`.
fn relayed(sync: &DvPfxSync, id: &str) -> Option<(u64, u64)> {
    let wire = sync.build_sync_interest().unwrap();
    let interest = Interest::decode(wire).unwrap();
    let data = Data::decode(interest.app_parameters().unwrap().clone()).unwrap();
    decode_svs_data(data.content().unwrap())
        .unwrap()
        .into_iter()
        .find(|e| e.name == name(&format!("/net/{id}")))
        .map(|e| (e.boot, e.seq))
}

/// b, trusted, says c is at a number c never reaches, over and over. c's own
/// word is still tried, and b's is passed on to nobody.
#[test]
fn a_trusted_router_cannot_freeze_anothers_prefixes() {
    let sync = pfx_sync();
    let c = name("/net/c");
    let mut taken = None;
    for round in 0..4 {
        let lie = [entry("c", 5, u64::MAX - round)];
        let _ = sync.process_sync_app_param(&pfx_data("b", Some(&key("b")), &lie));
        let truth = [entry("c", 5, 3)];
        let _ = sync.process_sync_app_param(&pfx_data("c", Some(&key("c")), &truth));
        let _ = sync.process_sync_app_param(&pfx_data("b", Some(&key("b")), &lie));
        sync.queue_unfetched();
        assert_eq!(relayed(&sync, "c"), None, "hearsay was passed on");
        // c serves only its own number: a fetch of any other fails.
        let fetch = sync.start_fetch(&c).expect("something is unfetched");
        if (fetch.boot, fetch.seq) == (5, 3) {
            sync.mark_fetched(&fetch);
            taken = Some(fetch);
            break;
        }
    }
    assert!(taken.is_some(), "c's own number was never tried");
    assert_eq!(relayed(&sync, "c"), Some((5, 3)));
}

/// Prefix Data of an earlier start of c does not replace that of its
/// current one.
#[test]
fn an_earlier_start_of_a_router_is_not_fetched_again() {
    let sync = pfx_sync();
    let c = name("/net/c");
    let _ = sync.process_sync_app_param(&pfx_data("c", Some(&key("c")), &[entry("c", 6, 1)]));
    sync.queue_unfetched();
    let fetch = sync.start_fetch(&c).unwrap();
    sync.mark_fetched(&fetch);
    let _ = sync.process_sync_app_param(&pfx_data("c", Some(&key("c")), &[entry("c", 5, 50)]));
    assert!(sync.queue_unfetched().is_empty());
}
