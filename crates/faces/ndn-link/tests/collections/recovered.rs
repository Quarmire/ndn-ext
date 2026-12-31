//! wy12: after a person recovered, the devices of others reach them again by themselves.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use ndn_face_quic::{Admission, LinkEndpoint, LinkHello, LinkKey, LinkTransportConfig};
use ndn_link::Introductions;
use ndn_link::policy::NEWS_LINKS_MAX;
use ndn_packet::Name;
use ndn_policy::PolicyId;
use ndn_security::{Ed25519Signer, encode_cert_data};
use ndn_transport::FaceId;
use tokio::task::JoinSet;
use tokio::time::sleep;

use super::people::n;
use super::world::{Dev, LONG, Setup, World, keyword, until};
use super::{Role, SOON, lets_in};

/// An offer to whoever comes, of nothing.
struct Anybody;

impl Introductions for Anybody {
    fn open(&self) -> bool {
        true
    }
    fn carries(&self, _: &Name) -> bool {
        false
    }
    fn grant_carries(&self, _: &Name, _: &Name) -> bool {
        false
    }
    fn departure_carries(&self, _: &Name, _: &Name) -> bool {
        false
    }
}

/// Alice's tablet and Bob's phone with a collection, hers or his. The phone knows the tablet by its
/// old key.
async fn before(w: &World, hers: bool) -> (Dev, Dev, PolicyId) {
    let (person, label) = if hers {
        ("/alice", "tablet")
    } else {
        ("/bob", "phone")
    };
    let owner = w.device(person, label).await;
    let p = owner.collection("photos", false).await;
    let (person, label) = if hers {
        ("/bob", "phone")
    } else {
        ("/alice", "tablet")
    };
    let guest = lets_in(&owner, &p, person, label, Role::Write).await;
    guest.gets(&owner.write(&p, "before").await, SOON).await;
    let (tablet, bob) = if hers { (owner, guest) } else { (guest, owner) };
    until("remembered", LONG, async || bob.remembers(tablet.key)).await;
    (tablet, bob, p)
}

/// Linked with the tablet while she recovers on it, and away meanwhile: Bob's phone hears of it at
/// the tablet's address, links with its new key, though it has another role now, and each gets what
/// the other saved. The new key takes the place of the old one if the recovery revoked that.
#[tokio::test(flavor = "multi_thread")]
async fn wy12_a_recovered_person_is_reached_at_the_old_address() {
    for (hers, away, revoked) in [
        (true, false, false),
        (true, true, false),
        (false, true, true),
    ] {
        let w = World::new().await;
        let (tablet, bob, p) = before(&w, hers).await;
        let old = tablet.key;
        if away {
            bob.links.set_online(false);
            until("away", LONG, async || !tablet.linked(bob.key)).await;
        }
        let lost: &[&str] = if revoked {
            &["laptop", "tablet"]
        } else {
            &["laptop"]
        };
        let tablet = tablet.recovers(lost, &["/bob"], false).await;
        assert_ne!(tablet.key, old);
        let his = bob.write(&p, "his, meanwhile").await;
        bob.links.set_online(true);
        bob.hears_of("/alice").await;
        until("linked", LONG, async || {
            bob.linked(tablet.key) && tablet.linked(bob.key)
        })
        .await;
        tablet.gets(&his, LONG).await;
        bob.gets(&tablet.write(&p, "hers, since").await, LONG).await;
        until("the new key", LONG, async || bob.remembers(tablet.key)).await;
        until("the old one", SOON, async || bob.remembers(old) != revoked).await;
    }
}

/// Bob's phone was started again since it last linked with the tablet, and has nobody's certificate:
/// what it remembers says that the old key has ended.
#[tokio::test(flavor = "multi_thread")]
async fn wy12_an_ended_key_goes_after_a_restart_too() {
    let w = World::new().await;
    let (tablet, bob, _p) = before(&w, false).await;
    let old = tablet.key;
    let lost = &["laptop", "tablet"];
    let tablet = tablet.recovers(lost, &["/bob"], false).await;
    let setup = Setup {
        no_certificates: true,
        ..Setup::default()
    };
    let bob = bob.restart(setup).await;
    bob.hears_of("/alice").await;
    until("the new key alone", LONG, async || {
        bob.remembers(tablet.key) && !bob.remembers(old)
    })
    .await;
}

/// Another device of hers, known to him too, is at the tablet's address now: both are remembered.
#[tokio::test(flavor = "multi_thread")]
async fn wy12_a_device_that_still_counts_keeps_its_place() {
    let w = World::new().await;
    let (tablet, bob, p) = before(&w, true).await;
    let desktop = w.device("/alice", "desktop").await;
    desktop.knows("/bob").await;
    desktop.dial(&tablet).await;
    desktop.has_by_index(&p).await;
    let v = tablet.write(&p, "for both").await;
    desktop.gets(&v, LONG).await;
    until("dialled", LONG, async || {
        bob.dial_known(&desktop).await.is_ok()
    })
    .await;
    until("both know", LONG, async || {
        bob.remembers(desktop.key) && desktop.remembers(bob.key)
    })
    .await;
    let (old, at) = (tablet.key, tablet.addr);
    tablet.stop().await;
    let there = Setup {
        at: Some(at),
        ..Setup::default()
    };
    // So that he dials, and finds it there.
    desktop.has_no_address_of(bob.key);
    let desktop = desktop.restart(there).await;
    until("found there", LONG, async || {
        bob.addresses_of(desktop.key).contains(&at)
    })
    .await;
    sleep(Duration::from_secs(2)).await;
    assert!(bob.remembers(old));
}

/// She made the code with only the first of the two versions there, which her kit signed. It lets him
/// in, whether he has heard of that one or of none, and also once the second is there, or says to try
/// again: never that it is no good.
#[tokio::test(flavor = "multi_thread")]
async fn wy12_a_code_made_halfway_through_a_recovery_works() {
    for (heard, finished) in [(false, false), (true, false), (false, true), (true, true)] {
        let w = World::new().await;
        let (tablet, bob, _p) = before(&w, true).await;
        let lost = &["laptop"];
        if !heard {
            bob.links.set_online(false);
            until("away", LONG, async || !tablet.linked(bob.key)).await;
        }
        let tablet = tablet.recovers_so_far(lost, &["/bob"], false, true).await;
        let more = tablet.collection("letters", false).await;
        let code = tablet.code(&more, Role::Write).await;
        bob.links.set_online(true);
        if heard {
            bob.hears_up_to("/alice", 2).await;
        }
        let tablet = match finished {
            true => tablet.finishes_its_recovery().await,
            false => tablet,
        };
        until("he is in", LONG, async || {
            match bob.joins.join(&code.text).await {
                Ok(_) => true,
                Err(e) => {
                    assert_eq!(e.next(), ndn_refusal::NextStep::RetryLater, "{e}");
                    false
                }
            }
        })
        .await;
        bob.gets(&tablet.write(&more, "hers").await, LONG).await;
    }
}

/// Whoever poses as her at the address, and ends each link at once, isn't dialled without a pause.
#[tokio::test(flavor = "multi_thread")]
async fn wy12_a_stranger_is_not_dialled_again_and_again() {
    let w = World::new().await;
    let (tablet, bob, _p) = before(&w, true).await;
    let there = Setup {
        at: Some(tablet.addr),
        ..Setup::default()
    };
    tablet.stop().await;
    let posed = w.with(w.p("/alice").posed_by("tablet").await);
    let stranger = posed.device_with("/alice", "tablet", there).await;
    stranger.links.set_introductions(Arc::new(Anybody));
    let mut links = 0;
    let from = std::time::Instant::now();
    while from.elapsed() < Duration::from_secs(15) {
        if stranger.linked(bob.key) {
            links += 1;
            stranger.links.set_online(false);
            stranger.links.set_online(true);
        }
        sleep(Duration::from_millis(10)).await;
    }
    assert!((2..=7).contains(&links), "{links} times");
}

/// Somebody who poses as her at one of the tablet's addresses, and keeps his link, holds up nothing:
/// she is found at the other.
#[tokio::test(flavor = "multi_thread")]
async fn wy12_a_stranger_at_one_address_holds_up_nobody_at_another() {
    let w = World::new().await;
    let (tablet, bob, p) = before(&w, true).await;
    let first = tablet.addr;
    // So that he dials, and learns where she is.
    tablet.links.forget(&bob.key).await;
    let tablet = tablet.restart(Setup::default()).await;
    bob.dial(&tablet).await;
    let second = tablet.addr;
    assert_ne!(first, second);
    until("remembered there too", LONG, async || {
        bob.addresses_of(tablet.key).contains(&second)
    })
    .await;
    assert!(bob.addresses_of(tablet.key).contains(&first));
    let there = Setup {
        at: Some(first),
        ..Setup::default()
    };
    let posed = w.with(w.p("/alice").posed_by("tablet").await);
    let stranger = posed.device_with("/alice", "tablet", there).await;
    stranger.links.set_introductions(Arc::new(Anybody));
    let tablet = tablet.recovers(&["laptop"], &["/bob"], false).await;
    until("asked too", LONG, async || tablet.linked(bob.key)).await;
    until("the stranger", LONG, async || stranger.linked(bob.key)).await;
    bob.hears_of("/alice").await;
    until("linked", LONG, async || bob.remembers(tablet.key)).await;
    bob.gets(&tablet.write(&p, "hers, since").await, LONG).await;
}

/// Somebody else at the tablet's address, one of another person or one who made up Alice's name,
/// gets nothing of Bob's; nor does her lost computer there, once he has heard.
#[tokio::test(flavor = "multi_thread")]
async fn wy12_whoever_else_is_at_that_address_gets_nothing() {
    let w = World::new().await;
    let (tablet, bob, p) = before(&w, true).await;
    let (old, at) = (tablet.key, tablet.addr);
    let his = bob.write(&p, "his").await;
    let there = Setup {
        at: Some(at),
        open: true,
        ..Setup::default()
    };
    // Whether he asked at all. Each knows Bob, and would tell him by his certificate.
    let gets_nothing = async |dev: &Dev| {
        let mut asked = false;
        for _ in 0..40 {
            sleep(Duration::from_millis(250)).await;
            let links = dev.links.report().links;
            if let Some(link) = links.iter().find(|l| l.key == Some(bob.key)) {
                assert_eq!(link.device, None, "he says who he is");
                asked = true;
            }
            if dev.linked(bob.key) {
                assert!(dev.ask(bob.key, his.name()).await.is_err());
                assert!(dev.ask(bob.key, &p.prefix()).await.is_err());
            }
            assert!(!bob.remembers(dev.key));
        }
        asked
    };

    let tablet = {
        let kept = tablet.leaves_its_address().await;
        for (person, label) in [("/mallory", "d"), ("/alice", "tablet")] {
            let world = match person {
                "/alice" => w.with(w.p("/alice").posed_by("tablet").await),
                _ => w.clone(),
            };
            let stranger = world.device_with(person, label, there).await;
            stranger.knows("/bob").await;
            // It takes whoever dials, without a name too.
            stranger.links.set_introductions(Arc::new(Anybody));
            let asked = gets_nothing(&stranger).await;
            assert_eq!(asked, person == "/alice", "news are of Alice alone");
            stranger.stop().await;
        }
        assert!(bob.remembers(old), "a stranger takes nobody's place");
        kept.comes_back().await
    };

    let tablet = tablet.recovers(&["laptop"], &["/bob"], false).await;
    bob.hears_of("/alice").await;
    until("linked", LONG, async || bob.linked(tablet.key)).await;
    tablet.stop().await;
    let lost = w.device_with("/alice", "laptop", there).await;
    lost.knows("/bob").await;
    assert!(!gets_nothing(&lost).await);
}

/// The tablet dials, and Bob's phone, which has no address of hers, does not. With the news of it
/// the next link is a full one.
#[tokio::test(flavor = "multi_thread")]
async fn wy12_the_recovered_device_dials_by_itself() {
    let w = World::new().await;
    let (tablet, bob, p) = before(&w, true).await;
    bob.links.set_online(false);
    until("away", LONG, async || !tablet.linked(bob.key)).await;
    bob.links.forget(&tablet.key).await;
    let tablet = tablet.recovers(&["laptop"], &["/bob"], true).await;
    let his = bob.write(&p, "his, meanwhile").await;
    bob.links.set_online(true);
    bob.hears_of("/alice").await;
    tablet.gets(&his, LONG).await;
    bob.gets(&tablet.write(&p, "hers, since").await, LONG).await;
}

/// A new code of hers works as soon as he has heard, whoever dials whom at that moment.
#[tokio::test(flavor = "multi_thread")]
async fn wy12_a_new_code_works_once_he_has_heard() {
    for remembers in [false, true] {
        let w = World::new().await;
        let (tablet, bob, p) = before(&w, true).await;
        let tablet = tablet.recovers(&["laptop"], &["/bob"], remembers).await;
        bob.hears_of("/alice").await;
        let more = tablet.collection("letters", false).await;
        for of in [&more, &p] {
            bob.join(&tablet.code(of, Role::Write).await).await;
            bob.gets(&tablet.write(of, "hers").await, LONG).await;
            tablet.gets(&bob.write(of, "his").await, LONG).await;
        }
    }
}

/// She recovers on an empty computer at the tablet's old address, which knows nobody. Bob, who knew
/// only the tablet, hears of it there, though his hello says nothing of him; and so does her own
/// desktop. Over that link they read the versions and nothing else.
#[tokio::test(flavor = "multi_thread")]
async fn w1k_who_knew_only_the_lost_computer_hears_of_the_recovery() {
    for hers in [false, true] {
        let w = World::new().await;
        let (tablet, dev) = if hers {
            let tablet = w.device("/alice", "tablet").await;
            let desktop = w.device("/alice", "desktop").await;
            desktop.dial(&tablet).await;
            until("remembered", LONG, async || desktop.remembers(tablet.key)).await;
            (tablet, desktop)
        } else {
            let (tablet, bob, _p) = before(&w, true).await;
            (tablet, bob)
        };
        let old = tablet.key;
        let new = (tablet.recovers_on_an_empty_one("tablet", &["laptop"])).await;
        assert_ne!(new.key, old);
        let of = n("/alice/32=trust-context");
        {
            let who = if hers {
                "her desktop is there"
            } else {
                "Bob is there"
            };
            until(who, LONG, async || new.linked(dev.key)).await;
            let link = new.links.report().links;
            let link = link.iter().find(|l| l.key == Some(dev.key)).unwrap();
            assert_eq!(link.device, None);
            let reads = async |name: Name| dev.ask(new.key, &name).await.is_ok();
            until("the first version", LONG, async || {
                reads(of.clone().append_version(1)).await
            })
            .await;
            for shut in ["32=stood/x", "32=cut/x", "32=sync/x"] {
                let name =
                    shut.split('/')
                        .fold(of.clone(), |name, c| match c.strip_prefix("32=") {
                            Some(word) => name.append_component(keyword(word)),
                            None => name.append(c),
                        });
                assert!(!reads(name.clone()).await, "{name}");
            }
            // Nothing is asked of them.
            let asked = dev.interests_over_links();
            let more = of.clone().append_version(99);
            assert!(new.ask(dev.key, &more).await.is_err());
            assert_eq!(dev.interests_over_links(), asked);
            dev.hears_of_all("/alice").await;
            until("known by its new key", LONG, async || {
                dev.remembers(new.key)
            })
            .await;
        }
    }
}

/// Strangers with a certificate made up in the name of a device of hers hold every place for news on
/// the new computer, and dial again as soon as one of them loses his. Bob still gets one, and hears.
#[tokio::test(flavor = "multi_thread")]
async fn wy15_strangers_in_every_place_for_news_keep_nobody_out() {
    let w = World::new().await;
    let (tablet, bob, _p) = before(&w, true).await;
    bob.links.set_online(false);
    until("away", LONG, async || !tablet.linked(bob.key)).await;
    let new = (tablet.recovers_on_an_empty_one("tablet", &["laptop"])).await;
    let mut strangers = JoinSet::new();
    let held = Arc::new(AtomicUsize::new(0));
    for i in 1..=NEWS_LINKS_MAX as u8 {
        let (to, held) = (new.addr, Arc::clone(&held));
        strangers.spawn(async move {
            let name = n(&format!("/alice/member/d{i}/KEY/1"));
            let signer = Ed25519Signer::from_seed(&[100 + i; 32], name.clone());
            let certificate = name.append("NA").append_version(1);
            let public = signer.public_key_bytes();
            let certificate = encode_cert_data(&certificate, &public, &signer, 0, u64::MAX);
            let hello = LinkHello {
                certificates: vec![certificate.await.unwrap()],
                ..LinkHello::default()
            };
            let key = LinkKey::from_signer(Arc::new(signer)).unwrap();
            // One place is all that an address gets.
            let at = format!("127.0.1.{i}:0").parse().unwrap();
            let transport = LinkTransportConfig::default();
            let from = LinkEndpoint::bind(at, Arc::new(key), &transport, false).unwrap();
            let link = async || {
                let mut hs = from.connect(to, None).await.ok()?;
                hs.exchange_hello(&hello, SOON).await.ok()?;
                hs.admit(FaceId(1), SOON, Admission::default()).await.ok()
            };
            loop {
                if let Some(link) = link().await {
                    held.fetch_add(1, Ordering::SeqCst);
                    link.handle.closed().await;
                    held.fetch_sub(1, Ordering::SeqCst);
                } else {
                    sleep(Duration::from_secs(1)).await;
                }
            }
        });
    }
    until("they have every place", LONG, async || {
        held.load(Ordering::SeqCst) == NEWS_LINKS_MAX
    })
    .await;
    bob.links.set_online(true);
    // His first dials find none, and after eight the computer takes none of his for a minute.
    let within = Duration::from_secs(150);
    until("a place", within, async || new.linked(bob.key)).await;
    bob.hears_of_all("/alice").await;
    until("known by its new key", LONG, async || {
        bob.remembers(new.key)
    })
    .await;
}

/// The new computer has a code open while Bob, who knows it by now, dials with his name: it knows
/// nobody of his and gives him a link for joiners. Once it holds his context that link, which has
/// carried nothing, ends, and he is judged by what holds then.
#[tokio::test(flavor = "multi_thread")]
async fn w1k_a_link_for_joiners_ends_once_its_person_is_known() {
    let w = World::new().await;
    let (tablet, bob, _p) = before(&w, true).await;
    let new = (tablet.recovers_on_an_empty_one("tablet", &["laptop"])).await;
    until("there", LONG, async || new.linked(bob.key)).await;
    new.links.set_introductions(Arc::new(Anybody));
    bob.hears_of_all("/alice").await;
    until("linked by his name", LONG, async || {
        bob.remembers(new.key) && new.linked(bob.key)
    })
    .await;
    let first = new.face(bob.key);
    sleep(Duration::from_secs(1)).await;
    assert_eq!(new.face(bob.key), first, "it stays");
    new.knows("/bob").await;
    until("it ends", SOON, async || new.face(bob.key) != first).await;
}

/// A device's hello shows, beside its certificates, that it knows its own person's trust context,
/// and differently on each connection, so that what one hears of it is good nowhere else.
#[tokio::test(flavor = "multi_thread")]
async fn w1k_a_hello_shows_the_line_of_its_own_person() {
    let w = World::new().await;
    let tablet = w.device("/alice", "tablet").await;
    let at = "127.0.0.1:0".parse().unwrap();
    let signer = Ed25519Signer::from_seed(&[77; 32], n("/x"));
    let key = LinkKey::from_signer(Arc::new(signer)).unwrap();
    let (of, transport) = (key.fingerprint(), LinkTransportConfig::default());
    let there = LinkEndpoint::bind(at, Arc::new(key), &transport, true).unwrap();
    let addr = there.local_addr().unwrap();
    let hears = async || {
        let hear = async {
            let mut hs = there.accept().await.unwrap().handshake().await.unwrap();
            hs.exchange_hello(&LinkHello::default(), SOON)
                .await
                .unwrap()
        };
        let dial = (tablet.links).dial_by_key(of, None, vec![addr], SOON, Vec::new());
        tokio::join!(hear, dial).0
    };
    let (one, another) = (hears().await, hears().await);
    assert_eq!(one.certificates, another.certificates);
    assert!(!one.line_proofs.is_empty());
    assert!(
        one.line_proofs
            .iter()
            .all(|p| !another.line_proofs.contains(p))
    );
}
