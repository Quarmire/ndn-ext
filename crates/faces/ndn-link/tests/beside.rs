//! Old spaces, between real data-layer devices on real links, while a device serves collections too
//! (ndn-rs `ndn-link.md` §8.10): joining one, and being let go of one.

mod common;

use std::sync::Arc;
use std::time::Duration;

use common::*;
use ndn_invite::Role;
use ndn_refusal::{NextStep, Reason, Refused};
use ndn_surface::{Sink, Table};

/// `on` serves collections from now on: a program told it of none yet.
fn serves_collections(on: &Embedded, device: &str) {
    let clock = || 1_800_000_000_000;
    let nobody = || Refused {
        reason: Reason::new(NextStep::FixRequest, 162),
        why: "a collection this device never joined".into(),
        retry_after_ms: None,
    };
    let sink: Sink = Box::new(move |_, _, _| Box::pin(async move { Err(nobody()) }));
    on.hints.expect_joins();
    let table = Table::new(n(device), on.ns.clone(), clock, sink);
    on.hints.serve_collections(Arc::new(table));
}

const PHONE: &str = "/bob/member/phone";

/// Nothing says who the inviter is until the space's members list him, and that waits for his
/// device's seal key, which hers asks for.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_old_space_is_joined_while_collections_are_served() {
    let (alice, bobs) = (Person::new("/alice").await, Person::new("/bob").await);
    let ann = embedded(&alice, ANN, Setup::inviter()).await;
    let bob = embedded(&bobs, PHONE, Setup::dialer()).await;
    serves_collections(&bob, PHONE);
    invited_within(&ann, &bob, Role::Writer, Duration::from_secs(40)).await;
    let cover = n(FOLDER).append("cover");
    until("he reads it", LONG, async || {
        reads(&bob, &cover, "cover by ann").await
    })
    .await;
}

/// He knows her from before, so that his link is hers from its first packet: still with no entry
/// until her members list him.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_old_space_is_joined_by_one_who_knows_her() {
    let (alice, bobs) = (Person::new("/alice").await, Person::new("/bob").await);
    let ann = embedded(&alice, ANN, Setup::inviter()).await;
    let bob = embedded(&bobs, PHONE, Setup::dialer()).await;
    bob.validator.adopt_context(Arc::clone(&alice.ctx)).unwrap();
    serves_collections(&bob, PHONE);
    invited_within(&ann, &bob, Role::Writer, Duration::from_secs(40)).await;
    let cover = n(FOLDER).append("cover");
    until("he reads it", LONG, async || {
        reads(&bob, &cover, "cover by ann").await
    })
    .await;
}

/// Before there is an entry, she is given the key that a space's keys are sealed to for his device,
/// and nothing else of his.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn with_no_entry_a_dialled_link_carries_this_devices_seal_key() {
    let (alice, bobs) = (Person::new("/alice").await, Person::new("/bob").await);
    let ann = embedded(&alice, ANN, Setup::open()).await;
    let bob = embedded(&bobs, PHONE, Setup::dialer()).await;
    bob.validator.adopt_context(Arc::clone(&alice.ctx)).unwrap();
    ann.validator.adopt_context(Arc::clone(&bobs.ctx)).unwrap();
    serves_collections(&bob, PHONE);
    answers_probes(&bob);
    dials(&bob, &ann).await.unwrap();
    until("they are linked", LONG, async || linked(&ann, bob.key)).await;
    assert!(!asks(&ann, bob.key, &probe_prefix(&bob), true).await);
    let seal = n(PHONE).append_component(ndn_packet::NameComponent::keyword("seal".into()));
    let got = ask(&ann, bob.key, &seal, true).await;
    assert!(got.is_ok(), "{got:?}");
}

/// Who serves collections when Ann lets Bob go, and whether he is away then.
async fn let_go(hers: bool, his: bool, away: bool) {
    let what = format!("hers {hers}, his {his}, away {away}");
    let (alice, bobs) = (Person::new("/alice").await, Person::new("/bob").await);
    let ann = embedded(&alice, ANN, Setup::inviter()).await;
    let bob = embedded(&bobs, PHONE, Setup::dialer()).await;
    invited(&ann, &bob, Role::Writer).await;
    until("they are linked", LONG, async || {
        linked(&ann, bob.key) && linked(&bob, ann.key)
    })
    .await;
    if hers {
        serves_collections(&ann, ANN);
    }
    if his {
        serves_collections(&bob, PHONE);
    }
    if away {
        bob.links.set_online(false);
        until("he is away", LONG, async || !linked(&ann, bob.key)).await;
    }
    reshare(&ann, &n(FOLDER), &[n("/alice")]).await;
    if away {
        until("she lets him go", LONG, async || {
            !ann.links.departures().is_empty()
        })
        .await;
        bob.links.set_online(true);
        until("he dials her", LONG, async || {
            let _ = dials(&bob, &ann).await;
            linked(&ann, bob.key)
        })
        .await;
    }
    until(&format!("his device knows ({what})"), LONG, async || {
        let heap = bob.node.space(&n(FOLDER));
        heap.is_none_or(|h| !h.members().writers.contains(&bob.ns))
    })
    .await;
    until(&format!("his entry goes ({what})"), LONG, async || {
        bob.links.grants().is_empty()
    })
    .await;
    until(&format!("the link ends ({what})"), LONG, async || {
        !linked(&ann, bob.key) && !linked(&bob, ann.key)
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn let_go_of_an_old_space_while_both_serve_collections() {
    let_go(true, true, false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn let_go_of_an_old_space_while_she_serves_collections() {
    let_go(true, false, false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn let_go_of_an_old_space_while_he_serves_collections() {
    let_go(false, true, false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn let_go_of_an_old_space_while_he_is_away() {
    let_go(true, true, true).await;
}

/// Nothing but his own half tells him then.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn let_go_of_an_old_space_while_he_is_away_and_serves_collections() {
    let_go(false, true, true).await;
}
