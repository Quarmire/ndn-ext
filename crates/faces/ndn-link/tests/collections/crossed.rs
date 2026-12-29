//! Two devices that dial each other at the same moment: one of the two links stays, the same at
//! both ends, and carries both ways what a link that came up alone does. What was said over the
//! other as it closed is said again.

use std::time::Duration;

use bytes::Bytes;
use ndn_link::PathKind;

use super::world::{Dev, LONG, World, keyword, until};
use super::{Role, hear, lets_in, listens};

/// Far under the half minute after which a group repeats itself.
const WITHIN: Duration = Duration::from_secs(15);

/// Alice's laptop and Bob's phone, who writes in a collection of hers, each to dial the other by
/// itself; and the collection.
async fn pair() -> (Dev, Dev, ndn_policy::PolicyId) {
    let w = World::new().await;
    let laptop = w.device("/alice", "laptop").await;
    let p = laptop.collection("photos", true).await;
    let bob = lets_in(&laptop, &p, "/bob", "phone", Role::Write).await;
    let v = bob.write(&p, "first").await;
    laptop.gets(&v, LONG).await;
    laptop.dial_quietly(&bob).await;
    until("each remembers the other", LONG, async || {
        laptop.remembers(bob.key) && bob.remembers(laptop.key)
    })
    .await;
    (laptop, bob, p)
}

/// Both links end, and both devices dial at once.
async fn cross(laptop: &Dev, bob: &Dev) {
    for d in [laptop, bob] {
        d.links.set_online(false);
    }
    until("apart", LONG, async || {
        !laptop.linked(bob.key) && !bob.linked(laptop.key)
    })
    .await;
    for d in [laptop, bob] {
        d.links.set_online(true);
    }
    until("linked", LONG, async || {
        laptop.linked(bob.key) && bob.linked(laptop.key)
    })
    .await;
}

/// How often one of the two links gives way to the other after it was up, and how often what is
/// written then is on its way over it, is chance: `ROUNDS` in the environment makes it many.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn of_two_links_dialled_at_once_the_one_that_stays_carries_everything() {
    let (laptop, bob, p) = pair().await;
    let rounds: u32 = std::env::var("ROUNDS").map_or(8, |r| r.parse().unwrap());
    let mut last = Vec::new();
    for i in 0..rounds {
        cross(&laptop, &bob).await;
        last.clear();
        for (from, to, who) in [(&laptop, &bob, "hers"), (&bob, &laptop, "his")] {
            let v = from.write(&p, &format!("{who} {i}")).await;
            to.gets(&v, WITHIN).await;
            last.push(v);
        }
    }
    // One link, the same at both ends: what each asks over its own the other answers, a value and
    // the held copy of one.
    for (from, to, v) in [(&laptop, &bob, &last[1]), (&bob, &laptop, &last[0])] {
        let report = from.links.report();
        let link = report.links.iter().find(|l| l.key == Some(to.key)).unwrap();
        let links = link.paths.iter().filter(|p| p.kind == PathKind::Link);
        assert_eq!(links.count(), 1, "{:#?}", link.paths);
        let held = to.name().append_component(keyword("held")).append([7; 8]);
        for name in [v.name(), &held.append(v.name().encode_to_tlv())] {
            let got: Result<Bytes, String> = from.ask(to.key, name).await;
            assert!(got.is_ok(), "{} asks {name}: {got:?}", from.name());
        }
    }
    // Channel frames too.
    let (a, b) = (laptop.channels().await, bob.channels().await);
    let (mut at_laptop, mut at_bob) = (listens(&a, &p).await, listens(&b, &p).await);
    hear(&laptop, &a, &p, &mut at_bob).await;
    hear(&bob, &b, &p, &mut at_laptop).await;
}

/// The packet that says so is lost with the link, every time.
#[cfg(feature = "fault-injection")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_was_said_over_a_link_as_it_closed_is_said_again_over_the_next() {
    use ndn_link::{FaultPlan, FaultVerdict, Faults};

    let (laptop, bob, p) = pair().await;
    for (from, to, who) in [(&laptop, &bob, "hers"), (&bob, &laptop, "his")] {
        until("linked", LONG, async || {
            laptop.linked(bob.key) && bob.linked(laptop.key)
        })
        .await;
        let group = ndn_notice::group_of(&p);
        let plan = FaultPlan::new(Faults::default()).verdict(move |f| {
            match f.name.as_ref().is_some_and(|n| n.has_prefix(&group)) {
                true => FaultVerdict::Drop,
                false => FaultVerdict::Pass,
            }
        });
        to.links.inject_faults(plan);
        let lost = || to.links.report().fault_injection.unwrap().dropped;
        let v = from.write(&p, who).await;
        until("said, and lost", LONG, async || lost() > 0).await;
        to.links.clear_faults();
        cross(&laptop, &bob).await;
        to.gets(&v, WITHIN).await;
    }
}
