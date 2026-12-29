//! A link this device accepted before the host added its device as a peer,
//! that the peer's dial then gives way to (the dial finds it up), is made
//! again: the new link is judged, told and routed as a link of that peer,
//! whichever side's dial makes it, and goes when the peer goes (R48).
//!
//! The order is made explicit, never left to timing: the first link is up
//! before the peer is added, and the two keys are chosen so the link
//! accepted first is the one both devices keep when the peer's dial comes up
//! within the race window ([`ndn_link::keeps_existing`]), which is what makes
//! the dial give way.

mod common;

use common::*;
use ndn_face_quic::KeyFingerprint;
use ndn_link::{PeerSpec, RelaySource, RelayUse};
use ndn_packet::Name;
use ndn_transport::FaceId;

/// The face ids of `on`'s link paths to `key`.
fn faces_to(on: &Embedded, key: KeyFingerprint) -> Vec<FaceId> {
    on.links
        .report()
        .links
        .iter()
        .filter(|l| l.key == Some(key))
        .flat_map(|l| l.paths.iter().map(|p| p.face))
        .collect()
}

/// The link key fingerprint of the Ed25519 secret `seed`.
fn fingerprint_of(seed: [u8; 32]) -> KeyFingerprint {
    let keys = ndn_security::SecurityManager::new();
    let name = keys
        .generate_ed25519_from_seed(n("/seed/KEY/1"), &seed)
        .unwrap();
    ndn_face_quic::LinkKey::from_signer(keys.get_signer_sync(&name).unwrap())
        .unwrap()
        .fingerprint()
}

/// Two fixed device secrets, the one whose key sorts lower first: the device
/// given the first is the one whose dial the other's gives way to.
fn seeds_low_high() -> ([u8; 32], [u8; 32]) {
    let (a, b) = ([1u8; 32], [2u8; 32]);
    if fingerprint_of(a) < fingerprint_of(b) {
        (a, b)
    } else {
        (b, a)
    }
}

/// The node as the master device adds it: a relay it uses, by key and address.
fn relay_entry(node: &Embedded, device: Name) -> PeerSpec {
    PeerSpec {
        label: "hub".into(),
        key: Some(node.key),
        device: Some(device),
        endpoints: vec![node.addr.expect("the node listens").to_string()],
        persistent: true,
        relay_use: Some(RelayUse {
            source: RelaySource::User,
            preference: 0,
        }),
        ..PeerSpec::default()
    }
}

/// `to` by key and address, with `routes` of its own.
fn entry(label: &str, to: &Embedded, routes: Option<Vec<Name>>) -> PeerSpec {
    PeerSpec {
        label: label.into(),
        key: Some(to.key),
        endpoints: vec![to.addr.expect("it listens").to_string()],
        persistent: true,
        routes,
        ..PeerSpec::default()
    }
}

/// A node links to the master device (accepted there, routing the node's
/// name only); the master device then adds the node as a relay peer by key
/// and address. The link it gives way to is made again as the relay's: the
/// master device routes the namespace over the node's face (and so
/// `<ns>/32=trust-context/32=sync`, which the namespace's sync routes over
/// the namespace's faces), and tells the relay the space groups it follows,
/// which the node then routes back over the link. Removing the peer takes
/// those routes away with its link.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_accepted_node_link_a_relay_peer_gives_way_to_routes_the_namespace_until_the_peer_goes()
{
    let alice = Person::new("/alice").await;
    let (low, high) = seeds_low_high();
    let laptop = embedded_seeded(&alice, &alice.device("laptop"), Setup::inviter(), high).await;
    let hub_device: Name = format!("{}/node/hub", alice.ns).parse().unwrap();
    let hub = embedded_seeded(&alice, &hub_device.to_string(), Setup::inviter(), low).await;
    assert!(
        hub.key < laptop.key,
        "the hub's key sorts below the laptop's"
    );
    let ns = alice.ns.to_string();
    let followed = n("/bob/32=sync/doc");
    laptop
        .links
        .set_followed_groups([followed.clone()])
        .unwrap();

    hub.links.add_peer(entry("master", &laptop, None));
    until("the hub links to the laptop", LONG, async || {
        linked(&laptop, hub.key) && linked(&hub, laptop.key)
    })
    .await;
    let before = routed_over(&laptop, hub.key);
    assert!(
        !before.contains(&ns) && before.contains(&hub_device.to_string()),
        "an accepted node no peer entry names routes its name only: {before:?}"
    );

    let id = laptop.links.add_peer(relay_entry(&hub, hub_device.clone()));
    until(
        "the laptop routes its namespace over the hub's link",
        LONG,
        async || routed_over(&laptop, hub.key).contains(&ns),
    )
    .await;
    let group: Name = format!("{}/32=trust-context/32=sync/v=3", alice.ns)
        .parse()
        .unwrap();
    // The accepted link gives way and is made again as the relay's, so its
    // routes can go for a moment between the two links: wait on the FIB.
    until(
        "the trust-context group goes over the hub's face",
        LONG,
        async || {
            let faces = faces_to(&laptop, hub.key);
            laptop
                .engine
                .fib()
                .lpm(&group)
                .is_some_and(|e| e.nexthops.iter().any(|h| faces.contains(&h.face_id)))
        },
    )
    .await;
    let faces = faces_to(&laptop, hub.key);
    until(
        "the hub routes the group the laptop follows, told on the relay's link",
        LONG,
        async || routed_over(&hub, laptop.key).contains(&followed.to_string()),
    )
    .await;

    laptop.links.remove_peer(id);
    until("the peer's routes go with it", LONG, async || {
        !routed_over(&laptop, hub.key).contains(&ns)
            && laptop
                .engine
                .fib()
                .dump()
                .into_iter()
                .all(|(_, e)| !e.nexthops.iter().any(|h| faces.contains(&h.face_id)))
    })
    .await;
    hub.close().await;
    laptop.close().await;
}

/// The reverse direction: the master device links to the node (accepted at
/// the node, which has no entry for it yet); the node then adds the master
/// device as its peer with routes of its own. The link the node's dial gives
/// way to is made again as the peer's, routing exactly the routes its entry
/// gives (the namespace), not the device name it was accepted with.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_node_routes_its_entry_routes_over_the_link_its_peer_gives_way_to() {
    let alice = Person::new("/alice").await;
    let hub_device: Name = format!("{}/node/hub", alice.ns).parse().unwrap();
    let (low, high) = seeds_low_high();
    let hub = embedded_seeded(&alice, &hub_device.to_string(), Setup::inviter(), high).await;
    // The node's dial gives way when the link the laptop dialled (accepted at
    // the node) is the one kept: the laptop's key sorts below the node's.
    let laptop_device = alice.device("laptop");
    let laptop = embedded_seeded(&alice, &laptop_device, Setup::inviter(), low).await;
    assert!(
        laptop.key < hub.key,
        "the laptop's key sorts below the hub's"
    );
    let ns = alice.ns.to_string();

    laptop.links.add_peer(relay_entry(&hub, hub_device));
    until("the laptop links to the hub", LONG, async || {
        linked(&laptop, hub.key) && linked(&hub, laptop.key)
    })
    .await;
    let before = routed_over(&hub, laptop.key);
    assert!(
        before.contains(&laptop_device) && !before.contains(&ns),
        "accepted, the laptop's link routes its device name: {before:?}"
    );

    hub.links
        .add_peer(entry("master", &laptop, Some(vec![alice.ns.clone()])));
    until(
        "the hub routes its entry's routes over the laptop's link",
        LONG,
        async || {
            let now = routed_over(&hub, laptop.key);
            now.contains(&ns) && !now.contains(&laptop_device)
        },
    )
    .await;
    hub.close().await;
    laptop.close().await;
}

/// A node that linked here first is added as the relay: its link is made again as the relay's as it is added, whichever
/// key has precedence, and not once the relay's dial was refused for it and waited: what comes next uses the link.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_accepted_link_is_made_again_as_its_entry_is_added() {
    let alice = Person::new("/alice").await;
    let hub_device: Name = format!("{}/node/hub", alice.ns).parse().unwrap();
    let ns = alice.ns.to_string();
    for hub_first in [true, false] {
        let mut took = Vec::new();
        // The best of three: a busy machine is slow, a wait is slow each time.
        for _ in 0..3 {
            let (low, high) = seeds_low_high();
            let (of_hub, of_laptop) = if hub_first { (low, high) } else { (high, low) };
            let device = alice.device("laptop");
            let laptop = embedded_seeded(&alice, &device, Setup::inviter(), of_laptop).await;
            let hub = &hub_device.to_string();
            let hub = embedded_seeded(&alice, hub, Setup::inviter(), of_hub).await;
            hub.links.add_peer(entry("master", &laptop, None));
            until("the hub links to the laptop", LONG, async || {
                linked(&laptop, hub.key) && linked(&hub, laptop.key)
            })
            .await;
            let added = std::time::Instant::now();
            laptop.links.add_peer(relay_entry(&hub, hub_device.clone()));
            until("the link is the relay's", LONG, async || {
                routed_over(&laptop, hub.key).contains(&ns)
            })
            .await;
            took.push(added.elapsed());
            let link = faces_to(&laptop, hub.key);
            tokio::time::sleep(std::time::Duration::from_secs(1)).await;
            assert_eq!(faces_to(&laptop, hub.key), link, "it was made once more");
            hub.close().await;
            laptop.close().await;
        }
        let best = took.iter().min().unwrap();
        assert!(
            *best < std::time::Duration::from_millis(400),
            "hub's key first {hub_first}: only after {took:?}"
        );
    }
}

/// The entry of [`a_served_device_a_peer_entry_gives_way_to_gains_no_route_to_its_namespace`] is
/// there before the device dials in: the link is that entry's, with its routes, though it says what
/// to route while the device is not identified, as a code's entry does.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_served_device_that_dials_in_has_the_routes_of_the_hosts_entry_for_it() {
    let (sr, sx) = (Person::new("/r").await, Person::with_ca("/x").await);
    let relay = embedded(&sr, &sr.device("relay"), Setup::open()).await;
    let k = embedded(&sx, "/x/node/k", Setup::inviter()).await;
    let marker = n("/r/for-k");
    let id = relay.links.add_peer(PeerSpec {
        device: Some(n("/x/node/k")),
        unidentified_routes: Some(vec![marker.clone()]),
        endpoints: Vec::new(),
        ..entry("k", &k, None)
    });
    k.links.add_peer(PeerSpec {
        label: "relay".into(),
        device: None,
        ..relay_entry(&relay, n("/r/relay"))
    });
    until("k links to the relay", LONG, async || {
        linked(&relay, k.key) && linked(&k, relay.key)
    })
    .await;
    assert_eq!(routed_over(&relay, k.key), [marker.to_string()]);
    let report = relay.links.report();
    assert!(
        report
            .links
            .iter()
            .any(|l| l.peer == Some(id) && l.paths.len() == 1),
        "the entry's link: {:#?}",
        report.links
    );
    k.close().await;
    relay.close().await;
}

/// A device of another namespace, served by an open relay, links to it; the
/// relay's host then adds that device by key with routes for a device it
/// cannot identify. The link the relay's dial gives way to is judged as the
/// entry's: a served identity proves nothing to an entry by key, so the link
/// gets the entry's routes and never the served device's namespace.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_served_device_a_peer_entry_gives_way_to_gains_no_route_to_its_namespace() {
    let (sr, sx) = (Person::new("/r").await, Person::with_ca("/x").await);
    let (low, high) = seeds_low_high();
    let relay = embedded_seeded(&sr, &sr.device("relay"), Setup::open(), high).await;
    let k = embedded_seeded(&sx, "/x/node/k", Setup::inviter(), low).await;
    assert!(k.key < relay.key, "k's key sorts below the relay's");
    k.links.add_peer(PeerSpec {
        label: "relay".into(),
        device: None,
        ..relay_entry(&relay, n("/r/relay"))
    });
    until("k links to the relay", LONG, async || {
        linked(&relay, k.key) && linked(&k, relay.key)
    })
    .await;

    let marker = n("/r/for-k");
    relay.links.add_peer(PeerSpec {
        device: Some(n("/x/node/k")),
        unidentified_routes: Some(vec![marker.clone()]),
        ..entry("k", &k, None)
    });
    until(
        "the relay routes k as its entry says, or its namespace",
        LONG,
        async || {
            let now = routed_over(&relay, k.key);
            now.contains(&marker.to_string()) || now.contains(&"/x".to_string())
        },
    )
    .await;
    let now = routed_over(&relay, k.key);
    assert!(
        !now.contains(&"/x".to_string()),
        "a served device's namespace is routed to the key an entry names: {now:?}"
    );
    k.close().await;
    relay.close().await;
}
