//! Presence: which devices of a namespace are linked to a common relay, so
//! that members meet there and make direct paths by membership, with no
//! peer entry for each other.
//!
//! A relay that holds a namespace's trust context tells each device of that
//! namespace linked to it over a full link (a device identified in it by
//! its link key's certificate or by a membership) which other devices of
//! the namespace are linked to it now — only those the namespace's
//! direct-path role matrix ([`LinkPolicy::allows_direct_path`]) pairs with
//! the receiver's role — in a `Presence` message on the link's control
//! stream, at once and whenever the list changes; a device whose
//! membership is revoked while linked is told the namespace's empty list.
//! The control stream is the link's:
//! both keys were proven in its handshake and certified in the namespace at
//! admission, so a presence list is as authentic as a signed record would be,
//! reaches only devices the relay admitted as members, and costs no
//! signature or polling. A presence entry is a device name and its key
//! fingerprint, never an address: addresses travel only in the signed punch
//! messages, to a device whose punch the other admitted under the same
//! role matrix. A relay that serves a namespace without holding its trust
//! context (`ServePolicy::Open` or `ServePolicy::Listed`) announces
//! presence only among devices that proved the exact same verified root
//! (`served_root`); presence carries zero addresses, and both endpoints
//! enforce their own `SignedTrustContext::link_policy()` (`pair_off`)
//! before exchanging signed punch candidates.
//!
//! A device takes presence from the relays it uses. For each namespace
//! listed that it is a member of, and each device listed whose key
//! fingerprint is larger than its own (one side punches; the other
//! answers), that the role matrix pairs with it, and that no peer entry of
//! its names, it punches a direct path through that relay, within
//! [`DirectOptions::max_paths`].
//!
//! [`LinkPolicy::allows_direct_path`]: ndn_security::LinkPolicy::allows_direct_path

use std::collections::HashMap;
use std::sync::Arc;

use ndn_face_quic::{KeyFingerprint, LinkHandle, Presence, PresentDevice};
use ndn_packet::Name;
use ndn_transport::FaceId;
use tokio_util::sync::CancellationToken;

use crate::direct::{Target, Whom, member_loop};
use crate::host::Route;
use crate::links::Links;
use crate::peer::PeerId;
use crate::policy::VIA_RELAY_COST;

/// Devices a presence message lists at most.
pub const PRESENCE_MAX: usize = 256;

/// Direct paths this device makes by membership.
#[derive(Clone, Copy, Debug)]
pub struct DirectOptions {
    /// Punch direct paths to the devices of its namespace its relays list
    /// (as the namespace's role matrix allows); `false`: only to peer
    /// entries.
    pub membership: bool,
    /// Direct paths up at once, at most (this device's punches and the
    /// ones it answers).
    pub max_paths: usize,
}

impl Default for DirectOptions {
    fn default() -> Self {
        Self {
            membership: true,
            max_paths: 8,
        }
    }
}

/// A member this device punches by presence.
pub(crate) struct MemberEntry {
    /// The relay link that lists it, through which it is punched.
    link: u64,
    relay: PeerId,
    face: FaceId,
    device: Name,
    cancel: CancellationToken,
}

/// What the relays this device is linked to list as linked to them too, by
/// link: two links to one relay may be up at once while the one takes the
/// other's place, and what the one said must not end with the other.
#[derive(Default)]
pub(crate) struct Present {
    last: u64,
    /// In the order they came up.
    links: Vec<RelayLink>,
}

struct RelayLink {
    id: u64,
    relay: PeerId,
    face: FaceId,
    /// The devices listed, each with its namespace, in the namespaces this
    /// device is in.
    devices: Vec<(Name, PresentDevice)>,
}

impl Present {
    /// A link to `relay` is up: the number its lists come under.
    fn link_up(&mut self, relay: PeerId, face: FaceId) -> u64 {
        self.last += 1;
        self.links.push(RelayLink {
            id: self.last,
            relay,
            face,
            devices: Vec::new(),
        });
        self.last
    }

    /// Link `link` lists `list` now; `None`: it ended.
    fn lists(&mut self, link: u64, list: Option<Vec<Presence>>, member: impl Fn(&Name) -> bool) {
        let Some(list) = list else {
            self.links.retain(|l| l.id != link);
            return;
        };
        if let Some(l) = self.links.iter_mut().find(|l| l.id == link) {
            l.devices = list
                .into_iter()
                .filter(|p| member(&p.namespace))
                .flat_map(|p| p.devices.into_iter().map(move |d| (p.namespace.clone(), d)))
                .collect();
        }
    }

    /// The relays that list the device with `key`.
    pub(crate) fn relays_of(&self, key: &KeyFingerprint) -> impl Iterator<Item = PeerId> {
        self.links
            .iter()
            .filter(move |l| l.devices.iter().any(|(_, d)| d.key == *key))
            .map(|l| l.relay)
    }
}

impl Links {
    /// Tell each device of `namespace` linked here which others are (as
    /// its role pairs it).
    pub(crate) fn announce_presence(&self, namespace: &Name) {
        if let Some(ctx) = self
            .trust
            .keyring()
            .contexts()
            .into_iter()
            .find(|c| c.namespace() == namespace)
        {
            let policy = ctx.link_policy();
            let members: Vec<_> = self
                .table
                .members(namespace)
                .into_iter()
                .filter(|m| m.identity.served.is_none())
                .collect();
            for to in &members {
                let devices: Vec<PresentDevice> = members
                    .iter()
                    .filter(|o| o.fingerprint != to.fingerprint)
                    .filter(|o| {
                        policy
                            .allows_direct_path(to.identity.role.as_str(), o.identity.role.as_str())
                    })
                    .take(PRESENCE_MAX)
                    .map(|o| PresentDevice {
                        device: o.identity.device.clone(),
                        key: o.fingerprint,
                    })
                    .collect();
                to.handle.send_presence(&Presence {
                    namespace: namespace.clone(),
                    devices,
                });
            }
            return;
        }
        if matches!(self.service.serve, crate::ServePolicy::Own) {
            return;
        }
        let served: Vec<_> = self
            .table
            .members(namespace)
            .into_iter()
            .filter(|m| m.identity.served.is_some())
            .collect();
        for to in &served {
            let devices: Vec<PresentDevice> = served
                .iter()
                .filter(|o| {
                    o.fingerprint != to.fingerprint && o.identity.served == to.identity.served
                })
                .take(PRESENCE_MAX)
                .map(|o| PresentDevice {
                    device: o.identity.device.clone(),
                    key: o.fingerprint,
                })
                .collect();
            to.handle.send_presence(&Presence {
                namespace: namespace.clone(),
                devices,
            });
        }
    }

    /// Announce presence for every namespace held (a new version may
    /// change the role matrix).
    pub(crate) fn announce_all(&self) {
        for ctx in self.trust.keyring().contexts() {
            if !ctx.namespace().is_empty() {
                self.announce_presence(ctx.namespace());
            }
        }
    }

    /// Follow the presence relay `relay` sends on its link `handle` (face
    /// `face`) until the link ends.
    pub(crate) fn follow_presence(
        self: &Arc<Self>,
        relay: PeerId,
        face: FaceId,
        handle: LinkHandle,
    ) {
        let weak = Arc::downgrade(self);
        let cancel = self.cancel.clone();
        let link = self.present.lock().link_up(relay, face);
        self.spawn(async move {
            let mut rx = handle.presence();
            loop {
                let list = rx.borrow_and_update().clone();
                if let Some(links) = weak.upgrade() {
                    links.take_presence(link, Some(list));
                }
                tokio::select! {
                    biased;
                    () = cancel.cancelled() => return,
                    _ = handle.closed() => break,
                    changed = rx.changed() => if changed.is_err() { break },
                }
            }
            if let Some(links) = weak.upgrade() {
                links.take_presence(link, None);
            }
        });
    }

    /// The relay link `link` lists `list` now (`None`: it ended): punch the
    /// members it newly lists, and stop punching the ones no relay link lists
    /// any more. One that another link lists still, such as the one that took
    /// this one's place, is punched through that. Each namespace listed is
    /// judged by this device's membership in it.
    fn take_presence(self: &Arc<Self>, link: u64, list: Option<Vec<Presence>>) {
        // Held to the end: two links' lists are taken one after the other.
        let mut present = self.present.lock();
        let judge = self.judge();
        present.lists(link, list, |ns| judge.own_role_in(ns).is_some());
        let own_devices = self.own_devices();
        // By key: the device, and the links that list it, the newest first.
        let mut wanted: HashMap<KeyFingerprint, (&Name, Vec<&RelayLink>)> = HashMap::new();
        if self.direct_options.membership
            && let Some(mine) = self.my_fingerprint()
        {
            for from in present.links.iter().rev() {
                for (namespace, d) in &from.devices {
                    if mine >= d.key
                        || own_devices.contains(&d.device)
                        || !d.device.has_prefix(namespace)
                        || self.peers.find_listed(d.key, Some(&d.device)).is_some()
                        || self.pair_off(&d.device).is_some()
                    {
                        continue;
                    }
                    let (_, links) = wanted
                        .entry(d.key)
                        .or_insert_with(|| (&d.device, Vec::new()));
                    links.push(from);
                }
            }
        }
        let mut members = self.members.lock();
        members.retain(|fp, m| {
            let listed = wanted.get(fp).map(|(_, links)| links);
            if listed.is_some_and(|links| links.iter().any(|l| l.id == m.link)) {
                return true;
            }
            m.cancel.cancel();
            // The routes of a link that ended went with its face.
            if present.links.iter().any(|l| l.id == m.link) {
                self.faces()
                    .remove_routes(m.face, std::slice::from_ref(&m.device));
            }
            if listed.is_none() {
                tracing::info!(
                    target: "face.quic",
                    peer = %m.device,
                    "{} is no longer linked to {}; no more punches to it by membership",
                    m.device,
                    self.peers.label(m.relay)
                );
            }
            false
        });
        for (fp, (device, links)) in wanted {
            if members.contains_key(&fp) {
                continue;
            }
            let from = links[0];
            let cancel = self.cancel.child_token();
            self.faces().add_routes(
                from.face,
                &[Route {
                    prefix: device.clone(),
                    cost: VIA_RELAY_COST,
                }],
            );
            tracing::info!(
                target: "face.quic",
                peer = %device,
                "{device} of this device's namespace is linked to {} too: punching a direct path by membership",
                self.peers.label(from.relay)
            );
            let target = Target {
                whom: Whom::Key(fp),
                label: device.to_string(),
                device: device.clone(),
                key: Some(fp),
                peer: None,
            };
            self.spawn(member_loop(
                Arc::downgrade(self),
                target,
                from.relay,
                cancel.clone(),
            ));
            members.insert(
                fp,
                MemberEntry {
                    link: from.id,
                    relay: from.relay,
                    face: from.face,
                    device: device.clone(),
                    cancel,
                },
            );
        }
    }
}

#[cfg(test)]
#[path = "presence_tests.rs"]
mod tests;
