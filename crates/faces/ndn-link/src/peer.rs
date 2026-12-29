//! The devices this one links with, as the host's configuration names them
//! (or as its namespace advertises its relays), and how each link is kept.

use std::sync::Arc;
use std::time::Duration;

use parking_lot::RwLock;

use ndn_face_quic::KeyFingerprint;
use ndn_packet::Name;

/// A peer's place among this device's peers: stable for the life of
/// [`Links`](crate::Links), also after other peers are removed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct PeerId(pub usize);

/// When a link to a peer is up.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LinkMode {
    /// Always: dialled at once and again whenever it drops; QUIC keep-alives
    /// hold the NAT bindings on the path open. Costs a packet every
    /// keep-alive interval both ways, and keeps a phone's radio waking.
    Always,
    /// On demand: dialled when the host says it is active
    /// ([`Links::set_active`](crate::Links::set_active)), or when an
    /// Interest would go out over the link's routes (the Interest waits for
    /// the link and is sent over it once it is up); closed (as
    /// [`CloseReason::Asleep`](ndn_face_quic::CloseReason::Asleep)) after
    /// `idle` without traffic while the host is not active. Nothing is sent
    /// while it is closed; the first Interest after waits for a handshake.
    OnDemand { idle: Duration },
    /// Off: configured, never dialled until the host asks
    /// ([`Links::connect`](crate::Links::connect)).
    Off,
}

impl LinkMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Always => "always",
            Self::OnDemand { .. } => "on-demand",
            Self::Off => "off",
        }
    }
}

/// Where this device learned of a relay.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RelaySource {
    /// The person at this device added it (its config, an app's call): its
    /// own server, a community relay, a hosted service.
    User,
    /// The namespace advertises it in its trust context (the root device
    /// listed it).
    Namespace(Name),
}

impl RelaySource {
    /// `user`, or `namespace:<ns>`.
    pub fn describe(&self) -> String {
        match self {
            Self::User => "user".into(),
            Self::Namespace(ns) => format!("namespace:{ns}"),
        }
    }
}

/// A peer this device uses as a relay: one of the devices it links to so
/// that the others of its namespace reach it, and it them, through it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RelayUse {
    pub source: RelaySource,
    /// Lower is preferred. Of equal preference, a user's relay comes before
    /// the namespace's.
    pub preference: u32,
}

/// A device this one links with: dials when it has endpoints, and admits
/// (or confirms) when it links in.
#[derive(Clone, Debug)]
pub struct PeerSpec {
    /// How messages name the peer (its device name, else its key).
    pub label: String,
    /// The expected fingerprint of its key: a dial fails unless the peer
    /// presents that key, and a link with that key is admitted whatever its
    /// certificate.
    pub key: Option<KeyFingerprint>,
    /// The device (`/<namespace>/<role>/<device>`) it must prove to be.
    pub device: Option<Name>,
    /// `host:port` endpoints to dial, in order.
    pub endpoints: Vec<String>,
    /// The peer this one is reached through. A peer reached through a relay
    /// that names its `device` gets a direct path when the networks allow
    /// it (unless `direct` is false).
    pub relay: Option<PeerId>,
    /// The routes over its link, instead of the default ones.
    pub routes: Option<Vec<Name>>,
    /// The routes over its link while it has shown no certificate of a
    /// namespace this device holds, instead of the default one (its device
    /// name). A peer dialled from a code's link hint is `device` only by
    /// what the code claimed; until it is identified (the link is made again
    /// once this device holds its namespace) it gets only the prefixes of
    /// the introduction. `None`: the default routes.
    pub unidentified_routes: Option<Vec<Name>>,
    /// Dial it again whenever its link drops.
    pub persistent: bool,
    /// NDNLPv2 reliability on its link, whatever [`LinkReliability`] says of
    /// the way the link was made: a configured peer has it only when its
    /// entry asks, and an entry the library makes for a link of a kind
    /// ([`LinkReliability`]) has it by that kind's option.
    pub reliability: bool,
    /// Direct paths with it: this device punches them when it is reached
    /// through a relay, and admits its punches. `false` turns both off.
    pub direct: bool,
    /// When its link is up.
    pub mode: LinkMode,
    /// `Some`: this device uses the peer as a relay (routes its namespaces
    /// over it, at a cost by preference, and fails over between relays).
    pub relay_use: Option<RelayUse>,
    /// Ask the peer (a relay) to hold Interests for this device while it is
    /// asleep, and deliver them when it links again.
    pub hold: bool,
    /// This entry was made from the link memory
    /// ([`Links::remember`](crate::Links::remember)): its `key` pins the dial (the handshake
    /// accepts only the holder of the key) and admits no one. A remembered
    /// peer is admitted only as an identified device, by a certificate that
    /// validates in a namespace this device holds and proves the `device`;
    /// never by its key alone, and never when it dials in (the serving
    /// policy judges that link). Leave it `false` in a host's entries.
    pub remembered: bool,
    /// With `remembered`: the peer first linked in (it dialled this device),
    /// so this device's serving policy and grants judge a redial of it as
    /// they judge any device that dials in: a remembered key never carries
    /// more authority than the link that first made it (§17C, §8.7). `false`
    /// for a peer this device dialled itself.
    pub linked_in: bool,
}

impl Default for PeerSpec {
    fn default() -> Self {
        Self {
            label: String::new(),
            key: None,
            device: None,
            endpoints: Vec::new(),
            relay: None,
            routes: None,
            unidentified_routes: None,
            persistent: true,
            reliability: false,
            direct: true,
            mode: LinkMode::Always,
            relay_use: None,
            hold: false,
            remembered: false,
            linked_in: false,
        }
    }
}

/// Which links this device makes frame NDNLPv2 reliability (an Ack and a
/// resend of what the peer did not acknowledge), by how the link came to be.
/// Each end decides for what it sends: a receiver acknowledges whatever
/// carries a TxSequence whether or not it frames reliability itself, so the
/// ends need no agreement and a peer that does not frame it still works.
///
/// Every kind is on by default: these links carry the transfers a device's
/// links exist for (an offer, a joined folder's pieces), and a frame the path
/// loses costs a piece a whole re-expression timer (250 ms) where the link
/// layer repairs it in a round trip. What it costs a link whose peer is a
/// stranger is bounded by the layer, not by the peer: at most
/// `ReliabilityConfig::max_unacked` frames are kept to resend (the oldest
/// dropped first), each is resent at most `max_retries` times, and the state
/// that answers the peer's frames (the Acks owed, the TxSequences seen) is
/// kept whether or not this device frames reliability. No frame is read
/// before the link is admitted by its key.
///
/// A link of no kind here is as its [`PeerSpec::reliability`] says: a device
/// the serving policy admits with no entry of its own, and a relay's link,
/// have none unless the host sets it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LinkReliability {
    /// The link this device dialled to a device by the key and addresses of a
    /// code's hint ([`Links::dial_by_key`](crate::Links::dial_by_key), and the
    /// link a first contact became when it was made again), and the
    /// introduction link this device took from a stranger while an offer is
    /// open.
    pub introduced: bool,
    /// The link this device dialled to whoever answers at a short code's first
    /// contact ([`Links::dial_first`](crate::Links::dial_first)), until it is
    /// made again.
    pub first_contact: bool,
    /// A link a grant admitted ([`Links::grant`](crate::Links::grant)), at the
    /// device that granted it.
    pub granted: bool,
    /// A link made again from the link memory
    /// ([`Links::remember`](crate::Links::remember)), at the device that dials
    /// it, and the link of a remembered peer that dialled in.
    pub remembered: bool,
}

impl Default for LinkReliability {
    fn default() -> Self {
        Self {
            introduced: true,
            first_contact: true,
            granted: true,
            remembered: true,
        }
    }
}

impl LinkReliability {
    /// No kind frames reliability: links are as their [`PeerSpec`] says.
    pub const fn none() -> Self {
        Self {
            introduced: false,
            first_contact: false,
            granted: false,
            remembered: false,
        }
    }
}

/// The peers, with which of them other peers are reached through. Peers
/// are added and removed while links run; a removed peer's id is not
/// reused.
#[derive(Default)]
pub(crate) struct Peers {
    slots: RwLock<Vec<Option<Arc<PeerSpec>>>>,
}

impl Peers {
    pub(crate) fn new(specs: Vec<PeerSpec>) -> Self {
        Self {
            slots: RwLock::new(specs.into_iter().map(|p| Some(Arc::new(p))).collect()),
        }
    }

    pub(crate) fn get(&self, id: PeerId) -> Option<Arc<PeerSpec>> {
        self.slots.read().get(id.0).cloned().flatten()
    }

    /// The label of `id`, or a placeholder once it was removed.
    pub(crate) fn label(&self, id: PeerId) -> String {
        self.get(id)
            .map_or_else(|| format!("removed peer {}", id.0), |p| p.label.clone())
    }

    pub(crate) fn add(&self, spec: PeerSpec) -> PeerId {
        let mut slots = self.slots.write();
        slots.push(Some(Arc::new(spec)));
        PeerId(slots.len() - 1)
    }

    pub(crate) fn remove(&self, id: PeerId) -> Option<Arc<PeerSpec>> {
        self.slots.write().get_mut(id.0).and_then(Option::take)
    }

    /// Change `id`'s spec; `false` when it was removed.
    pub(crate) fn update(&self, id: PeerId, change: impl FnOnce(&mut PeerSpec)) -> bool {
        let mut slots = self.slots.write();
        let Some(Some(spec)) = slots.get_mut(id.0) else {
            return false;
        };
        change(Arc::make_mut(spec));
        true
    }

    /// Whether `id` is a relay: another peer is reached through it, or this
    /// device uses it as one.
    pub(crate) fn is_relay(&self, id: PeerId) -> bool {
        let slots = self.slots.read();
        slots
            .get(id.0)
            .cloned()
            .flatten()
            .is_some_and(|p| p.relay_use.is_some())
            || slots.iter().flatten().any(|p| p.relay == Some(id))
    }

    pub(crate) fn iter(&self) -> Vec<(PeerId, Arc<PeerSpec>)> {
        self.slots
            .read()
            .iter()
            .enumerate()
            .filter_map(|(i, p)| p.clone().map(|p| (PeerId(i), p)))
            .collect()
    }

    /// The peer expecting key `fingerprint`, or naming `device`.
    pub(crate) fn find(
        &self,
        fingerprint: KeyFingerprint,
        device: Option<&Name>,
    ) -> Option<PeerId> {
        self.find_any(Some(fingerprint), device.as_slice())
    }

    /// The entry the host listed that expects key `fingerprint`, or names
    /// `device`: not a redial's entry (the link memory's, [`PeerSpec::remembered`]),
    /// which keeps no direct-path loop and so hides no device from the punches
    /// by membership.
    pub(crate) fn find_listed(
        &self,
        fingerprint: KeyFingerprint,
        device: Option<&Name>,
    ) -> Option<PeerId> {
        self.slots
            .read()
            .iter()
            .position(|p| {
                p.as_ref().is_some_and(|p| {
                    !p.remembered
                        && (p.key == Some(fingerprint)
                            || p.device.as_ref().is_some_and(|d| device == Some(d)))
                })
            })
            .map(PeerId)
    }

    /// The first peer expecting key `fingerprint` (`None`: the key counts for
    /// nothing), or naming one of `devices` (the names a device proved, in
    /// each of its namespaces). An entry the host listed is found before one this library
    /// dials as, a code's or a remembered one ([`PeerSpec::remembered`]), whatever their
    /// slots: such an entry, made before the host added its own, must not hide it.
    pub(crate) fn find_any(
        &self,
        fingerprint: Option<KeyFingerprint>,
        devices: &[&Name],
    ) -> Option<PeerId> {
        let slots = self.slots.read();
        let matching = |remembered: bool, codes: bool| {
            slots.iter().position(|p| {
                p.as_ref().is_some_and(|p| {
                    p.remembered == remembered
                        && p.unidentified_routes.is_some() == codes
                        && (fingerprint.is_some() && p.key == fingerprint
                            || p.device.as_ref().is_some_and(|d| devices.contains(&d)))
                })
            })
        };
        matching(false, false)
            .or_else(|| matching(false, true))
            .or_else(|| matching(true, false))
            .map(PeerId)
    }

    /// The peers reached through `relay`.
    pub(crate) fn reached_through(&self, relay: PeerId) -> Vec<Arc<PeerSpec>> {
        self.slots
            .read()
            .iter()
            .flatten()
            .filter(|p| p.relay == Some(relay))
            .cloned()
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn n(s: &str) -> Name {
        s.parse().unwrap()
    }

    fn fp(b: u8) -> KeyFingerprint {
        KeyFingerprint([b; 32])
    }

    /// A remembered entry in a lower slot (a redial's entry, kept while the
    /// host adds its own later) does not hide the host's entry of the same
    /// device: the entry the host listed is the one a link is judged by.
    #[test]
    fn a_remembered_entry_does_not_shadow_a_hosts_entry_of_the_same_device() {
        let device = n("/ann/member/laptop");
        let peers = Peers::new(vec![PeerSpec {
            label: "remembered".into(),
            key: Some(fp(1)),
            device: Some(device.clone()),
            remembered: true,
            ..PeerSpec::default()
        }]);
        let hosts = peers.add(PeerSpec {
            label: "listed".into(),
            device: Some(device.clone()),
            ..PeerSpec::default()
        });
        assert_eq!(
            peers.find_any(Some(fp(2)), &[&device]),
            Some(hosts),
            "the remembered entry in the lower slot hid the host's entry"
        );
        let by_key = peers.add(PeerSpec {
            label: "listed by key".into(),
            key: Some(fp(1)),
            ..PeerSpec::default()
        });
        assert_eq!(
            peers.find_any(Some(fp(1)), &[]),
            Some(by_key),
            "the remembered entry of the same key hid the host's"
        );
        // With no entry of the host's, the remembered one is found.
        let only = Peers::new(vec![PeerSpec {
            key: Some(fp(1)),
            device: Some(device.clone()),
            remembered: true,
            ..PeerSpec::default()
        }]);
        assert_eq!(only.find_any(Some(fp(1)), &[&device]), Some(PeerId(0)));
        assert_eq!(only.find_any(Some(fp(3)), &[&n("/other/device")]), None);
    }
}
