//! A device's link hint and dial over [`Links`] for pairing and introductions
//! (feature `pairing`; ndn-rs invite.md §6.1, pairing.md). The hint, its
//! candidates and the introduction prefixes are `ndn-pair-code`'s.
//!
//! `ndn-invite` cannot depend on this crate, so a host gives its
//! `ndn_invite::Host` the halves it asks of it — `link_hint`, `dial`,
//! `dial_first` and `undial` — by forwarding to a [`LinkHints`]. Serving a
//! device's introductions, its grants and its departures is the child module
//! `serve` (feature `introductions`, ndn-rs invite.md §8.2).

use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Weak};
use std::time::Duration;

use ndn_face_quic::KeyFingerprint;
use ndn_packet::Name;
use ndn_pair_code::{HintCandidate, HintKind, LinkHint, introduction_prefixes};

use crate::links::Links;

#[cfg(feature = "collections")]
mod collections;
#[cfg(feature = "introductions")]
mod serve;

/// What a device does over its [`Links`] for a pairing or introduction code's link hint.
///
/// **Ownership.** The hints hold the links *weakly*: whoever started the links
/// ([`Links::start`]) owns them and ends them, and a clone of these hints, in the
/// `ndn_invite::Host` the invitations hold or anywhere else, never keeps the links (their
/// sockets, their tasks, the store a [`remember`](Links::remember)ed memory holds) alive. The
/// host that holds the hints, the invitations that hold the host and the node whose judge
/// holds it as its adopter are therefore no loop through the links, whatever order the device
/// is started in and let go in (the hints are written into the host after the links start, as a
/// host does). Once the links are gone the hints fail closed: [`hint`](Self::hint) is `None`,
/// [`dial`](Self::dial) and [`dial_first`](Self::dial_first) refuse with the words
/// "the device's links are closed", and what only changes the links' state
/// (with the feature `introductions`: `grant`, `revoke_grant`, `depart`, `serve`) says at
/// `warn` that nothing was installed.
#[derive(Clone)]
pub struct LinkHints {
    links: Weak<Links>,
}

/// What the hints say where the links are gone: the device's owner let them go (dropped the
/// last `Arc<Links>`), and an introduction needs links to make or to take.
const LINKS_GONE: &str = "the device's links are closed: their owner dropped them; start the \
     links again and give the host new hints over them";

impl LinkHints {
    /// Hints over `links`. Only a weak reference is kept ([`LinkHints`]'s ownership): the
    /// caller keeps the `Arc` it started the links with, for as long as the device runs.
    pub fn new(links: Arc<Links>) -> Self {
        Self {
            links: Arc::downgrade(&links),
        }
    }

    /// The links, or `None` once their owner let them go.
    fn links(&self) -> Option<Arc<Links>> {
        self.links.upgrade()
    }

    /// The hint to put into an offer's code: this device's link key and the
    /// candidate addresses of its listening socket, most promising first.
    /// `None` when it does not listen or has no usable key, or the links are gone.
    pub fn hint(&self) -> Option<LinkHint> {
        let links = self.links()?;
        let key = links.key_fingerprint()?;
        let candidates: Vec<HintCandidate> = links
            .hint_candidates()
            .into_iter()
            .filter_map(|c| {
                Some(HintCandidate {
                    kind: HintKind::from_code(c.kind.code())?,
                    addr: c.addr,
                })
            })
            .collect();
        (!candidates.is_empty()).then_some(LinkHint {
            key: key.0,
            candidates,
        })
    }

    /// The joiner's half: dial `inviter` by `hint`, every candidate at once,
    /// within `within` ([`Links::dial_by_key`]). `Ok` once the link to the
    /// device holding the hint's key is up; until that device is identified
    /// the link routes only `inviter`'s introduction prefixes, not the
    /// names the code claims for it. With the links gone it refuses, saying
    /// so.
    pub fn dial<'a>(
        &'a self,
        hint: &'a LinkHint,
        inviter: &'a Name,
        within: Duration,
    ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
        Box::pin(async move {
            let links = self.links().ok_or_else(|| LINKS_GONE.to_string())?;
            let addrs = hint.candidates.iter().map(|c| c.addr).collect();
            links
                .dial_by_key(
                    KeyFingerprint(hint.key),
                    Some(inviter.clone()),
                    addrs,
                    within,
                    introduction_prefixes(inviter).into(),
                )
                .await
                .map_err(|detail| detail.text)
        })
    }

    /// The joiner's half for a short code's first contact: dial `inviter` at
    /// the one address `addr` with **no key to expect**, within `within`
    /// ([`Links::dial_first`]). `Ok(key)` is the 32 octets of the key the
    /// handshake proved; the link routes only
    /// `inviter`'s introduction prefixes (the offers' and asks' and the hint
    /// record's names: [`introduction_prefixes`]) and `inviter`'s own
    /// certificates — until the device behind it shows a certificate of
    /// `inviter` this device holds, whoever answered at `addr`. The dial's
    /// hello is empty (no certificate, no membership) and what the party may
    /// send in is bounded to answers under those prefixes and Interests for
    /// this device's own names. The host forwards `ndn_invite::Host::dial_first`
    /// here, and the join's [`undial`](Self::undial) for the key returned
    /// when it fails or when the verified record names another key. With the links gone
    /// it refuses, saying so.
    pub fn dial_first<'a>(
        &'a self,
        inviter: &'a Name,
        addr: SocketAddr,
        within: Duration,
    ) -> Pin<Box<dyn Future<Output = Result<[u8; 32], String>> + Send + 'a>> {
        Box::pin(async move {
            let links = self.links().ok_or_else(|| LINKS_GONE.to_string())?;
            links
                .dial_first(inviter.clone(), addr, within, first_contact_routes(inviter))
                .await
                .map(|reached| reached.key.0)
                .map_err(|detail| detail.text)
        })
    }

    /// The join that dialled `hint` failed, or the verified record names
    /// another key than the link's: take down the link it made, if it is
    /// still one that has shown no certificate this device holds
    /// ([`Links::undial_by_key`]). With the links gone there is no link to take down.
    pub fn undial(&self, hint: &LinkHint, inviter: &Name) {
        if let Some(links) = self.links() {
            links.undial_by_key(
                KeyFingerprint(hint.key),
                &format!(
                    "the link made by dialling {inviter} from its code is taken down: the join failed, \
                     or this party's key is not the one the code's verified hint names"
                ),
            );
        }
    }
}

/// What a first contact of `inviter` routes until the party is identified: the introduction
/// prefixes, and `<inviter>/KEY`, the certificates of the device the code names. A joiner
/// that holds `inviter`'s namespace already (it paired before, or was denied) validates what
/// the first contact serves as it validates any Data of that namespace, so it fetches the
/// signer's certificate over that link; nothing else of the namespace goes over it.
pub(crate) fn first_contact_routes(inviter: &Name) -> Vec<Name> {
    let mut routes: Vec<Name> = introduction_prefixes(inviter).into();
    routes.push(inviter.clone().append("KEY"));
    routes
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_first_contact_routes_the_introduction_and_the_inviters_certificates_alone() {
        let ca: Name = "/home/bob/CA".parse().unwrap();
        let routes = first_contact_routes(&ca);
        let mut expected: Vec<Name> = introduction_prefixes(&ca).into();
        expected.push("/home/bob/CA/KEY".parse().unwrap());
        assert_eq!(routes, expected);
    }
}
