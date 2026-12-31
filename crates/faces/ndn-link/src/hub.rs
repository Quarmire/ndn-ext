//! A server that waits to become a person's Hub, and the device of theirs that
//! dials it by its code (`ndn-rs/docs/specs/hub-code.md`, ndn-link.md §8.12).
//!
//! An enrollment link is made here the other way round: the CA's side dials,
//! and the side that enrolls takes the link. What stands in the place of "who
//! dialled" is that both prove the code's secret for this one connection
//! ([`HubProof`]). The dialling device's proof is in its hello, which says
//! nothing else, and leaves only once the handshake proved the key in the
//! code; the server's is in its verdict. Until it is good nothing more is told.
//! To anybody without a good proof the server is what it is with no code: it
//! answers with the same octets, as the hello never depends on a code and a
//! wrong proof is judged as none.

use std::net::SocketAddr;
use std::sync::{Arc, Weak};
use std::time::{Duration, Instant};

use bytes::Bytes;
use ndn_face_quic::{
    CloseReason, Direction, Handshaken, KeyFingerprint, LinkError, LinkHandle, LinkHello,
    LinkVerdict,
};
use ndn_mgmt_wire::{LinkDetail, link_code as code};
use ndn_packet::Name;
use ndn_pair_code::{HubProof, HubSecret, HubSide};
use tokio::sync::oneshot;

use crate::admission::{Admitted, Enrollment, Refusal};
use crate::introduce::HELD_OFF;
use crate::links::{Links, close_code};
use crate::peer::{PeerId, PeerSpec};
use crate::policy::{CANDIDATES_MAX, MESSAGE_DEADLINE};

/// How long one try to dial a server takes, and how long after it the next one begins.
const DIAL_WITHIN: Duration = Duration::from_secs(10);
const DIAL_AGAIN: Duration = Duration::from_secs(2);
/// How long a dial goes on at a server that holds this address off: longer than the minute of
/// `HandshakeLimits::cooldown`.
const HELD_OFF_WITHIN: Duration = Duration::from_secs(75);

/// What this device's links know of codes of servers.
#[derive(Default)]
pub(crate) struct Hubs {
    /// The code this device waits by, until somebody proved it.
    waits: Option<Waits>,
    /// The dials by a code, each by its peer entry.
    dials: std::collections::HashMap<PeerId, Dials>,
}

struct Waits {
    secret: HubSecret,
    until: Instant,
    taken: oneshot::Sender<HubDialled>,
    /// Which [`HubWait`] ends it.
    of: Arc<()>,
}

struct Dials {
    secret: HubSecret,
    namespace: Name,
    offer: Bytes,
}

/// A device of somebody's proved the code and is linked: what it says of the
/// person whose Hub this is to be. Keep it until the server has its certificate, or won't get
/// one: the link ends when this is dropped, and its route with it.
pub struct HubDialled {
    /// Its link key, as the handshake proved it.
    pub key: KeyFingerprint,
    /// The namespace this link enrolls in, as it said.
    pub namespace: Name,
    /// The offer: the pairing code made for this device alone.
    pub offer: Bytes,
    /// The enrollment link.
    pub link: LinkHandle,
}

impl HubDialled {
    /// The server has its certificate: the link ends, and says so to the device that dialled.
    pub fn enrolled(&self) {
        (self.link).close(CloseReason::Enrolled, "this server has its certificate");
    }
}

impl Drop for HubDialled {
    fn drop(&mut self) {
        (self.link).close(
            CloseReason::Replaced,
            "this server's pairing by its code ended without a certificate",
        );
    }
}

/// This device waits by its code, until this is dropped.
pub struct HubWait {
    links: Weak<Links>,
    of: Arc<()>,
    taken: oneshot::Receiver<HubDialled>,
}

impl HubWait {
    /// Who proved the code; `None` once another code took its place or its time is over.
    pub async fn dialled(&mut self) -> Option<HubDialled> {
        let left = {
            let links = self.links.upgrade()?;
            let hubs = links.hubs.lock();
            let waits = hubs.waits.as_ref();
            waits
                .filter(|w| Arc::ptr_eq(&w.of, &self.of))
                .map(|w| w.until)
        };
        match left {
            Some(until) => tokio::time::timeout_at(until.into(), &mut self.taken)
                .await
                .ok()?
                .ok(),
            // Taken already, or ended.
            None => (&mut self.taken).await.ok(),
        }
    }
}

impl Drop for HubWait {
    fn drop(&mut self) {
        if let Some(links) = self.links.upgrade() {
            let mut hubs = links.hubs.lock();
            if (hubs.waits.as_ref()).is_some_and(|w| Arc::ptr_eq(&w.of, &self.of)) {
                hubs.waits = None;
            }
        }
    }
}

/// A server's code, as the dialling device uses it.
pub struct HubDial {
    /// The only link key the dial accepts.
    pub key: KeyFingerprint,
    pub secret: HubSecret,
    /// At most 8, tried at once.
    pub addrs: Vec<SocketAddr>,
    /// The person's namespace, whose CA this device runs.
    pub namespace: Name,
    /// What the server is told once it has proved the code.
    pub offer: Bytes,
}

/// The enrollment link to the server a [`HubDial`] reached; it ends when this is dropped.
pub struct HubLink {
    links: Weak<Links>,
    id: PeerId,
    link: LinkHandle,
}

impl HubLink {
    /// Wait until the link ends: whether the server closed it because it has its certificate.
    pub async fn ended(&self) -> bool {
        let enrolled = Some(CloseReason::Enrolled);
        matches!(self.link.closed().await, LinkError::Refused { reason, .. } if reason == enrolled)
    }
}

impl Drop for HubLink {
    fn drop(&mut self) {
        if let Some(links) = self.links.upgrade() {
            links.forget_hub_dial(self.id);
        }
        (self.link).close(
            CloseReason::Enrolled,
            "the pairing with this server is over",
        );
    }
}

/// This side's half of a link that both proved the code for.
pub(crate) struct HubHalf {
    /// Taken by who admits the link.
    pub(crate) admitted: Option<Admitted>,
    /// What this side's verdict still says.
    pub(crate) offer: Option<Bytes>,
    /// Who waits here for the link, with what was said of it.
    pub(crate) waits: Option<(oneshot::Sender<HubDialled>, Name, Bytes)>,
}

/// Why a link that began by a code ends.
pub(crate) enum HubStop {
    Link(LinkError),
    Refuse(Refusal),
}

impl From<LinkError> for HubStop {
    fn from(e: LinkError) -> Self {
        HubStop::Link(e)
    }
}

fn refusal(reason: CloseReason, code: &'static str, why: &str) -> HubStop {
    HubStop::Refuse(Refusal::new(reason, LinkDetail::new(code, why)))
}

/// What both sides of `hs` prove the code by.
fn proof_for(hs: &Handshaken, secret: &HubSecret) -> Result<HubProof, LinkError> {
    let (mine, theirs) = (hs.local_key().fingerprint(), hs.peer_key().fingerprint());
    let (dials, waits) = match hs.direction() {
        Direction::Dialed => (mine, theirs),
        Direction::Accepted => (theirs, mine),
    };
    let channel = hs.hub_binding()?;
    Ok(HubProof::new(secret, &dials.0, &waits.0, &channel))
}

impl Links {
    /// Wait as a server for the device of whoever has the code with `secret`, for `within`.
    /// The first good proof uses it up, and another call ends the one before. The secret is in
    /// memory alone.
    pub fn wait_as_hub(self: &Arc<Self>, secret: HubSecret, within: Duration) -> HubWait {
        let (tell, taken) = oneshot::channel();
        let of = Arc::new(());
        self.hubs.lock().waits = Some(Waits {
            secret,
            until: Instant::now() + within,
            taken: tell,
            of: Arc::clone(&of),
        });
        HubWait {
            links: Arc::downgrade(self),
            of,
            taken,
        }
    }

    /// Dial the server that waits by a code, again and again while it can't be reached, and have
    /// the enrollment link to it up within `within`. A server that answers and takes no links
    /// from this device's address, because strangers dialled from there too, does so for a
    /// minute at a time: `held_off` is then called, once, with how long it may take, and that
    /// long the dial goes on. If it is so still, the error's code is `hub-holds-off`. The link carries what goes to this device's CA from
    /// the key in the code, while a pairing code of the namespace is open or a request of that
    /// key's is kept, and nothing else. The server learns this device's link key by the handshake, and nothing more until
    /// it has proved the code. An error with the code `hub-code-refused` says that it closed
    /// the link as to a stranger: the code isn't valid there any more, or never was.
    pub async fn dial_hub(
        self: &Arc<Self>,
        dial: HubDial,
        within: Duration,
        held_off: impl Fn(Duration),
    ) -> Result<HubLink, LinkDetail> {
        let mut addrs = dial.addrs;
        addrs.truncate(CANDIDATES_MAX);
        if self.my_fingerprint() == Some(dial.key) {
            return Err(LinkDetail::new(
                code::DIAL_FAILED,
                "this is a code of this very device",
            ));
        }
        if let Some(refusal) = self.judge().revoked_key(&dial.key) {
            return Err(LinkDetail::new(
                code::KEY_REVOKED,
                "that server has a key that was ended: run the command on the server again, it makes a \
                 new key",
            )
            .caused_by(refusal.detail));
        }
        let entry = PeerSpec {
            label: "the server of the code".to_owned(),
            key: Some(dial.key),
            persistent: false,
            direct: false,
            unidentified_routes: Some(Vec::new()),
            ..PeerSpec::default()
        };
        let id = {
            // Before anybody finds the entry.
            let mut hubs = self.hubs.lock();
            let id = self.add_dialled(entry, addrs.clone());
            hubs.dials.insert(
                id,
                Dials {
                    secret: dial.secret,
                    namespace: dial.namespace,
                    offer: dial.offer,
                },
            );
            id
        };
        let dialling = Undone {
            links: self,
            id: Some(id),
        };
        let mut until = Instant::now() + within;
        let mut told = false;
        let link = loop {
            let left = until.saturating_duration_since(Instant::now());
            // It may be linked for the news of a recovery, by which it is no Hub again.
            if let Some(link) = self.table.link_to_key(&dial.key) {
                link.close(
                    CloseReason::Replaced,
                    "this device pairs with yours by its code",
                );
                let _ = tokio::time::timeout(left, link.closed()).await;
            }
            let link = self
                .dial_race(id, dial.key, &addrs, left.min(DIAL_WITHIN))
                .await;
            // Another dial to the same key may have come up first.
            let again = matches!(&link, Err(e) if e.code == code::DIAL_FAILED
                || e.code == code::LINK_EXISTS);
            if matches!(&link, Err(e) if e.params.contains_key(HELD_OFF)) && !told {
                told = true;
                until = until.max(Instant::now() + HELD_OFF_WITHIN);
                held_off(HELD_OFF_WITHIN);
            }
            if !again || until.saturating_duration_since(Instant::now()) <= DIAL_AGAIN {
                break link;
            }
            tokio::time::sleep(DIAL_AGAIN).await;
        };
        let as_a_stranger = |e: &LinkDetail| {
            let reason = e.params.get("reason");
            e.code == code::LINK_CLOSED_BY_PEER
                && reason == Some(&close_code(CloseReason::Unrecognized))
        };
        let link = link.map_err(|e| match as_a_stranger(&e) {
            false if e.params.contains_key(HELD_OFF) => LinkDetail::new(
                code::HUB_HOLDS_OFF,
                "the server is there, but takes no links from this device's network for now: \
                 somebody tried too often from there; try again in a minute, or from another \
                 network",
            )
            .caused_by(e),
            true => LinkDetail::new(
                code::HUB_CODE_REFUSED,
                "the server at that address doesn't take the code: it isn't valid there any more, \
                 or never was",
            )
            .caused_by(e),
            false => e,
        })?;
        dialling.done();
        Ok(HubLink {
            links: Arc::downgrade(self),
            id,
            link,
        })
    }

    fn forget_hub_dial(&self, id: PeerId) {
        self.hubs.lock().dials.remove(&id);
        self.forget_dialled(id);
    }

    /// The proof in the hello of the dial `id`, if it is by a code.
    pub(crate) fn hub_proof(
        &self,
        hs: &Handshaken,
        id: PeerId,
    ) -> Result<Option<Bytes>, LinkError> {
        let hubs = self.hubs.lock();
        let Some(dial) = hubs.dials.get(&id) else {
            return Ok(None);
        };
        let proof = proof_for(hs, &dial.secret)?.made_by(HubSide::Dials);
        Ok(Some(Bytes::copy_from_slice(&proof)))
    }

    /// After the hellos, over a real connection and not a direct path: this side's half of the
    /// link, if both prove the code of a server. `None`: this link is none of those, and is
    /// judged as any.
    pub(crate) async fn hub_half(
        &self,
        hs: &mut Handshaken,
        theirs: &LinkHello,
        dialed: Option<PeerId>,
    ) -> Result<Option<HubHalf>, HubStop> {
        match dialed {
            Some(id) => self.hub_dialled(hs, id).await,
            None => self.hub_waits(hs, theirs).await,
        }
    }

    async fn hub_dialled(
        &self,
        hs: &mut Handshaken,
        id: PeerId,
    ) -> Result<Option<HubHalf>, HubStop> {
        let (proof, namespace, offer) = {
            let hubs = self.hubs.lock();
            let Some(dial) = hubs.dials.get(&id) else {
                return Ok(None);
            };
            let proof = proof_for(hs, &dial.secret)?;
            (proof, dial.namespace.clone(), dial.offer.clone())
        };
        let verdict = hs.hear(MESSAGE_DEADLINE).await?;
        let good = |p: &Bytes| proof.is_by(HubSide::Waits, p);
        if !verdict.hub_proof.as_ref().is_some_and(good) {
            return Err(refusal(
                CloseReason::Unrecognized,
                code::HUB_CODE_REFUSED,
                "the server at that address didn't prove that the code is its own",
            ));
        }
        let of = Enrollment::Relay(vec![namespace], None);
        Ok(Some(HubHalf {
            admitted: Some(Admitted::enrolling(
                hs.peer_key().fingerprint(),
                Some(id),
                of,
            )),
            offer: Some(offer),
            waits: None,
        }))
    }

    async fn hub_waits(
        &self,
        hs: &mut Handshaken,
        theirs: &LinkHello,
    ) -> Result<Option<HubHalf>, HubStop> {
        let Some(shown) = &theirs.hub_proof else {
            return Ok(None);
        };
        let (proof, waits) = {
            let mut hubs = self.hubs.lock();
            let waits = hubs.waits.take_if(|w| Instant::now() >= w.until);
            drop(waits);
            // With no code as much is done, so that nobody tells by the time it takes.
            let proof = match &hubs.waits {
                Some(waits) => proof_for(hs, &waits.secret)?,
                None => proof_for(hs, &HubSecret::new(self.no_hub_secret))?,
            };
            let good = proof.is_by(HubSide::Dials, shown);
            (proof, hubs.waits.take_if(|_| good))
        };
        let Some(waits) = waits else {
            return Ok(None);
        };
        let verdict = LinkVerdict {
            hub_proof: Some(Bytes::copy_from_slice(&proof.made_by(HubSide::Waits))),
            ..LinkVerdict::default()
        };
        hs.tell(&verdict, MESSAGE_DEADLINE).await?;
        let theirs = hs.hear(MESSAGE_DEADLINE).await?;
        let (Some([namespace]), Some(offer)) =
            (theirs.enrollment_link.as_deref(), theirs.hub_offer)
        else {
            return Err(refusal(
                CloseReason::Protocol,
                code::HUB_CODE_REFUSED,
                "your device proved the code and didn't say whose Hub this server is to be",
            ));
        };
        // It gets a route: never everything, nor what is each host's own.
        if namespace.is_empty() || namespace.is_host_scoped() {
            return Err(refusal(
                CloseReason::Protocol,
                code::HUB_CODE_REFUSED,
                "your device proved the code and named no person's namespace",
            ));
        }
        let of = Enrollment::Device(namespace.clone());
        Ok(Some(HubHalf {
            admitted: Some(Admitted::enrolling(hs.peer_key().fingerprint(), None, of)),
            offer: None,
            waits: Some((waits.taken, namespace.clone(), offer)),
        }))
    }
}

/// A dial that isn't over: what it added goes with it.
struct Undone<'a> {
    links: &'a Links,
    id: Option<PeerId>,
}

impl Undone<'_> {
    fn done(mut self) {
        self.id = None;
    }
}

impl Drop for Undone<'_> {
    fn drop(&mut self) {
        if let Some(id) = self.id {
            self.links.forget_hub_dial(id);
        }
    }
}

#[cfg(test)]
mod tests {
    use ndn_face_quic::{LinkEndpoint, LinkTransportConfig};
    use tokio_util::sync::CancellationToken;

    use super::*;
    use crate::introduce::tests::{Party, key, party, until};

    const T: Duration = Duration::from_secs(10);

    fn secret(of: u8) -> HubSecret {
        HubSecret::new([of; 16])
    }

    fn alice() -> Name {
        "/alice".parse().unwrap()
    }

    fn dial(server: &Party, secret: HubSecret) -> HubDial {
        HubDial {
            key: server.key,
            secret,
            addrs: vec![server.addr.unwrap()],
            namespace: alice(),
            offer: Bytes::from_static(b"a pairing code"),
        }
    }

    /// What a stranger sees of a server: its hello, unless the close overtakes it, and the words
    /// it closes with.
    type Seen = (Option<LinkHello>, Option<CloseReason>, String);

    /// Somebody who dials `server` with the key of `seed`, showing what `shown` makes of the connection.
    async fn stranger(
        server: &Party,
        seed: u8,
        shown: impl FnOnce(&Handshaken) -> Option<Bytes>,
    ) -> Seen {
        let proof = |hs: &Handshaken| LinkHello {
            hub_proof: shown(hs),
            ..LinkHello::default()
        };
        stranger_with(server, seed, proof).await
    }

    async fn stranger_with(
        server: &Party,
        seed: u8,
        hello: impl FnOnce(&Handshaken) -> LinkHello,
    ) -> Seen {
        let key = Arc::new(key(seed));
        let at = "127.0.0.1:0".parse().unwrap();
        let from = LinkEndpoint::bind(at, key, &LinkTransportConfig::default(), false).unwrap();
        let mut hs = from.connect(server.addr.unwrap(), None).await.unwrap();
        let hello = hello(&hs);
        let (theirs, end) = match hs.exchange_hello(&hello, T).await {
            Ok(theirs) => (Some(theirs), hs.hear(T).await.map(|_| ())),
            Err(e) => (None, Err(e)),
        };
        match end {
            Err(LinkError::Refused { reason, text }) => (theirs, reason, text),
            other => panic!("not refused: {other:?}"),
        }
    }

    /// hs1, hs4: both prove the code; the server hears whose Hub it is to be, and its link is the
    /// half that enrolls. The code is good once, and then the server takes nobody by it.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn both_prove_the_code_once_and_the_server_enrolls_over_the_link() {
        let cancel = CancellationToken::new();
        let (server, desk) = (
            party(31, true, false, &cancel),
            party(32, false, false, &cancel),
        );
        let mut waits = server.links.wait_as_hub(secret(1), T);
        let link = desk.links.dial_hub(dial(&server, secret(1)), T, |_| ());
        let (link, dialled) = tokio::join!(link, waits.dialled());
        let link = link.unwrap_or_else(|e| panic!("{e:?}"));
        let dialled = dialled.expect("somebody proved it");
        assert_eq!(
            (dialled.key, &dialled.namespace, &dialled.offer[..]),
            (desk.key, &alice(), &b"a pairing code"[..])
        );
        assert_eq!(server.faces.prefixes(), [alice()]);
        assert!(desk.faces.prefixes().is_empty(), "it routes nothing there");

        let again = desk
            .links
            .dial_hub(dial(&server, secret(1)), T, |_| ())
            .await;
        let refused = again.err().expect("used");
        assert_eq!(refused.code, code::HUB_CODE_REFUSED, "{refused:?}");
        drop(link);
        until("the link is gone", || server.faces.prefixes().is_empty()).await;
        assert!(desk.links.report().links.is_empty());
    }

    /// hs2: whoever has no good proof sees the same of a server that waits as of one that has no
    /// code, octet for octet, and the code still works afterwards.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_stranger_can_t_tell_whether_a_server_waits() {
        let cancel = CancellationToken::new();
        let (server, desk) = (
            party(33, true, false, &cancel),
            party(34, false, false, &cancel),
        );
        // A source refused eight times has to wait a minute, whatever it brings.
        let mut seen = vec![stranger(&server, 40, |_| None).await];
        let mut waits = server.links.wait_as_hub(secret(2), T);
        let made = |of: u8, side: HubSide| {
            move |hs: &Handshaken| {
                let proof = proof_for(hs, &secret(of)).unwrap();
                Some(Bytes::copy_from_slice(&proof.made_by(side)))
            }
        };
        seen.push(stranger(&server, 40, |_| None).await);
        seen.push(stranger(&server, 40, |_| Some(Bytes::from_static(b"short"))).await);
        seen.push(stranger(&server, 40, made(9, HubSide::Dials)).await);
        seen.push(stranger(&server, 40, made(2, HubSide::Waits)).await);
        // Somebody who looks for a person where the server is now: it knows nobody.
        let looks = |_: &Handshaken| LinkHello {
            line_proofs: vec![[7; 32]],
            ..LinkHello::default()
        };
        seen.push(stranger_with(&server, 40, looks).await);
        for (hello, reason, text) in &seen {
            assert!(hello.as_ref().is_none_or(|h| *h == LinkHello::default()));
            assert_eq!(*reason, Some(CloseReason::Unrecognized));
            assert_eq!(*text, seen[0].2);
        }

        let link = desk.links.dial_hub(dial(&server, secret(2)), T, |_| ());
        let (link, dialled) = tokio::join!(link, waits.dialled());
        assert!(link.is_ok() && dialled.is_some());
    }

    /// hs14: a proof made for one connection is none on another.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_recorded_proof_is_no_proof() {
        let cancel = CancellationToken::new();
        let server = party(35, true, false, &cancel);
        let mut recorded = None;
        let _ = stranger(&server, 41, |hs| {
            let proof = proof_for(hs, &secret(3)).unwrap();
            recorded = Some(Bytes::copy_from_slice(&proof.made_by(HubSide::Dials)));
            None
        })
        .await;
        let _waits = server.links.wait_as_hub(secret(3), T);
        let (_, reason, _) = stranger(&server, 41, |_| recorded).await;
        assert_eq!(reason, Some(CloseReason::Unrecognized));
    }

    /// hs3, hs14: a server with the key in the code that doesn't have the code, and gives the
    /// dialling device's own proof back, or none: the link ends, and it was told nothing.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn who_doesn_t_prove_the_code_is_told_nothing() {
        let cancel = CancellationToken::new();
        let desk = party(36, false, false, &cancel);
        for gives_back in [true, false] {
            let server_key = Arc::new(key(42));
            let fingerprint = key(42).fingerprint();
            let at = "127.0.0.1:0".parse().unwrap();
            let transport = LinkTransportConfig::default();
            let server = LinkEndpoint::bind(at, server_key, &transport, true).unwrap();
            let addrs = vec![server.local_addr().unwrap()];
            let answers = async {
                let mut hs = server.accept().await.unwrap().handshake().await.unwrap();
                let hello = hs.exchange_hello(&LinkHello::default(), T).await.unwrap();
                assert!(hello.certificates.is_empty() && hello.memberships.is_empty());
                assert!(hello.follows.is_empty());
                let verdict = LinkVerdict {
                    hub_proof: hello.hub_proof.filter(|_| gives_back),
                    ..LinkVerdict::default()
                };
                hs.tell(&verdict, T).await.unwrap();
                hs.hear(T).await
            };
            let dials = desk.links.dial_hub(
                HubDial {
                    key: fingerprint,
                    secret: secret(4),
                    addrs,
                    namespace: alice(),
                    offer: Bytes::from_static(b"a pairing code"),
                },
                T,
                |_| (),
            );
            let (heard, dialled) = tokio::join!(answers, dials);
            let refused = dialled.err().expect("it has no code");
            assert!(heard.is_err(), "{heard:?}");
            assert!(
                format!("{refused:?}").contains(code::HUB_CODE_REFUSED),
                "{refused:?}"
            );
            assert!(desk.links.report().links.is_empty());
        }
    }

    /// hs4: after its time, and once another code took its place, a code is as none.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_code_that_is_over_is_none() {
        let cancel = CancellationToken::new();
        let (server, desk) = (
            party(37, true, false, &cancel),
            party(38, false, false, &cancel),
        );
        let mut first = server.links.wait_as_hub(secret(5), T);
        let mut second = server
            .links
            .wait_as_hub(secret(6), Duration::from_millis(200));
        assert!(first.dialled().await.is_none(), "another took its place");
        assert!(second.dialled().await.is_none(), "its time is over");
        for of in [5, 6] {
            let refused = desk
                .links
                .dial_hub(dial(&server, secret(of)), T, |_| ())
                .await;
            assert_eq!(refused.err().unwrap().code, code::HUB_CODE_REFUSED);
        }
    }

    /// Who proves the code and names everything, or what is each host's own, gets no route.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_server_routes_no_namespace_that_is_nobody_s() {
        let cancel = CancellationToken::new();
        let (server, desk) = (
            party(48, true, false, &cancel),
            party(49, false, false, &cancel),
        );
        for namespace in ["/", "/localhost/nfd", "/localhop/x"] {
            let mut waits = server.links.wait_as_hub(secret(9), T);
            let mut by = dial(&server, secret(9));
            by.namespace = namespace.parse().unwrap();
            let link = desk.links.dial_hub(by, T, |_| ());
            let (link, dialled) = tokio::join!(link, waits.dialled());
            assert!(dialled.is_none(), "{namespace}");
            if let Ok(link) = link {
                tokio::time::timeout(T, link.ended()).await.unwrap();
            }
            assert!(server.faces.prefixes().is_empty(), "{namespace}");
        }
    }

    /// Nobody waits any more when the code is proved, or whoever was told doesn't go on: the link
    /// ends, and its route.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_link_that_nobody_goes_on_with_ends() {
        let cancel = CancellationToken::new();
        let (server, desk) = (
            party(50, true, false, &cancel),
            party(51, false, false, &cancel),
        );
        for gone_before in [true, false] {
            let mut waits = server.links.wait_as_hub(secret(10), T);
            if gone_before {
                waits.taken.close();
            }
            let link = desk.links.dial_hub(dial(&server, secret(10)), T, |_| ());
            match link.await {
                Ok(link) => {
                    if !gone_before {
                        drop(waits.dialled().await.expect("it was told"));
                    }
                    tokio::time::timeout(T, link.ended()).await.unwrap();
                }
                // The server may close before the dial is done.
                Err(e) => assert!(gone_before && e.code == code::LINK_CLOSED_BY_PEER, "{e:?}"),
            }
            let gone = || server.faces.prefixes().is_empty();
            until("the route is gone", gone).await;
        }
    }

    /// hs10: forty strangers from forty addresses dial at once and again, some with a wrong
    /// proof and some who say nothing and keep the server waiting; she gets in all the same.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn forty_strangers_keep_nobody_out() {
        let cancel = CancellationToken::new();
        let (server, desk) = (
            party(43, true, false, &cancel),
            party(44, false, false, &cancel),
        );
        let mut waits = server.links.wait_as_hub(secret(7), Duration::from_secs(60));
        let to = server.addr.unwrap();
        let tried = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let mut strangers = tokio::task::JoinSet::new();
        for i in 1..=40u8 {
            let tried = Arc::clone(&tried);
            strangers.spawn(async move {
                let at = SocketAddr::from(([127, 0, 1, i], 0));
                let transport = LinkTransportConfig::default();
                let from = LinkEndpoint::bind(at, Arc::new(key(100 + i)), &transport, false);
                let from = from.unwrap();
                loop {
                    let Ok(mut hs) = from.connect(to, None).await else {
                        tokio::time::sleep(Duration::from_millis(20)).await;
                        continue;
                    };
                    tried.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    if i % 4 == 0 {
                        tokio::time::sleep(T).await;
                        continue;
                    }
                    let wrong = proof_for(&hs, &secret(9)).unwrap().made_by(HubSide::Dials);
                    let hello = LinkHello {
                        hub_proof: Some(Bytes::copy_from_slice(&wrong)),
                        ..LinkHello::default()
                    };
                    let _ = hs.exchange_hello(&hello, T).await;
                    assert!(hs.hear(T).await.is_err());
                }
            });
        }
        let many = || tried.load(std::sync::atomic::Ordering::Relaxed) >= 80;
        until("the strangers are at it", many).await;
        let link = desk.links.dial_hub(dial(&server, secret(7)), T, |_| ());
        let (link, dialled) = tokio::join!(link, waits.dialled());
        link.unwrap_or_else(|e| panic!("{e:?}"));
        assert_eq!(dialled.unwrap().key, desk.key);
        strangers.abort_all();
    }

    /// Strangers behind her own address were refused so often that the server takes nobody from
    /// there for a minute. She is told so at once, not that it can't be reached, and gets in
    /// though her dial was to give up long before.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn who_is_held_off_is_told_so_and_gets_in_after_the_minute() {
        let cancel = CancellationToken::new();
        let (server, desk) = (
            party(45, true, false, &cancel),
            party(46, false, false, &cancel),
        );
        let mut waits = server.links.wait_as_hub(secret(8), Duration::from_secs(90));
        for _ in 0..8 {
            stranger(&server, 47, |_| None).await;
        }
        let (told, said) = (Instant::now(), std::sync::Mutex::new(Vec::new()));
        let held_off = |for_: Duration| said.lock().unwrap().push((told.elapsed(), for_));
        let within = Duration::from_secs(5);
        let link = desk
            .links
            .dial_hub(dial(&server, secret(8)), within, held_off);
        let (link, dialled) = tokio::join!(link, waits.dialled());
        link.unwrap_or_else(|e| panic!("{e:?}"));
        assert!(dialled.is_some());
        let said = said.into_inner().unwrap();
        assert!(matches!(said[..], [(at, _)] if at < within), "{said:?}");
    }
}
