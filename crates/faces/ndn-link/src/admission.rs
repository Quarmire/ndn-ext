//! Who a peer is, whether its link is admitted, and what the link carries.
//!
//! A peer is identified by its link key's certificate chain and by each
//! [`Membership`] its hello carries (a namespace it is a member of with
//! another key, bound to this connection): every one it proves is an
//! [`Identity`], and the link is admitted by any the local policy accepts.

use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use ndn_cert::onboarding::{rdr_metadata_name, rdr_prefix};
use ndn_cert::roles::{Role, parse_device_identity, parse_device_key};
use ndn_face_quic::{
    Admission, Carries, ChannelBinding, ChannelPolicy, CloseReason, KeyFingerprint, LinkHello,
    LinkKey, LinkScope, LinkVerdict, MEMBERSHIPS_MAX, Membership, Narrowing, PeerKey,
    RatedInterests, bounded_text, clean_text,
};
use ndn_mgmt_wire::{LinkDetail, link_code as code};
use ndn_packet::{Data, Name};
use ndn_security::cert_cache::resolves_to;
use ndn_security::cert_name::key_name_of;
use ndn_security::safe_data::TrustPath;
use ndn_security::self_certifying::{key_digest, self_certifying_digest};
use ndn_security::{
    CertCache, Certificate, Keyring, SignedTrustContext, ValidationResult, Validator,
};

use crate::departures::{Departures, departing};
use crate::grants::{Grant, GrantOutcome, Grants, is_data_ask};
use crate::host::{LinkTrust, OwnMembership};
use crate::introduce::Introductions;
use crate::line_proof::{Lines, Side};
use crate::peer::{PeerId, Peers};
use crate::policy::{
    DATA_ASKS, ENROLLMENT_ANSWERS, ENROLLMENT_INTERESTS, MAX_CHAIN, NEWS_INTERESTS,
};
use crate::rights::Who;
use crate::serving::{Limits, QuotaSlot, QuotaState, ServePolicy, Serving};

/// Who the peer is, from its certificate validated in a held namespace —
/// or, for a namespace this device does not hold, offline against the
/// self-signed root certificate its hello carries.
#[derive(Clone, Debug)]
pub(crate) struct Identity {
    pub(crate) namespace: Name,
    /// The held trust context's version; 0 for a namespace not held.
    pub(crate) version: u64,
    pub(crate) device: Name,
    pub(crate) role: Role,
    /// The certificate and its issuers, for revocation checks.
    pub(crate) certificates: Vec<Name>,
    /// `Some(root key fingerprint)`: a device of a namespace this device
    /// does not hold, checked offline against that root.
    pub(crate) served: Option<KeyFingerprint>,
    /// The certificate of the chain (the leaf or an issuer) that lapses first and
    /// when (its NotAfter), `None` when none has one: the identity holds only
    /// while all of them are valid, so a live link ends at that time
    /// ([`Identity::lapse`]).
    pub(crate) lapses: Option<(Name, SystemTime)>,
}

/// What to do about a lapsed certificate, for the words a link closed for it carries.
pub(crate) const RENEW: &str = "renew the certificate (its CA renews a current one; a device \
                                that was offline across its NotAfter enrolls again) and link again";

impl Identity {
    /// Why this identity's certificate chain no longer holds at `now`, when a
    /// certificate of it lapsed (the clock is past its NotAfter): the sentence a
    /// link closed for it carries ([`RENEW`] says what to do).
    pub(crate) fn lapse(&self, now: SystemTime) -> Option<String> {
        let (certificate, at) = self.lapses.as_ref()?;
        (now > *at).then(|| {
            format!(
                "{certificate} lapsed at {} (its NotAfter), so {} no longer has a valid certificate",
                crate::grants::utc(*at),
                self.device
            )
        })
    }
}

/// Of `chain`, the issuers a certificate was verified through (`path`): a hello may
/// carry any certificate beside them, an issuer's lapsed one too.
fn verified_issuers(chain: &[Certificate], path: &TrustPath) -> Vec<Certificate> {
    let TrustPath::CertChain(signers) = path else {
        return Vec::new();
    };
    chain
        .iter()
        .filter(|c| c.is_valid_now() && signers.iter().any(|s| resolves_to(s, &c.name)))
        .cloned()
        .collect()
}

/// The certificate of `leaf` and the `chain` it was validated through that lapses
/// first, with its NotAfter; `None` when none of them has one.
fn first_lapse(leaf: &Certificate, chain: &[Certificate]) -> Option<(Name, SystemTime)> {
    std::iter::once(leaf)
        .chain(chain)
        .filter(|c| c.valid_until != u64::MAX)
        .min_by_key(|c| c.valid_until)
        .map(|c| {
            (
                (*c.name).clone(),
                UNIX_EPOCH + Duration::from_nanos(c.valid_until),
            )
        })
}

/// The first of `certificates` that `ctx` revokes.
fn first_revoked<'a>(certificates: &'a [Name], ctx: &SignedTrustContext) -> Option<&'a Name> {
    certificates.iter().find(|c| ctx.is_revoked(c))
}

impl Identity {
    /// Whether a link admitted by this identity routes `prefix` for it: its device, its namespace or that one's sync
    /// group. A link has one identity of a namespace, so all three go with it.
    pub(crate) fn routes(&self, prefix: &Name) -> bool {
        *prefix == self.device
            || *prefix == self.namespace
            || *prefix == ndn_security::sync_group(&self.namespace)
    }

    /// Why this identity is none under `ctx`: it revokes the certificate, or an issuer of it.
    pub(crate) fn revoked_by(&self, ctx: &SignedTrustContext) -> Option<String> {
        if !self.device.has_prefix(ctx.namespace()) {
            return None;
        }
        first_revoked(&self.certificates, ctx).map(|revoked| {
            format!(
                "{revoked} is revoked in {} (trust context v{})",
                ctx.namespace(),
                ctx.version()
            )
        })
    }
}

/// What one certificate chain a peer sent establishes.
pub(crate) enum Identified {
    /// A device of a namespace this device holds, or of one whose root
    /// certificate the chain carries.
    Device(Identity),
    /// Nothing this device can use. A peer's expected key may still admit
    /// it.
    Unknown(Unidentified),
}

/// What a peer's hello establishes: every identity it proves (its link
/// key's certificate first, then its memberships), and why its link key's
/// certificate identifies nobody when it does not.
pub(crate) struct Proven {
    pub(crate) identities: Vec<Identity>,
    pub(crate) why: Unidentified,
    /// The CA endpoints whose key a membership of the hello proved.
    pub(crate) ca: Vec<CaHolding>,
}

/// A CA endpoint `<ns>/CA` of a held namespace whose key the peer proved it
/// holds (ndn-link.md §10 "CA routes"): a membership whose certificate is
/// that endpoint's (`<endpoint>/KEY/…`), bound to this connection by its
/// key, currently valid, chaining to the held context's anchor and not
/// revoked by it, nor any issuer of it. The route lasts while that holds:
/// it ends at the first lapse of the chain, and when an adopted version no
/// longer names the endpoint or revokes a certificate of the chain.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct CaHolding {
    /// The endpoint, as the held context names it.
    pub(crate) endpoint: Name,
    /// The CA certificate's name, then its issuers' (a revocation of any
    /// ends the route).
    pub(crate) certificates: Vec<Name>,
    /// The certificate of the chain that lapses first, and its NotAfter:
    /// the route ends then.
    pub(crate) lapses: Option<(Name, SystemTime)>,
    /// For a served (unheld) namespace on an Open/Listed relay, the root key fingerprint this CA
    /// chained to; must match the admitted served identity's `served` root.
    pub(crate) served_root: Option<KeyFingerprint>,
}

impl CaHolding {
    /// Why this holding no longer routes its endpoint at `now`, when a
    /// certificate of its chain lapsed.
    pub(crate) fn lapse(&self, now: SystemTime) -> Option<String> {
        let (certificate, at) = self.lapses.as_ref()?;
        (now > *at).then(|| {
            format!(
                "the CA certificate chain's {certificate} lapsed at {} (its NotAfter), so the \
                 link routes {} no longer; the CA's device links again with a renewed CA \
                 certificate to be routed it",
                crate::grants::utc(*at),
                self.endpoint
            )
        })
    }

    /// Why this holding no longer routes its endpoint under `ctx`, newly
    /// adopted for the endpoint's namespace: it names the endpoint no
    /// longer, or revokes a certificate of the chain.
    pub(crate) fn ended_by(&self, ctx: &SignedTrustContext) -> Option<String> {
        if self.served_root.is_some() && ctx.namespace().is_empty() {
            return None;
        }
        if !self.endpoint.has_prefix(ctx.namespace()) {
            return None;
        }
        if !ctx.ca_endpoints().contains(&self.endpoint) {
            return Some(format!(
                "{} (trust context v{}) names {} as a CA endpoint no longer, so the link routes \
                 it no longer",
                ctx.namespace(),
                ctx.version(),
                self.endpoint
            ));
        }
        first_revoked(&self.certificates, ctx).map(|revoked| {
            format!(
                "the CA certificate {revoked} is revoked in {} (trust context v{}), so the \
                 link routes {} no longer",
                ctx.namespace(),
                ctx.version(),
                self.endpoint
            )
        })
    }
}

/// Why a peer's certificate identifies nobody.
#[derive(Debug)]
pub(crate) enum Unidentified {
    /// Its hello carries no certificate.
    NoCertificate,
    /// One this device cannot validate (why).
    Unusable(LinkDetail),
}

impl Unidentified {
    /// Whether the peer may be a device of a version of the trust context that
    /// isn't held here.
    fn may_be_news(&self) -> bool {
        match self {
            Self::NoCertificate => true,
            Self::Unusable(why) => {
                why.is(code::CERTIFICATE_INVALID) || why.is(code::CERTIFICATE_CHAIN_UNKNOWN)
            }
        }
    }

    pub(crate) fn detail(&self) -> LinkDetail {
        match self {
            Self::NoCertificate => LinkDetail::new(code::NO_CERTIFICATE, "it sent no certificate"),
            Self::Unusable(why) => why.clone(),
        }
    }
}

/// Why a link is refused: the close reason the other device gets, and what
/// this device says (its sentence is the close text).
#[derive(Clone, Debug)]
pub(crate) struct Refusal {
    pub(crate) reason: CloseReason,
    pub(crate) detail: LinkDetail,
}

impl Refusal {
    pub(crate) fn new(reason: CloseReason, detail: LinkDetail) -> Self {
        Self { reason, detail }
    }
}

/// Why a link is an enrollment link, on this side.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Enrollment {
    /// This relay admitted a device it does not know, for its enrollment in
    /// these namespaces. A device with no certificate may also be the
    /// joiner of an open offer (a first contact's hello is empty), so while
    /// an offer is open the link carries the introduction's surface too.
    Relay(Vec<Name>, Option<crate::introduce::Surface>),
    /// An open/listed community relay admitted an unauthenticated joiner for
    /// strictly scoped enrollment/hint/recovery traffic toward a single
    /// namespace that currently has a live served device linked on this relay.
    OpenRelay(Name),
    /// This device, holding no certificate in the namespace, dialled a relay
    /// of it that it cannot confirm yet.
    Device(Name),
    /// This device admitted a device it does not know on an introduction
    /// link, while an offer is open: it carries only the Interests the
    /// introductions' surface carries (the one exchange of an open offer)
    /// and their answers.
    Introduction(crate::introduce::Surface),
    /// This device admitted a device it let go of a folder on a departure
    /// link (§8.8): it carries only the members records that leave the
    /// person out and the names that validate them, Interests toward this
    /// device and answers toward the peer. Holds the marks the person was
    /// told of.
    Departure(Vec<crate::departures::Departure>),
    /// The peer shows a certificate of a device of this held namespace that
    /// doesn't hold in the version held here, and that nothing here says is
    /// revoked itself: one of the two may lack a newer version (after a
    /// recovery every device's certificate is of a revoked authority, and
    /// the recovered device's of one the others don't know). The link
    /// carries the namespace's trust context, both ways, and nothing else.
    /// It admits nobody: whoever has the old authority's key can show such a
    /// certificate for any device, so it neither enrolls nor renews. The peer
    /// may as well be the joiner of an open offer, whose first contact shows
    /// nothing though its key is known here: while one is open, a link it
    /// dialled carries the introduction's surface too.
    News(Name, Option<crate::introduce::Surface>),
}

pub(crate) struct Admitted {
    pub(crate) fingerprint: KeyFingerprint,
    /// Every identity the peer proved that this device's policy accepts,
    /// the one that decides the link (the device a peer entry expects, else
    /// one of this device's own namespaces) first. Empty for a peer
    /// admitted by its expected key alone, or on an enrollment link.
    pub(crate) identities: Vec<Identity>,
    /// The devices the peer proved to be in namespaces held here, whether or not they admitted it: what the host's word
    /// on a device ([`Links::turned_off`](crate::Links)) is looked up by.
    pub(crate) proved: Vec<Name>,
    pub(crate) peer: Option<PeerId>,
    pub(crate) enrollment: Option<Enrollment>,
    /// The link's place among the serving quotas, when the identity that
    /// decides it is served for a namespace other than this device's own
    /// (its limits bound the link): kept as long as the link.
    pub(crate) quota: Option<QuotaSlot>,
    /// The places of the other identities served for other namespaces:
    /// they hold their namespace's name and count against its quotas.
    pub(crate) quotas: Vec<QuotaSlot>,
    /// The grant that admitted the link, when no policy did (it closes
    /// when the grant ends).
    pub(crate) grant: Option<Grant>,
    /// The namespaces the peer's hello says it follows (`LinkHello::follows`,
    /// at most [`FOLLOWED_GROUPS_MAX`](ndn_security::FOLLOWED_GROUPS_MAX)): what it tells a
    /// relay it uses, so that the relay routes their sync groups over the
    /// link ([`routes_for`](crate::routes)). Only a claim: it buys that route
    /// on a full link and nothing else.
    pub(crate) follows: Vec<Name>,
    /// The CA endpoints of held namespaces whose key the peer proved it
    /// holds on this link ([`CaHolding`]): routed toward it on a full link
    /// of an identified device of that namespace, and on no other link.
    pub(crate) ca: Vec<CaHolding>,
    /// What closes the link from its own scope once the reason it was admitted for is gone
    /// (an enrollment link at this device's CA, §8.1): bound to the link once it is up.
    pub(crate) end: Arc<LinkEnd>,
    /// A link for a trust context's news whose peer said nothing of itself but that it knows that
    /// context: it reads the versions there are, and nothing is taken from it.
    pub(crate) reads_only: bool,
}

impl Admitted {
    /// A link for `ns`'s trust context alone ([`Enrollment::News`]).
    fn for_news(
        fingerprint: KeyFingerprint,
        peer: Option<PeerId>,
        ns: Name,
        introductions: Option<crate::introduce::Surface>,
    ) -> Self {
        Self::enrolling(fingerprint, peer, Enrollment::News(ns, introductions))
    }

    /// A link that is `of` this kind and no more, whoever the peer is.
    pub(crate) fn enrolling(
        fingerprint: KeyFingerprint,
        peer: Option<PeerId>,
        of: Enrollment,
    ) -> Self {
        Self {
            fingerprint,
            identities: Vec::new(),
            proved: Vec::new(),
            peer,
            enrollment: Some(of),
            quota: None,
            quotas: Vec::new(),
            grant: None,
            follows: Vec::new(),
            ca: Vec::new(),
            end: Arc::default(),
            reads_only: false,
        }
    }
}

/// Closes a link from inside its scope: the scope finds, at a packet, that what admitted the
/// link no longer holds, drops the packet and ends the link
/// ([`end`](Self::end)). The link's handle is bound once the link is up
/// ([`bind`](Self::bind)); an end found before that closes it at once when bound.
#[derive(Default)]
pub(crate) struct LinkEnd {
    handle: std::sync::OnceLock<ndn_face_quic::LinkHandle>,
    ended: std::sync::atomic::AtomicBool,
    why: std::sync::OnceLock<String>,
}

impl LinkEnd {
    /// The link is up: its handle closes it at [`end`](Self::end), or now if it has ended.
    pub(crate) fn bind(&self, handle: ndn_face_quic::LinkHandle) {
        let _ = self.handle.set(handle);
        if self.is_ended() {
            self.close();
        }
    }

    /// Ends the link, telling the peer `why` (once; later ends add nothing).
    pub(crate) fn end(&self, why: impl FnOnce() -> String) {
        if !self.ended.swap(true, std::sync::atomic::Ordering::SeqCst) {
            let _ = self.why.set(why());
            self.close();
        }
    }

    pub(crate) fn is_ended(&self) -> bool {
        self.ended.load(std::sync::atomic::Ordering::SeqCst)
    }

    fn close(&self) {
        if let (Some(handle), Some(why)) = (self.handle.get(), self.why.get()) {
            handle.close(CloseReason::NotServed, why);
        }
    }
}

impl Admitted {
    /// The identity that decides the link, if any.
    pub(crate) fn identity(&self) -> Option<&Identity> {
        self.identities.first()
    }

    pub(crate) fn describe(&self) -> String {
        if self.identities.is_empty() {
            return format!("key {}", self.fingerprint);
        }
        let devices: Vec<String> = self
            .identities
            .iter()
            .map(|id| id.device.to_string())
            .collect();
        format!("{} (key {})", devices.join(", "), self.fingerprint)
    }
}

/// What a peer showed of itself on one connection, and which side of it the peer is.
struct Shown<'a> {
    key: &'a PeerKey,
    hello: &'a LinkHello,
    channel: &'a ChannelBinding,
    by: Side,
}

/// This device's trust data as it was at an earlier version of a trust context.
struct Then(Arc<Keyring>);

impl LinkTrust for Then {
    fn keyring(&self) -> &Arc<Keyring> {
        &self.0
    }
    fn own_chain(&self) -> Vec<Bytes> {
        Vec::new()
    }
    fn known_certificate(&self, _: &Name) -> Option<Certificate> {
        None
    }
    fn known_certificate_of_key(&self, _: &KeyFingerprint) -> Option<Certificate> {
        None
    }
}

/// The admission rules over the host's trust data and peers.
pub(crate) struct Judge<'a> {
    pub(crate) trust: &'a dyn LinkTrust,
    pub(crate) peers: &'a Peers,
    /// The peers a code's dial added whose link was made again because this
    /// device came to hold their namespace: a party that answers such a dial
    /// must show a certificate of that namespace.
    pub(crate) relinked: &'a parking_lot::Mutex<std::collections::HashSet<PeerId>>,
    /// The peers this device's own dials added, a code's and the link
    /// memory's: what tells them from the entries of the host.
    pub(crate) introduced:
        &'a parking_lot::Mutex<std::collections::HashMap<PeerId, Vec<std::net::SocketAddr>>>,
    /// The first contacts this device dialled ([`Links::dial_first`](crate::Links::dial_first)),
    /// each with whether it reached a relay of a namespace this device follows:
    /// such a link carries that namespace's public key material beside its
    /// routes, and a party that shows no device of it is not admitted again.
    pub(crate) first_contacts: &'a parking_lot::Mutex<
        std::collections::HashMap<PeerId, crate::introduce::FirstContactState>,
    >,
    pub(crate) serve: &'a ServePolicy,
    pub(crate) quotas: &'a QuotaState,
    pub(crate) grants: &'a Grants,
    pub(crate) departures: &'a Departures,
    /// What this device's introductions serve: the names a grant link may
    /// carry besides the person's own ([`Introductions::grant_carries`]).
    /// `None`: this device has no data layer to name a folder's collections.
    pub(crate) introductions: Option<Arc<dyn Introductions>>,
    /// The pairing codes this device's CAs have open
    /// ([`Links::set_pairing_codes`](crate::Links::set_pairing_codes)): a CA
    /// device whose role may not relay admits enrollment links of a
    /// namespace only while one of its codes is open.
    pub(crate) pairing_codes: Option<Arc<dyn crate::introduce::PairingCodes>>,
    /// The space groups the host says this device follows
    /// ([`Links::set_followed_groups`](crate::Links::set_followed_groups)),
    /// what a relay it uses is told.
    pub(crate) followed_groups: &'a parking_lot::Mutex<Vec<Name>>,
    /// The devices this one linked with before.
    pub(crate) memory: Option<&'a crate::memory::Memory>,
    /// The name of the key this device links with, whether or not a certificate
    /// of it holds.
    pub(crate) own_key: Option<Name>,
    /// The trust contexts' versions kept here, as proofs are made of them.
    pub(crate) lines: &'a Lines,
    /// Where what is judged came from; unspecified where that isn't known (a punch).
    pub(crate) from: std::net::IpAddr,
    /// [`NEWS_NEED_PROOF`](crate::policy::NEWS_NEED_PROOF).
    pub(crate) news_need_proof: bool,
}

impl Judge<'_> {
    fn keyring(&self) -> &Arc<Keyring> {
        self.trust.keyring()
    }

    /// This device's certificates: the one of the key it links with now
    /// (if it has one) first, then the one of each membership with another
    /// key ([`LinkTrust::own_memberships`]), with that membership.
    pub(crate) fn own_certificates(&self) -> Vec<(Certificate, Option<OwnMembership>)> {
        let mut out: Vec<(Certificate, Option<OwnMembership>)> = Vec::new();
        if let Some(cert) = self.trust.own_chain().first().and_then(decode_certificate) {
            out.push((cert, None));
        }
        for m in self.trust.own_memberships() {
            let Some(cert) = m.chain.first().and_then(decode_certificate) else {
                continue;
            };
            if out
                .iter()
                .any(|(c, _)| c.name == cert.name || c.public_key == cert.public_key)
            {
                continue;
            }
            out.push((cert, Some(m)));
        }
        out
    }

    /// This device's role in `namespace`, from the certificate it holds
    /// there (its link key's or a membership's); `None` when it holds none.
    pub(crate) fn own_role_in(&self, namespace: &Name) -> Option<Role> {
        self.own_certificates()
            .iter()
            .find_map(|(cert, _)| parse_device_key(namespace, &cert.name).map(|d| d.role))
    }

    /// The person of `device`, if it is an admin's or member's device of a
    /// namespace held here.
    pub(crate) fn person_of(&self, device: &Name) -> Option<Name> {
        let ctx = self.keyring().held_for(device)?;
        let role = parse_device_identity(ctx.namespace(), device)?.role;
        matches!(role, Role::Admin | Role::Member).then(|| ctx.namespace().clone())
    }

    /// This device's names (`/<ns>/<role>/<device>`), one per certificate
    /// it holds, the link key's first.
    pub(crate) fn own_devices(&self) -> Vec<Name> {
        self.own_certificates()
            .iter()
            .filter_map(|(cert, _)| device_of(&cert.name))
            .collect()
    }

    /// The namespace of `device` (`/<ns>/<role>/<device>`): the held one it
    /// is in, else its name without the role and device.
    pub(crate) fn namespace_of(&self, device: &Name) -> Name {
        let ctx = self.keyring().context_for(device);
        if !ctx.namespace().is_empty() {
            return ctx.namespace().clone();
        }
        Name::from_components(
            device.components()[..device.len().saturating_sub(2)]
                .iter()
                .cloned(),
        )
    }

    /// The namespaces this relay admits the enrollment link of key `peer` for: held ones
    /// whose link policy allows them and whose trust context names a CA
    /// endpoint, where this device holds a certificate of a role the policy
    /// lets relay, or runs the namespace's CA and a pairing code of it is open
    /// or `peer` has a request from a code pending there ([`ca_admits`]):
    /// that enrollment then ends at its CA ([`Self::relays_enrollment`]).
    /// `Err`: why none, for the refusal
    /// ([`NO_ENROLLMENT_LINK`](code::NO_ENROLLMENT_LINK), one cause per
    /// namespace).
    fn enrollment_namespaces(
        &self,
        peer: &KeyFingerprint,
        may_ask: bool,
    ) -> Result<Vec<Name>, LinkDetail> {
        let mut namespaces = Vec::new();
        let mut why_not = Vec::new();
        let runs_ca: Vec<Name> = self
            .trust
            .own_ca_keys()
            .into_iter()
            .map(|m| m.namespace)
            .collect();
        for ctx in self.keyring().contexts() {
            let ns = ctx.namespace();
            if ns.is_empty() {
                continue;
            }
            let policy = ctx.link_policy();
            if !policy.enrollment_links {
                why_not.push(
                    LinkDetail::new(
                        code::ENROLLMENT_LINKS_OFF,
                        format!("{ns}'s link policy turns enrollment links off"),
                    )
                    .with("namespace", ns),
                );
                continue;
            }
            if ctx.ca_endpoints().is_empty() {
                why_not.push(
                    LinkDetail::new(
                        code::ENROLLMENT_NO_CA,
                        format!("{ns}'s trust context names no CA to enroll at"),
                    )
                    .with("namespace", ns),
                );
                continue;
            }
            match self.own_role_in(ns) {
                Some(role) if policy.allows_relay(role.as_str()) => namespaces.push(ns.clone()),
                _ if runs_ca.contains(ns)
                    && self
                        .pairing_codes
                        .as_deref()
                        .is_some_and(|codes| ca_admits(codes, ns, peer, may_ask)) =>
                {
                    namespaces.push(ns.clone())
                }
                _ if runs_ca.contains(ns) => why_not.push(
                    LinkDetail::new(code::ENROLLMENT_CA_NO_OPEN_CODE, no_open_code_text(ns))
                        .with("namespace", ns),
                ),
                Some(role) => why_not.push(
                    LinkDetail::new(
                        code::ENROLLMENT_ROLE_MAY_NOT_RELAY,
                        format!("{ns}'s link policy does not let {role} devices (this one) relay"),
                    )
                    .with("namespace", ns)
                    .with("role", role),
                ),
                None => why_not.push(
                    LinkDetail::new(
                        code::ENROLLMENT_NO_CERTIFICATE,
                        format!("this device holds no certificate in {ns}"),
                    )
                    .with("namespace", ns),
                ),
            }
        }
        if !namespaces.is_empty() {
            return Ok(namespaces);
        }
        if why_not.is_empty() {
            why_not.push(LinkDetail::new(
                code::ENROLLMENT_NO_NAMESPACE,
                "it holds no namespace",
            ));
        }
        let text = format!(
            "It admits no enrollment link either: {}.",
            why_not
                .iter()
                .map(|d| d.text.as_str())
                .collect::<Vec<_>>()
                .join("; ")
        );
        let mut detail = LinkDetail::new(code::NO_ENROLLMENT_LINK, text);
        detail.causes = why_not;
        Err(detail)
    }

    /// Whether this device relays enrollments in `ns` (it holds a
    /// certificate there of a role the held context's link policy lets
    /// relay); else an enrollment link of `ns` it admitted ends at its CA.
    fn relays_enrollment(&self, ns: &Name) -> bool {
        let ctx = self
            .keyring()
            .contexts()
            .into_iter()
            .find(|c| c.namespace() == ns);
        match (ctx, self.own_role_in(ns)) {
            (Some(ctx), Some(role)) => ctx.link_policy().allows_relay(role.as_str()),
            _ => false,
        }
    }

    /// Whether an enrollment link in `namespaces` is given to `peer` for nothing but that a
    /// recovery made here lets devices ask again: this device relays none of them, and has
    /// neither a code open nor a request of that key.
    pub(crate) fn only_asks_again(&self, namespaces: &[Name], peer: &KeyFingerprint) -> bool {
        self.pairing_codes.as_deref().is_some_and(|codes| {
            namespaces.iter().all(|ns| {
                !self.relays_enrollment(ns)
                    && !codes.code_open_for(ns)
                    && codes.code_requests_for(ns, peer).is_empty()
            })
        })
    }

    /// The introduction surface of this device while an offer is open
    /// ([`Introductions::open`]): what a link carries besides its own errand
    /// when a joiner may be the one at the other end.
    fn open_introductions(&self) -> Option<crate::introduce::Surface> {
        self.introductions
            .clone()
            .filter(|surface| surface.open())
            .map(crate::introduce::Surface)
    }

    /// What `hello` (from the link key `key`, on the connection or punch
    /// whose binding value is `channel`) establishes: the identity of its
    /// link key's certificate and of each membership it proves.
    ///
    /// A malformed certificate, a link key certificate for another key or a
    /// membership not bound to this link refuse the link. A revoked
    /// certificate (or known revoked key), or a collision with a held name,
    /// only refuses it when no other identity is proved.
    pub(crate) async fn identify(
        &self,
        key: &PeerKey,
        hello: &LinkHello,
        channel: &ChannelBinding,
    ) -> Result<Proven, Refusal> {
        let mut identities: Vec<Identity> = Vec::new();
        let mut held_back: Option<Refusal> = None;
        let mut why = Unidentified::NoCertificate;
        // A key revoked in a namespace is no device of it, by whichever
        // certificate; what it is in another namespace is judged there.
        let revoked = self.known_revoked(&key.fingerprint());
        let elsewhere = |leaf: &Bytes| {
            revoked.is_empty()
                || decode_with_data(leaf).is_ok_and(|(_, leaf)| {
                    let ctx = self.keyring().context_for(&leaf.name);
                    revoked
                        .iter()
                        .all(|(_, in_)| in_.namespace() != ctx.namespace())
                })
        };
        if !revoked.is_empty() {
            held_back = self.revoked_key(&key.fingerprint());
        }
        if let Some((leaf_wire, issuers)) = hello.certificates.split_first()
            && elsewhere(leaf_wire)
        {
            let (leaf_data, leaf) = decode_with_data(leaf_wire).map_err(|e| {
                Refusal::new(
                    CloseReason::Protocol,
                    LinkDetail::new(
                        code::CERTIFICATE_UNDECODABLE,
                        format!("the certificate in your link hello does not decode: {e}"),
                    )
                    .with("error", &e),
                )
            })?;
            if leaf.public_key != key.ndn_public_key() {
                return Err(Refusal::new(
                    CloseReason::CertificateForAnotherKey,
                    LinkDetail::new(
                        code::CERTIFICATE_FOR_ANOTHER_KEY,
                        format!(
                            "the certificate {} you sent is for another key than the one your link \
                             handshake proved ({}); a device links with the key its certificate certifies",
                            leaf.name,
                            key.fingerprint()
                        ),
                    )
                    .with("certificate", &leaf.name)
                    .with("key", key.fingerprint()),
                ));
            }
            match self.identify_chain(&leaf_data, &leaf, issuers).await {
                Ok(Identified::Device(id)) => identities.push(id),
                Ok(Identified::Unknown(w)) => why = w,
                Err(refusal) if refusal.reason == CloseReason::Protocol => return Err(refusal),
                Err(refusal) => {
                    held_back.get_or_insert(refusal);
                }
            }
        }
        let link_key = key.fingerprint();
        let mut ca: Vec<CaHolding> = Vec::new();
        for membership in hello.memberships.iter().take(MEMBERSHIPS_MAX) {
            let (leaf_wire, issuers) = membership
                .certificates
                .split_first()
                .expect("a decoded membership carries a certificate");
            let (leaf_data, leaf) = decode_with_data(leaf_wire).map_err(|e| {
                Refusal::new(
                    CloseReason::Protocol,
                    LinkDetail::new(
                        code::MEMBERSHIP_UNDECODABLE,
                        format!("a membership certificate in your link hello does not decode: {e}"),
                    )
                    .with("error", &e),
                )
            })?;
            membership.verify(&leaf.public_key, &link_key, channel).await.map_err(|e| {
                Refusal::new(
                    CloseReason::MembershipNotBound,
                    LinkDetail::new(
                        code::MEMBERSHIP_NOT_BOUND,
                        format!(
                            "your membership certificate {} is not shown by its key: {e}. A device shows a \
                             membership only with the key that certificate certifies, bound anew to each link",
                            leaf.name
                        ),
                    )
                    .with("certificate", &leaf.name)
                    .with("error", &e),
                )
            })?;
            if let Some(endpoint) = self.ca_endpoint_of(&leaf) {
                match self.prove_ca(&leaf_data, &leaf, issuers, endpoint).await {
                    Ok(holding)
                        if !ca
                            .iter()
                            .any(|c: &CaHolding| c.endpoint == holding.endpoint) =>
                    {
                        ca.push(holding)
                    }
                    Ok(_) => {}
                    Err(why) => tracing::debug!(
                        target: "face.quic",
                        key = %link_key,
                        "a CA certificate {} routes no CA endpoint here: {why}",
                        leaf.name
                    ),
                }
                continue;
            }
            match self.identify_chain(&leaf_data, &leaf, issuers).await {
                Ok(Identified::Device(id)) => {
                    if !identities.iter().any(|i| i.namespace == id.namespace) {
                        identities.push(id);
                    }
                }
                Ok(Identified::Unknown(w)) => {
                    tracing::debug!(
                        target: "face.quic",
                        key = %link_key,
                        "a membership identifies nobody here: {}",
                        w.detail().text
                    );
                    if matches!(why, Unidentified::NoCertificate) && hello.certificates.is_empty() {
                        why = w;
                    }
                }
                Err(refusal) if refusal.reason == CloseReason::Protocol => return Err(refusal),
                Err(refusal) => {
                    held_back.get_or_insert(refusal);
                }
            }
        }
        if identities.is_empty()
            && let Some(refusal) = held_back
        {
            return Err(refusal);
        }
        Ok(Proven {
            identities,
            why,
            ca,
        })
    }

    /// The CA endpoint of a held namespace whose key `leaf` certifies (its
    /// key name is `<endpoint>/KEY/<key-id>` for an endpoint the held
    /// context names), if it is one.
    fn ca_endpoint_of(&self, leaf: &Certificate) -> Option<Name> {
        let ctx = self.keyring().context_for(&leaf.name);
        let identity = key_identity(&leaf.key_name())?;
        if !ctx.namespace().is_empty() {
            return ctx
                .ca_endpoints()
                .iter()
                .find(|ca| **ca == identity)
                .cloned();
        }
        (!matches!(self.serve, ServePolicy::Own)
            && identity.len() >= 2
            && identity
                .components()
                .last()
                .is_some_and(|c| c.value.as_ref() == b"CA"))
        .then_some(identity)
    }

    /// Whether the CA certificate `leaf` of `endpoint` (its Data
    /// `leaf_data`, sent with `issuers`; its key proved by the membership's
    /// binding) proves the peer holds that endpoint's key: valid now,
    /// neither it nor an issuer revoked, chaining to the held context's
    /// anchor under its schema. Why not, when it does not.
    async fn prove_ca(
        &self,
        leaf_data: &Data,
        leaf: &Certificate,
        issuers: &[Bytes],
        endpoint: Name,
    ) -> Result<CaHolding, String> {
        let ctx = self.keyring().context_for(&leaf.name);
        let mut chain: Vec<Certificate> = Vec::new();
        for wire in issuers.iter().take(MAX_CHAIN) {
            chain.push(
                decode_with_data(wire)
                    .map_err(|e| format!("an issuer does not decode: {e}"))?
                    .1,
            );
        }
        if let Some(revoked) = std::iter::once(leaf)
            .chain(chain.iter())
            .find(|c| ctx.is_revoked(&c.name))
        {
            return Err(format!(
                "{} is revoked in {}",
                revoked.name,
                ctx.namespace()
            ));
        }
        if !leaf.is_valid_now() {
            return Err(format!("{} is not valid now", leaf.name));
        }
        let (verified, served_root) = if ctx.namespace().is_empty() {
            if matches!(self.serve, ServePolicy::Own) {
                return Err("its issuer chain is not known".into());
            }
            let root = chain
                .last()
                .filter(|c| is_self_signed(c))
                .ok_or_else(|| "its issuer chain has no self-signed root".to_owned())?;
            let ns = key_identity(&root.key_name())
                .filter(|ns| !ns.is_empty() && endpoint.has_prefix(ns))
                .ok_or_else(|| "its root does not match the CA namespace".to_owned())?;
            if let Ok(Some(digest)) = self_certifying_digest(&ns) {
                let ok = <[u8; 32]>::try_from(root.public_key.as_ref())
                    .is_ok_and(|key| key_digest(&key) == digest);
                if !ok {
                    return Err("its root does not match the self-certifying namespace".into());
                }
            }
            let fctx = namespace_context(&ns)
                .ok_or_else(|| "its root names no valid namespace".to_owned())?;
            if !fctx.add_anchor(root.clone()) {
                return Err("its root certificate is outside its validity period".into());
            }
            let keyring = Keyring::of_claim(Arc::new(fctx))
                .map_err(|e| format!("foreign CA keyring: {e}"))?;
            let cache = Arc::new(CertCache::new());
            for cert in &chain {
                cache.insert(cert.clone());
            }
            let validator = Validator::with_keyring(Arc::new(keyring), cache, None, MAX_CHAIN);
            match validator.validate_chain_cached(leaf_data).await.0 {
                ValidationResult::Valid(safe) if safe.is_authenticated() => (
                    verified_issuers(&chain, safe.trust_path()),
                    Some(KeyFingerprint::of_ndn_key(&root.public_key)),
                ),
                ValidationResult::Valid(_) => return Err("it is not authenticated".into()),
                ValidationResult::Invalid(e) => {
                    return Err(format!("it does not validate against its root: {e}"));
                }
                ValidationResult::Pending => {
                    return Err("its issuer chain is not complete".into());
                }
            }
        } else {
            match self.validate(leaf_data, &chain).await {
                ValidationResult::Valid(safe) if safe.is_authenticated() => {
                    (verified_issuers(&chain, safe.trust_path()), None)
                }
                ValidationResult::Valid(_) => return Err("it is not authenticated".into()),
                ValidationResult::Invalid(e) => return Err(format!("it does not validate: {e}")),
                ValidationResult::Pending => return Err("its issuer chain is not known".into()),
            }
        };
        let mut certificates = vec![(*leaf.name).clone()];
        certificates.extend(chain.iter().map(|c| (*c.name).clone()));
        Ok(CaHolding {
            endpoint,
            certificates,
            lapses: first_lapse(leaf, &verified),
            served_root,
        })
    }

    /// What the certificate `leaf` (its Data `leaf_data`), with the issuers
    /// `issuers` sent with it, establishes (§7.1 steps 4–11, or R1–R7 for a
    /// namespace this device does not hold). The key it certifies was
    /// proved already.
    async fn identify_chain(
        &self,
        leaf_data: &Data,
        leaf: &Certificate,
        issuers: &[Bytes],
    ) -> Result<Identified, Refusal> {
        let unusable = |why: LinkDetail| Ok(Identified::Unknown(Unidentified::Unusable(why)));
        let mut chain: Vec<Certificate> = Vec::new();
        for wire in issuers.iter().take(MAX_CHAIN) {
            match decode_with_data(wire) {
                Ok((_, cert)) => chain.push(cert),
                Err(e) => {
                    return Err(Refusal::new(
                        CloseReason::Protocol,
                        LinkDetail::new(
                            code::ISSUER_UNDECODABLE,
                            format!(
                                "an issuer certificate in your link hello does not decode: {e}"
                            ),
                        )
                        .with("error", &e),
                    ));
                }
            }
        }
        let ctx = self.keyring().context_for(&leaf.name);
        if ctx.namespace().is_empty() {
            return Ok(self.identify_foreign(leaf_data, leaf, &chain).await);
        }
        let ns = ctx.namespace().clone();
        let version = ctx.version();
        if ctx.is_revoked(&leaf.name) {
            return Err(Refusal::new(
                CloseReason::Revoked,
                LinkDetail::new(
                    code::KEY_REVOKED,
                    format!(
                        "your key {} is revoked in {ns} (trust context v{version})",
                        leaf.key_name()
                    ),
                )
                .with("key", leaf.key_name())
                .with("namespace", &ns)
                .with("version", version),
            ));
        }
        let Some(device) = parse_device_key(&ns, &leaf.name) else {
            return unusable(not_a_device_certificate(
                code::NOT_DEVICE_CERTIFICATE,
                &leaf.name,
                &ns,
                None,
            ));
        };
        if !leaf.is_valid_now() {
            return unusable(certificate_expired(&leaf.name));
        }
        if let Some(revoked) = chain.iter().find(|c| ctx.is_revoked(&c.name)) {
            return Err(Refusal::new(
                CloseReason::Revoked,
                LinkDetail::new(
                    code::ISSUER_REVOKED,
                    format!(
                        "your certificate's issuer {} is revoked in {ns} (trust context v{version})",
                        revoked.name
                    ),
                )
                .with("issuer", &revoked.name)
                .with("namespace", &ns)
                .with("version", version),
            ));
        }
        let mut verified = Vec::new();
        let why = match self.validate(leaf_data, &chain).await {
            ValidationResult::Valid(safe) if safe.is_authenticated() => {
                verified = verified_issuers(&chain, safe.trust_path());
                None
            }
            ValidationResult::Valid(_) => Some(certificate_unauthenticated(&leaf.name, &ns)),
            ValidationResult::Invalid(e) => Some(
                LinkDetail::new(
                    code::CERTIFICATE_INVALID,
                    format!(
                        "its certificate {} does not validate in {ns} v{version}: {e}",
                        leaf.name
                    ),
                )
                .with("certificate", &leaf.name)
                .with("namespace", &ns)
                .with("version", version)
                .with("error", &e),
            ),
            ValidationResult::Pending => Some(
                LinkDetail::new(
                    code::CERTIFICATE_CHAIN_UNKNOWN,
                    format!(
                        "its certificate {}'s issuer chain was not sent and is not known here",
                        leaf.name
                    ),
                )
                .with("certificate", &leaf.name),
            ),
        };
        if let Some(why) = why {
            // A namespace of another root under a held name: a relay
            // serving other namespaces says why it cannot.
            if !matches!(self.serve, ServePolicy::Own)
                && let Some(root) = chain
                    .last()
                    .filter(|c| is_self_signed(c) && !ctx.is_anchor(&c.name))
            {
                let root = KeyFingerprint::of_ndn_key(&root.public_key);
                return Err(Refusal::new(
                    CloseReason::NotServed,
                    LinkDetail::new(
                        code::ROOT_COLLIDES,
                        format!(
                            "your certificate {} chains to the root key {root}, and this relay holds {ns} \
                             with another root key: the names collide, and the relay cannot route both. \
                             Use a relay that does not hold {ns}",
                            leaf.name,
                        ),
                    )
                    .with("certificate", &leaf.name)
                    .with("root", root)
                    .with("namespace", &ns),
                ));
            }
            return unusable(why);
        }
        let mut certificates = vec![(*leaf.name).clone()];
        certificates.extend(chain.iter().map(|c| (*c.name).clone()));
        let device_name = ns
            .clone()
            .append(device.role.as_str())
            .append(device.device.as_str());
        Ok(Identified::Device(Identity {
            namespace: ns,
            version,
            device: device_name,
            role: device.role,
            certificates,
            served: None,
            lapses: first_lapse(leaf, &verified),
        }))
    }

    /// A device of a namespace this device does not hold: its certificate
    /// checked offline against the self-signed root certificate at the end
    /// of the chain its hello carries, under the rules of a namespace as
    /// `ndn-cert` makes them ([`namespace_context`]). Nothing can be
    /// revoked without the trust context.
    async fn identify_foreign(
        &self,
        leaf_data: &Data,
        leaf: &Certificate,
        chain: &[Certificate],
    ) -> Identified {
        let unusable = |why: LinkDetail| Identified::Unknown(Unidentified::Unusable(why));
        let Some(root) = chain.last().filter(|c| is_self_signed(c)) else {
            return unusable(
                LinkDetail::new(
                    code::FOREIGN_NO_ROOT,
                    format!(
                        "its certificate {} is not of a namespace this device holds, and its hello carries \
                         no self-signed root certificate to check it against",
                        leaf.name
                    ),
                )
                .with("certificate", &leaf.name),
            );
        };
        let Some(ns) = key_identity(&root.key_name()).filter(|ns| !ns.is_empty()) else {
            return unusable(
                LinkDetail::new(
                    code::FOREIGN_ROOT_NO_NAMESPACE,
                    format!("its root certificate {} names no namespace", root.name),
                )
                .with("root", &root.name),
            );
        };
        let Some(device) = parse_device_key(&ns, &leaf.name) else {
            return unusable(not_a_device_certificate(
                code::FOREIGN_NOT_DEVICE_CERTIFICATE,
                &leaf.name,
                &ns,
                Some(&root.name),
            ));
        };
        if !leaf.is_valid_now() {
            return unusable(certificate_expired(&leaf.name));
        }
        let Some(ctx) = namespace_context(&ns) else {
            return unusable(
                LinkDetail::new(
                    code::FOREIGN_ROOT_INVALID_NAMESPACE,
                    format!(
                        "its root certificate {} names no valid namespace",
                        root.name
                    ),
                )
                .with("root", &root.name),
            );
        };
        // A self-certifying namespace not held is known here only by its
        // name: the root its devices chain to must be the genesis root the
        // name hashes. A recovered or moved root is known only to a device
        // that holds the namespace (adopted by name, from its genesis).
        if let Ok(Some(digest)) = self_certifying_digest(&ns) {
            let genesis_root = <[u8; 32]>::try_from(root.public_key.as_ref())
                .is_ok_and(|key| key_digest(&key) == digest);
            if !genesis_root {
                return unusable(
                    LinkDetail::new(
                        code::FOREIGN_ROOT_INVALID_NAMESPACE,
                        format!(
                            "its root certificate {} is not the key its self-certifying \
                             namespace {ns} hashes: a device that does not hold {ns} knows its \
                             devices only by that genesis root; adopt {ns} by name to follow its \
                             current root",
                            root.name
                        ),
                    )
                    .with("root", &root.name)
                    .with("namespace", &ns),
                );
            }
        }
        if !ctx.add_anchor(root.clone()) {
            return unusable(
                LinkDetail::new(
                    code::FOREIGN_ROOT_EXPIRED,
                    format!(
                        "its root certificate {} is outside its validity period",
                        root.name
                    ),
                )
                .with("root", &root.name),
            );
        }
        let keyring =
            Keyring::of_claim(Arc::new(ctx)).expect("a namespace context names a valid namespace");
        let cache = Arc::new(CertCache::new());
        for cert in chain {
            cache.insert(cert.clone());
        }
        let validator = Validator::with_keyring(Arc::new(keyring), cache, None, MAX_CHAIN);
        // Only the issuers the chain was verified through: their names are
        // routed to the peer (`routes::issuer_routes`).
        let issuers = match validator.validate_chain_cached(leaf_data).await.0 {
            ValidationResult::Valid(safe) if safe.is_authenticated() => {
                verified_issuers(chain, safe.trust_path())
            }
            ValidationResult::Valid(_) => {
                return unusable(certificate_unauthenticated(&leaf.name, &ns));
            }
            ValidationResult::Invalid(e) => {
                return unusable(
                    LinkDetail::new(
                        code::FOREIGN_CERTIFICATE_INVALID,
                        format!(
                            "its certificate {} does not validate against its root {}: {e}",
                            leaf.name, root.name
                        ),
                    )
                    .with("certificate", &leaf.name)
                    .with("root", &root.name)
                    .with("error", &e),
                );
            }
            ValidationResult::Pending => {
                return unusable(
                    LinkDetail::new(
                        code::FOREIGN_CHAIN_INCOMPLETE,
                        format!(
                            "its hello does not carry the whole chain of its certificate {} to its root {}",
                            leaf.name, root.name
                        ),
                    )
                    .with("certificate", &leaf.name)
                    .with("root", &root.name),
                );
            }
        };
        let mut certificates = vec![(*leaf.name).clone()];
        certificates.extend(issuers.iter().map(|c| (*c.name).clone()));
        let device_name = ns
            .clone()
            .append(device.role.as_str())
            .append(device.device.as_str());
        Identified::Device(Identity {
            namespace: ns,
            version: 0,
            device: device_name,
            role: device.role,
            certificates,
            served: Some(KeyFingerprint::of_ndn_key(&root.public_key)),
            lapses: first_lapse(leaf, &issuers),
        })
    }

    /// Validate a peer's certificate against the held trust contexts, with
    /// the issuers it sent, then the certificates this device knows —
    /// never fetching (the link is not up yet) and never adding the peer's
    /// certificates to the host's cache.
    async fn validate(&self, leaf: &Data, issuers: &[Certificate]) -> ValidationResult {
        let cache = Arc::new(CertCache::new());
        for cert in issuers {
            cache.insert(cert.clone());
        }
        let validator = Validator::with_keyring(
            Arc::clone(self.keyring()),
            Arc::clone(&cache),
            None,
            MAX_CHAIN,
        );
        for _ in 0..MAX_CHAIN {
            match validator.validate_chain_cached(leaf).await {
                (ValidationResult::Pending, Some(missing)) => {
                    match self.trust.known_certificate(&missing) {
                        Some(cert) => cache.insert(cert),
                        None => return ValidationResult::Pending,
                    }
                }
                (result, _) => return result,
            }
        }
        ValidationResult::Pending
    }

    /// Whether nothing but the peer's key holds the link up: no identity
    /// admitted it, and it is no introduction (one a stranger dialled, or one
    /// this device dialled by a code) nor departure link, which give the peer
    /// nothing that one with a new key would not get. Such a link is refused
    /// and closed when the key is revoked ([`revoked_key`](Self::revoked_key)):
    /// a person who was removed and is invited again joins with the key they
    /// have.
    pub(crate) fn rests_on_key(&self, admitted: &Admitted) -> bool {
        admitted.identities.is_empty()
            && !matches!(
                admitted.enrollment,
                Some(
                    Enrollment::OpenRelay(_)
                        | Enrollment::Introduction(_)
                        | Enrollment::Departure(_)
                        | Enrollment::News(..)
                )
            )
            && admitted
                .peer
                .and_then(|id| self.peers.get(id))
                .is_none_or(|p| p.unidentified_routes.is_none())
    }

    /// A refusal of `key` when this device knows a certificate of it that a
    /// held trust context revokes, whatever the peer's hello carries: a
    /// revoked device that sends no certificate gets no enrollment link
    /// either. A key this device knows no certificate of cannot be told
    /// from a new one; the CA refuses what it revoked.
    pub(crate) fn revoked_key(&self, key: &KeyFingerprint) -> Option<Refusal> {
        let (cert, ctx) = self.known_revoked(key).into_iter().next()?;
        Some(Refusal::new(
            CloseReason::Revoked,
            LinkDetail::new(
                code::KEY_REVOKED,
                format!(
                    "your key {} is revoked in {} (trust context v{})",
                    cert.key_name(),
                    ctx.namespace(),
                    ctx.version()
                ),
            )
            .with("key", cert.key_name())
            .with("namespace", ctx.namespace())
            .with("version", ctx.version()),
        ))
    }

    /// The certificates this device knows of `key` that a held trust context
    /// revokes, each with that context.
    fn known_revoked(&self, key: &KeyFingerprint) -> Vec<(Certificate, Arc<SignedTrustContext>)> {
        let known = self.trust.known_certificates_of_key(key).into_iter();
        known
            .map(|cert| {
                let ctx = self.keyring().context_for(&cert.name);
                (cert, ctx)
            })
            .filter(|(cert, ctx)| !ctx.namespace().is_empty() && ctx.is_revoked(&cert.name))
            .collect()
    }

    /// Whether the entry `peer` stands for the device with key `key` by that
    /// key alone, `identities` being who it is: the entry names no device, or
    /// another. Once the key is revoked such an entry admits nobody, by no
    /// identity in another namespace either: it was made for the device the
    /// key was. Not the entry of a code this device `dialed`, which gives the
    /// party no more than a stranger's.
    fn entry_rests_on_key(
        &self,
        peer: PeerId,
        key: &KeyFingerprint,
        identities: &[Identity],
        dialed: bool,
    ) -> bool {
        self.peers.get(peer).is_some_and(|p| {
            let named = |d: &Name| {
                identities
                    .iter()
                    .any(|id| id.served.is_none() && id.device == *d)
            };
            p.key == Some(*key)
                && !(dialed && p.unidentified_routes.is_some())
                && !p.device.as_ref().is_some_and(named)
        })
    }

    /// Why a path admitted by `identities`, as `peer`, is over now that its
    /// key `key` is revoked: its key alone held it up (`by_key`), or its peer
    /// entry rests on the key. A device that dialled in and has an identity
    /// left is judged by it without the entry: its link is made again
    /// ([`CloseReason::Enrolled`]).
    pub(crate) fn key_ended(
        &self,
        key: &KeyFingerprint,
        by_key: bool,
        peer: Option<PeerId>,
        identities: &[Identity],
        dialed: bool,
    ) -> Option<Refusal> {
        let by_entry = !identities.is_empty()
            && peer.is_some_and(|p| self.entry_rests_on_key(p, key, identities, dialed));
        if !by_key && !by_entry {
            return None;
        }
        let mut refusal = self.revoked_key(key)?;
        let left = |id: &Identity| {
            let ctx = self.keyring().context_for(&id.device);
            id.revoked_by(&ctx).is_none()
        };
        if !dialed && identities.iter().any(left) {
            refusal.reason = CloseReason::Enrolled;
        }
        Some(refusal)
    }

    /// Decide whether the link from `key` (which sent `hello` on the
    /// connection or punch whose binding value is `channel`) is admitted.
    /// `dialed` is the peer this device dialed, `None` for a link another
    /// device opened.
    pub(crate) async fn decide(
        &self,
        key: &PeerKey,
        hello: &LinkHello,
        channel: &ChannelBinding,
        dialed: Option<PeerId>,
    ) -> Result<Admitted, Refusal> {
        let fingerprint = key.fingerprint();
        let for_news = |peer: Option<PeerId>, ns: Name| {
            let introductions = dialed.is_none().then(|| self.open_introductions());
            Admitted::for_news(fingerprint, peer, ns, introductions.flatten())
        };
        let shown = Shown {
            key,
            hello,
            channel,
            by: match dialed {
                Some(_) => Side::Listens,
                None => Side::Dials,
            },
        };
        let proven = match self.identify(key, hello, channel).await {
            Err(refusal)
                if refusal.detail.is(code::ISSUER_REVOKED)
                    || refusal.detail.is(code::KEY_REVOKED)
                    || refusal.detail.is(code::ROOT_COLLIDES) =>
            {
                let ns = self.news_of(hello, &fingerprint, dialed, dialed);
                return match ns {
                    Some(ns) if self.may_have_news(&ns, &shown).await => Ok(for_news(dialed, ns)),
                    _ => Err(refusal),
                };
            }
            proven => proven?,
        };
        // A device name only a root this device does not hold vouches for
        // finds no peer entry.
        let devices: Vec<&Name> = proven
            .identities
            .iter()
            .filter(|id| id.served.is_none())
            .map(|id| &id.device)
            .collect();
        let revoked = self.revoked_key(&fingerprint);
        let peer = match dialed {
            Some(id) => {
                if let Some(refusal) = &revoked
                    && self.entry_rests_on_key(id, &fingerprint, &proven.identities, true)
                {
                    return Err(refusal.clone());
                }
                Some(id)
            }
            // An entry for a revoked key is found by the device it names only.
            None => self
                .peers
                .find_any(revoked.is_none().then_some(fingerprint), &devices),
        };
        let ca = proven.ca;
        let unproven = proven.identities.is_empty() && proven.why.may_be_news();
        let listed = peer.is_some_and(|id| self.peers.get(id).is_some_and(|p| !p.remembered));
        // Who dialled in and shows a certificate that doesn't hold here isn't
        // enrolling: his hello would carry none.
        if unproven
            && dialed.is_none()
            && !listed
            && !hello.certificates.is_empty()
            && let Some(ns) = self.news_of(hello, &fingerprint, None, dialed)
            && self.may_have_news(&ns, &shown).await
        {
            return Ok(for_news(None, ns));
        }
        let bare = dialed.is_none() && hello.certificates.is_empty();
        // Who dialled in, says nothing of itself and shows that it knows this person's trust context
        // looks for the device that was here before a recovery. It asks for no certificate: then it
        // would show nothing.
        if unproven
            && bare
            && !listed
            && let Some(own) = self.proves_own_line(&shown)
        {
            let known = self.news_of(hello, &fingerprint, peer, dialed);
            return Ok(match known {
                Some(ns) => for_news(peer, ns),
                None => Admitted {
                    reads_only: true,
                    ..Admitted::for_news(fingerprint, None, own, None)
                },
            });
        }
        // An entry with its key links a device without a certificate. One this device dialled,
        // of a person who recovered, was cut off: with the entry's routes the Interests for the
        // certificate it is to get here would go to it. Not one known by a certificate that
        // still counts: it was paired again since, its certificate only lapsed, and it gets the
        // next one over this link.
        if unproven
            && dialed.is_some()
            && hello.certificates.is_empty()
            && let Some(ns) = self.news_of(hello, &fingerprint, peer, dialed)
            && let Some(ctx) = self.keyring().held(&ns)
            && revokes_a_ca(&ctx)
            && !self.counts_since(&fingerprint, &ctx)
        {
            return Ok(for_news(peer, ns));
        }
        let identities = if proven.identities.is_empty() {
            Err(proven.why)
        } else {
            Ok(proven.identities.clone())
        };
        let proved = devices.into_iter().cloned().collect();
        // An entry this device made to dial by a code stands for that dial and
        // ends with it. An identified device that dialled in while it lasts is
        // linked for itself, when it is without the entry; else its link would
        // end with the entry, as that of a peer the host removed.
        let codes = dialed.is_none()
            && peer.is_some_and(|id| {
                let entry = self.peers.get(id);
                entry.is_some_and(|p| p.unidentified_routes.is_some())
                    && self.introduced.lock().contains_key(&id)
            });
        let itself = (codes && !proven.identities.is_empty())
            .then(|| {
                let identities = Ok(proven.identities.clone());
                decide_known(self, fingerprint, identities, None, None, false, None).ok()
            })
            .flatten()
            .filter(|a| a.enrollment.is_none() && !a.identities.is_empty());
        // Who asks again shows no certificate, and isn't known as another person's device.
        let may_ask = hello.certificates.is_empty() && !self.of_another_person(&fingerprint, peer);
        let mut admitted = match itself {
            Some(admitted) => admitted,
            None => match decide_known(
                self,
                fingerprint,
                identities,
                peer,
                dialed,
                may_ask,
                hello.enrollment_target.as_ref(),
            ) {
                Err(refusal) if unproven => {
                    let known = self.news_of(hello, &fingerprint, peer, dialed);
                    if let Some(ns) = known
                        && self.may_have_news(&ns, &shown).await
                    {
                        return Ok(for_news(peer, ns));
                    }
                    // Without a certificate it may be a new computer that recovers through this one,
                    // and knows no version: it may read them.
                    let ns = self.cut_off();
                    let ns = ns.filter(|_| bare && peer.is_none() && revoked.is_none());
                    let admitted = |ns| Admitted {
                        reads_only: self.news_need_proof,
                        ..for_news(peer, ns)
                    };
                    return ns.map(admitted).ok_or(refusal);
                }
                Err(refusal) if refusal.reason == CloseReason::NotServed => {
                    let of = |ns: &Name| {
                        let mut ids = proven.identities.iter();
                        ids.any(|id| id.served.is_none() && id.namespace == *ns)
                    };
                    let ns = self.cut_off().filter(of);
                    return ns.map(|ns| for_news(peer, ns)).ok_or(refusal);
                }
                decided => decided?,
            },
        };
        // An identity the hello proved kept a revoked key from being refused
        // above, and then admitted nothing: the key alone would.
        if let Some(refusal) = revoked
            && self.rests_on_key(&admitted)
        {
            return Err(refusal);
        }
        admitted.proved = proved;
        admitted.follows.clone_from(&hello.follows);
        // A CA endpoint is routed only over a full link a policy admitted
        // a held device of its namespace by (never an enrollment,
        // introduction, departure or grant link).
        if admitted.enrollment.is_none() && admitted.grant.is_none() {
            let ids = &admitted.identities;
            let matches_id = |c: &CaHolding| {
                ids.iter()
                    .any(|id| c.endpoint.has_prefix(&id.namespace) && id.served == c.served_root)
            };
            admitted.ca = ca.into_iter().filter(matches_id).collect();
        }
        Ok(admitted)
    }

    /// The namespace of this device's own person, if `shown` proves to know its trust context.
    fn proves_own_line(&self, shown: &Shown<'_>) -> Option<Name> {
        let own = self.own_devices().first().map(|d| self.namespace_of(d))?;
        self.proves(&own, shown).then_some(own)
    }

    fn proves(&self, ns: &Name, shown: &Shown<'_>) -> bool {
        let proofs = &shown.hello.line_proofs;
        (self.lines).proves(self.trust, ns, shown.by, shown.channel, proofs)
    }

    /// Whether who showed a certificate of `ns` that doesn't hold may have the news of it: anybody
    /// can make one up. Nobody is asked for more until [`NEWS_NEED_PROOF`] is set.
    ///
    /// [`NEWS_NEED_PROOF`]: crate::policy::NEWS_NEED_PROOF
    async fn may_have_news(&self, ns: &Name, shown: &Shown<'_>) -> bool {
        !self.news_need_proof
            || shown.hello.certificates.is_empty()
            // Two sides may have no version of it in common: then neither could show anything.
            || matches!(self_certifying_digest(ns), Ok(None))
            || self.proves(ns, shown)
            // Boxed: rarely needed, and it would make every decision's future that much larger.
            || Box::pin(self.held_once(ns, shown)).await
    }

    /// Whether the certificate in `shown` holds by a version of `ns` kept here: that of a device
    /// from before a recovery. One version is tried ([`Lines::may_hold_by`]), and where one may do,
    /// not for whoever dials in again and again ([`Lines::looks`]).
    async fn held_once(&self, ns: &Name, shown: &Shown<'_>) -> bool {
        let Some((leaf, issuers)) = shown.hello.certificates.split_first() else {
            return false;
        };
        let Ok((leaf_data, leaf)) = decode_with_data(leaf) else {
            return false;
        };
        let read = issuers.iter().take(MAX_CHAIN);
        let read: Vec<_> = read.filter_map(decode_certificate).collect();
        if leaf.public_key != shown.key.ndn_public_key() {
            return false;
        }
        let Some(version) = self.lines.may_hold_by(self.trust, ns, &leaf, &read) else {
            return false;
        };
        // No stranger brought about a link that this device dialled.
        let dialled_here = shown.by == Side::Listens;
        if !dialled_here && !self.lines.looks(self.from, std::time::Instant::now()) {
            return false;
        }
        let Ok((version, _)) = SignedTrustContext::open_signed(&version).await else {
            return false;
        };
        let Ok(keyring) = Keyring::of_claim(Arc::new(version)) else {
            return false;
        };
        let then = Then(Arc::new(keyring));
        let judge = Judge {
            trust: &then,
            pairing_codes: None,
            introductions: None,
            own_key: None,
            ..*self
        };
        let held = judge.identify_chain(&leaf_data, &leaf, issuers).await;
        matches!(held, Ok(Identified::Device(id)) if id.namespace == *ns)
    }

    /// Whether `ctx` revokes each certificate known of `key` in its namespace, or an
    /// issuer's; `None`: none is known.
    pub(crate) fn known_ended(
        &self,
        key: &KeyFingerprint,
        ctx: &SignedTrustContext,
    ) -> Option<bool> {
        let ended = |mut cert: Certificate| {
            for _ in 0..=MAX_CHAIN {
                if ctx.is_revoked(&cert.name) {
                    return true;
                }
                let Some(issuer) = cert.issuer.clone().filter(|i| **i != *cert.name) else {
                    return false;
                };
                if ctx.is_revoked(&issuer) {
                    return true;
                }
                match self.trust.known_certificate(&issuer) {
                    Some(next) => cert = next,
                    None => return false,
                }
            }
            false
        };
        let mut known = (self.trust.known_certificates_of_key(key).into_iter())
            .filter(|c| c.name.has_prefix(ctx.namespace()))
            .peekable();
        known.peek()?;
        Some(known.all(ended))
    }

    /// Whether a certificate known of `key`, by its last link or otherwise, is one that
    /// `ctx` doesn't revoke, whether or not it has lapsed.
    fn counts_since(&self, key: &KeyFingerprint, ctx: &SignedTrustContext) -> bool {
        let shown = self.memory.and_then(|m| m.record(key));
        let shown = shown.map(|r| r.certificates).unwrap_or_default();
        let mut here = (shown.iter())
            .filter(|c| c.has_prefix(ctx.namespace()))
            .peekable();
        (here.peek().is_some() && !here.any(|c| ctx.is_revoked(c)))
            || self.known_ended(key, ctx) == Some(false)
    }

    /// The namespace that a recovery cut this device off from: it is held here
    /// and its key is of a device there, but it holds no certificate for it, and
    /// the held version revokes a CA's key. A recovery takes two versions, and
    /// with the first this device's certificate is gone while the one who
    /// recovered has theirs: the link that isn't served carries the news
    /// ([`Enrollment::News`]), or a Hub that others can only dial would never get
    /// the second. Nor could a new computer that recovers through it once more,
    /// and shows no certificate, read what it has: it would go on from its kit's
    /// older version.
    fn cut_off(&self) -> Option<Name> {
        let key = self.own_key.as_ref()?;
        let ctx = self.keyring().held_for(key)?;
        let ns = ctx.namespace();
        parse_device_key(ns, key)?;
        (self.own_role_in(ns).is_none() && revokes_a_ca(&ctx)).then(|| ns.clone())
    }

    /// Whether this device is one of `namespace` that a recovery cut off and that can be
    /// certified again: its own key wasn't removed.
    pub(crate) fn may_come_back_to(&self, namespace: &Name) -> bool {
        let removed = |key: &Name| {
            let ctx = self.keyring().held(namespace);
            ctx.is_none_or(|ctx| ctx.is_revoked(key))
        };
        self.cut_off().as_ref() == Some(namespace) && !self.own_key.as_ref().is_some_and(removed)
    }

    /// The held namespace of the device that `key` is known for here: by the entry `peer`, if it
    /// has a key, or, of who dialled in, by the links there were.
    fn namespace_known_of(
        &self,
        key: &KeyFingerprint,
        peer: Option<PeerId>,
        dialed: Option<PeerId>,
    ) -> Option<Name> {
        let entry = peer.and_then(|id| self.peers.get(id));
        let entry = entry.filter(|e| e.key.is_some());
        let device = (entry.and_then(|e| e.device.clone()))
            .or_else(|| self.memory.filter(|_| dialed.is_none())?.device_of(key))?;
        let ctx = self.keyring().held_for(&device)?;
        Some(ctx.namespace().clone()).filter(|ns| !ns.is_empty())
    }

    /// Whether who dialled in with `key` is known as another person's device: by its links, or by
    /// what it is granted here.
    fn of_another_person(&self, key: &KeyFingerprint, peer: Option<PeerId>) -> bool {
        match self.namespace_known_of(key, peer, None) {
            Some(ns) => self.own_role_in(&ns).is_none(),
            None => {
                let now = std::time::SystemTime::now();
                !self.grants.live_entries(key, now).is_empty()
            }
        }
    }

    /// The held namespace whose news a link with the device of `hello` may
    /// carry ([`Enrollment::News`]): it shows a certificate of a device there
    /// that is valid now, and it is what the entry `peer` stands for, if any.
    /// A device revoked itself (or whose `key` is known as a revoked one) gets
    /// them only if an issuer it shows is revoked too: a recovery cuts off
    /// every device of the old authority, some by their keys. That it was made
    /// by that issuer isn't checked: the news are public, and a stranger with
    /// a key nobody revoked gets them as well.
    /// Or it shows none and has the key the entry has for that device: one
    /// that holds the newer version shows no certificate of an authority
    /// revoked there. One of another person that dialled in without one, and is
    /// known here by its key, looks for a device that has a new key since a
    /// recovery: it gets the news of this device's own person. Not over the
    /// dial of a code, which reaches whoever the
    /// code names.
    fn news_of(
        &self,
        hello: &LinkHello,
        key: &KeyFingerprint,
        peer: Option<PeerId>,
        dialed: Option<PeerId>,
    ) -> Option<Name> {
        let entry = peer.and_then(|id| self.peers.get(id));
        if (entry.as_ref()).is_some_and(|e| {
            e.unidentified_routes.is_some() || e.key.is_some_and(|expected| expected != *key)
        }) {
            return None;
        }
        let known_revoked = self.revoked_key(key).is_some();
        let Some((shown, issuers)) = hello.certificates.split_first() else {
            if known_revoked {
                return None;
            }
            let theirs = self.namespace_known_of(key, peer, dialed);
            // Of another person, who asks for this one's without saying so.
            return if dialed.is_none() && self.of_another_person(key, peer) {
                let own = self.own_devices();
                own.first().map(|d| self.namespace_of(d))
            } else {
                theirs
            };
        };
        let (_, leaf) = decode_with_data(shown).ok()?;
        let ctx = self.keyring().held_for(&leaf.name)?;
        let ns = ctx.namespace().clone();
        parse_device_key(&ns, &leaf.name)?;
        if ns.is_empty() || !leaf.is_valid_now() {
            return None;
        }
        let of_revoked = |issuer: &Bytes| {
            decode_with_data(issuer).is_ok_and(|(_, issuer)| ctx.is_revoked(&issuer.name))
        };
        if (known_revoked || ctx.is_revoked(&leaf.name)) && !issuers.iter().any(of_revoked) {
            return None;
        }
        let expected = entry.as_ref().and_then(|e| e.device.as_ref());
        if expected.is_some_and(|d| device_of(&leaf.name).as_ref() != Some(d)) {
            return None;
        }
        Some(ns)
    }

    /// What a link to a peer this device dialled from an introduction code
    /// ([`dial_by_key`](crate::Links::dial_by_key), `dial_first`: a peer entry
    /// with `unidentified_routes`) carries while the peer has shown no
    /// certificate: the party at that key was named by a code, not proved by a
    /// namespace, so what it sends toward this device is bounded. Its answers
    /// are carried under the routes this device asked for, its Interests
    /// only under this device's own names (the inviter fetches the joiner's
    /// seal key there), and neither is handed on beyond what the scope
    /// carries; this device's own Interests go out under the routes only.
    /// `None`: not such a link, or the peer showed a certificate (a full
    /// link).
    fn dialled_admission(&self, admitted: &Admitted) -> Option<Admission> {
        if !admitted.identities.is_empty() {
            return None;
        }
        let id = admitted.peer?;
        let routes = self.peers.get(id)?.unidentified_routes.clone()?;
        // A first contact also carries, once it is judged a relay of a
        // namespace this device follows, that namespace's public key
        // material, and nothing else of it: read at every packet, so the
        // link is widened in place.
        let relay = self
            .first_contacts
            .lock()
            .get(&id)
            .map(|c| Arc::clone(&c.relay_of));
        let own = self.own_devices();
        let carried = Arc::new((routes.clone(), relay));
        let answered = Arc::clone(&carried);
        let (named, allowed) = (own.clone(), own.clone());
        let first_contact = carried.1.is_some();
        Some(Admission {
            verdict: LinkVerdict::default(),
            scope: Some(LinkScope {
                receives: Carries::Everything,
                sends: Carries::Everything,
                names: Box::new(move |name: &Name| {
                    in_dialled(&carried, name) || named.iter().any(|d| name.has_prefix(d))
                }),
                rate: ENROLLMENT_ANSWERS,
                bandwidth: None,
                rated: Vec::new(),
                interests: None,
                answered: None,
                shared: None,
                answers_in: Some(ndn_face_quic::AnswersIn {
                    names: Box::new(move |name: &Name| in_dialled(&answered, name)),
                    asked: false,
                }),
                interests_in: Some(ndn_face_quic::InterestsIn {
                    names: Box::new(move |name: &Name| allowed.iter().any(|d| name.has_prefix(d))),
                    by_hint: false,
                }),
                narrowing: None,
                counts: None,
                explain: format!(
                    "the link to {} was dialled from an introduction code and the party shows no \
                     certificate this device holds: it carries the answers to what this device \
                     asks under {}{} and only the Interests for this device's own names ({}); it \
                     links fully once the party shows a certificate of a namespace this device \
                     holds",
                    self.label(admitted),
                    list(&routes),
                    if first_contact {
                        " and, once the party is judged a relay of the namespace of the device \
                         dialled (which this device follows), that namespace's trust context and \
                         key and certificate names; every other Interest under it is Nacked"
                    } else {
                        ""
                    },
                    if own.is_empty() {
                        "none: this device holds no certificate".to_string()
                    } else {
                        list(&own)
                    }
                ),
            }),
            ..Admission::default()
        })
    }

    /// How this side admits the link: what it tells the peer, what the
    /// link carries as NDN packets (its scope) and whether it carries
    /// channel frames (ndn-link.md §17A).
    pub(crate) fn admission_for(&self, admitted: &Admitted) -> Admission {
        Admission {
            channel: self.channel_policy(admitted),
            ..self.scoped_admission(admitted)
        }
    }

    /// Whether the admitted link carries channel frames, and under which fair
    /// share (ndn-link.md §17A). An own namespace's `admin`, `member` or
    /// `node` on a full link: carried, no quota. A `guest`: not carried (a
    /// guest is no member of a space). A grant link: carried, under its
    /// root's fair share. A relay's strangers (quota links), enrollment,
    /// introduction and departure links, and a peer admitted by its expected
    /// key alone (no identity): not carried, and the link is not closed over
    /// what such a peer sends. A device of a namespace this device serves
    /// without limits, or a relay of another namespace this device follows:
    /// carried as a forwarder, which judges nothing.
    pub(crate) fn channel_policy(&self, admitted: &Admitted) -> ChannelPolicy {
        let no = ChannelPolicy::default();
        if admitted.enrollment.is_some() {
            return no;
        }
        match admitted
            .quota
            .as_ref()
            .and_then(|slot| slot.limits.as_ref())
        {
            Some(limits) => match limits.serving {
                Serving::Granted => ChannelPolicy {
                    carry: true,
                    quota: limits.channel.clone(),
                },
                Serving::Stranger | Serving::Guest => no,
            },
            None => match admitted.identity() {
                Some(id) if id.role != Role::Guest => ChannelPolicy {
                    carry: true,
                    quota: None,
                },
                _ => no,
            },
        }
    }

    /// What the link carries as NDN packets, and what it tells the peer.
    fn scoped_admission(&self, admitted: &Admitted) -> Admission {
        match &admitted.enrollment {
            None => match admitted
                .quota
                .as_ref()
                .and_then(|slot| slot.limits.clone().map(|l| (slot, l)))
            {
                None => self.dialled_admission(admitted).unwrap_or_default(),
                Some((
                    slot,
                    Limits {
                        serving,
                        rate,
                        bandwidth,
                        interests,
                        answered,
                        shared,
                        channel: _,
                    },
                )) => {
                    let own: Vec<Name> = admitted
                        .identities
                        .iter()
                        .map(|id| id.device.clone())
                        .collect();
                    let who = Who::of(admitted.fingerprint, &admitted.identities);
                    // A grant link's scope is not fixed at admission: the
                    // names it carries, what the peer may push and whether it
                    // has narrowed to a departure are judged at every packet
                    // against the entries live then (§8.7, §8.8). What the
                    // peer pushes toward this device is Interests and the
                    // answers under its own device names (its certificates,
                    // and the seal the owner fetches to wrap a folder's key
                    // for it), and Data under the names of a folder it
                    // *writes* in; Data it pushes under any other name is
                    // dropped.
                    Admission {
                        verdict: LinkVerdict::default(),
                        scope: Some(LinkScope {
                            receives: Carries::Everything,
                            sends: Carries::Everything,
                            names: match &admitted.grant {
                                Some(_) => self.grant_names(&who, own.clone()),
                                None => Box::new(|_: &Name| true),
                            },
                            rate,
                            bandwidth,
                            // The data layer's own asks (`32=grant`) are rated apart
                            // per key, each a task, a fetch back to the member and a
                            // signature at the owner (ndn-link.md §15.3).
                            rated: if serving != Serving::Stranger {
                                vec![RatedInterests {
                                    names: Box::new(is_data_ask),
                                    rate: DATA_ASKS,
                                }]
                            } else {
                                Vec::new()
                            },
                            interests,
                            answered,
                            shared: Some(shared),
                            answers_in: admitted.grant.as_ref().map(|_| ndn_face_quic::AnswersIn {
                                names: self.grant_pushes(&who, own.clone()),
                                asked: false,
                            }),
                            interests_in: admitted
                                .grant
                                .as_ref()
                                .map(|_| self.grant_asks(&who, own)),
                            counts: None,
                            narrowing: admitted.grant.as_ref().map(|_| {
                                let rights = self.rights(who.clone());
                                Narrowing {
                                    when: Box::new(move || rights.none()),
                                    receives: Carries::Interests,
                                    sends: Carries::Answers,
                                }
                            }),
                            explain: match &admitted.grant {
                                Some(grant) => format!(
                                    "this device linked {} {}: the names of the folders the person \
                                     is granted (their collections), of the person's own devices, of \
                                     the namespaces' certificates and sync groups, of the \
                                     introduction and of the folder's writers' namespaces cross it, \
                                     and what it pushes is judged at every \
                                     packet by its role in each folder (a reader's entry widens \
                                     nothing; other Data it pushes is dropped); the link's rates bound it \
                                     ({}/s of frames and {} MiB/s from that device, {}/s of Interests \
                                     of any name; what is over is dropped, an Interest with a Nack \
                                     saying Congestion: ask again soon), what this device answers it \
                                     ({} MiB/s: what is over is dropped, and asked again by its timer), \
                                     and its grant asks (<device>/32=grant) {} at once, \
                                     then {}/s (over it is \
                                     dropped without a Nack: ask again later); and an \
                                     entry ends at its date or when \
                                     the inviter revokes it or the folder's members record leaves \
                                     the person out",
                                    admitted.describe(),
                                    grant.describe(),
                                    rate.per_sec,
                                    bandwidth.map_or(0, |b| b.per_sec >> 20),
                                    interests.map_or(0, |i| i.per_sec),
                                    answered.map_or(0, |a| a.per_sec >> 20),
                                    DATA_ASKS.burst,
                                    DATA_ASKS.per_sec
                                ),
                                None if serving == Serving::Guest => format!(
                                    "this device linked {} as a guest of its own namespace {}: a guest is a \
                                     friend's device, so its link carries what an own-namespace link does \
                                     but takes the grant link's rates ({}/s of frames and {} MiB/s from \
                                     that device, {}/s of Interests of any name; what is over is dropped, \
                                     an Interest with a Nack saying Congestion: ask again soon), what \
                                     this device answers it ({} MiB/s), and its grant asks \
                                     ({} at once, then {}/s); it ends when the \
                                     certificate lapses; a member or an \
                                     admin certificate of this namespace links with none of these",
                                    admitted.describe(),
                                    slot.namespace,
                                    rate.per_sec,
                                    bandwidth.map_or(0, |b| b.per_sec >> 20),
                                    interests.map_or(0, |i| i.per_sec),
                                    answered.map_or(0, |a| a.per_sec >> 20),
                                    DATA_ASKS.burst,
                                    DATA_ASKS.per_sec
                                ),
                                None => format!(
                                    "this relay serves {} of {} under its quotas: {}/s from that device, and \
                                     a share of the namespace's limit of all its devices here; to carry more, \
                                     its operator raises the quotas, or the namespace uses another relay",
                                    admitted.describe(),
                                    slot.namespace,
                                    rate.per_sec
                                ),
                            },
                        }),
                        ..Admission::default()
                    }
                }
            },
            Some(Enrollment::Relay(namespaces, introductions)) => {
                let keyring = Arc::clone(self.keyring());
                let introduced = introductions.clone();
                // A namespace this device does not relay enrollments in (it was
                // admitted as its CA's device, with a code open or a request of
                // the peer's from a code pending): the peer's Interests reach only
                // its CA, under the CA endpoints or hinted toward them (the issued
                // certificate's fetch), and only while that still holds, judged at
                // every packet. Nothing of it goes on through this device's routes.
                let (relayed, at_ca): (Vec<Name>, Vec<Name>) = namespaces
                    .iter()
                    .cloned()
                    .partition(|ns| self.relays_enrollment(ns));
                let at_ca = Arc::new(AtCa {
                    ends_link: relayed.is_empty(),
                    namespaces: at_ca,
                    keyring: Arc::clone(self.keyring()),
                    codes: self.pairing_codes.clone(),
                    peer: admitted.fingerprint,
                    end: Arc::clone(&admitted.end),
                });
                let relayed = Arc::new(relayed);
                let interests_in = (!at_ca.namespaces.is_empty()).then(|| {
                    let keyring = Arc::clone(self.keyring());
                    let introduced = introductions.clone();
                    let relayed = Arc::clone(&relayed);
                    let at_ca = Arc::clone(&at_ca);
                    ndn_face_quic::InterestsIn {
                        names: Box::new(move |name: &Name| {
                            in_enrollment(&keyring, &relayed, name, true)
                                || at_ca.carries(name, Filter::Interests)
                                || introduced.as_ref().is_some_and(|s| s.0.carries(name))
                        }),
                        by_hint: true,
                    }
                });
                Admission {
                    verdict: LinkVerdict {
                        enrollment_link: Some(namespaces.clone()),
                        ..LinkVerdict::default()
                    },
                    scope: Some(LinkScope {
                        receives: Carries::Interests,
                        sends: Carries::Answers,
                        names: Box::new(move |name: &Name| {
                            in_enrollment(&keyring, &relayed, name, true)
                                || at_ca.carries(name, Filter::Scope)
                                || introduced.as_ref().is_some_and(|s| s.0.carries(name))
                        }),
                        rate: ENROLLMENT_INTERESTS,
                        bandwidth: None,
                        rated: Vec::new(),
                        interests: None,
                        answered: None,
                        shared: None,
                        answers_in: None,
                        interests_in,
                        counts: None,
                        narrowing: None,
                        explain: format!(
                            "the enrollment link of key {} carries only that device's enrollment in \
                             {} (Interests for its CA, trust context and certificates, and their \
                             answers; of a namespace whose CA runs here, only Interests for that \
                             CA){}; it links fully once it enrolls",
                            admitted.fingerprint,
                            list(namespaces),
                            if introductions.is_some() {
                                " and the Interests of the introduction an open offer needs"
                            } else {
                                ""
                            }
                        ),
                    }),
                    ..Admission::default()
                }
            }
            Some(Enrollment::OpenRelay(ns)) => {
                let ns_scope = ns.clone();
                Admission {
                    verdict: LinkVerdict {
                        enrollment_link: Some(vec![ns.clone()]),
                        ..LinkVerdict::default()
                    },
                    scope: Some(LinkScope {
                        receives: Carries::Interests,
                        sends: Carries::Answers,
                        names: Box::new(move |name: &Name| in_open_enrollment(&ns_scope, name)),
                        rate: ENROLLMENT_INTERESTS,
                        bandwidth: None,
                        rated: Vec::new(),
                        interests: None,
                        answered: None,
                        shared: None,
                        answers_in: None,
                        interests_in: None,
                        counts: None,
                        narrowing: None,
                        explain: format!(
                            "this community relay carries only key {}'s enrollment, pairing hint, \
                             trust context, and certificate Interests for {ns} while a device of \
                             {ns} is linked here; it links fully once it enrolls",
                            admitted.fingerprint
                        ),
                    }),
                    ..Admission::default()
                }
            }
            Some(Enrollment::News(ns, _)) if admitted.reads_only => {
                let context = rdr_prefix(ns);
                let pointer = rdr_metadata_name(ns);
                // The versions, each by its name, and which is the newest: no list, no sync group.
                let readable = move |name: &Name| {
                    let after = name.components().get(context.len());
                    let version = after.is_some_and(|c| c.as_version().is_some());
                    name.has_prefix(&pointer) || (name.has_prefix(&context) && version)
                };
                Admission {
                    verdict: LinkVerdict::default(),
                    scope: Some(LinkScope {
                        receives: Carries::Interests,
                        sends: Carries::Answers,
                        names: Box::new(readable),
                        rate: NEWS_INTERESTS,
                        bandwidth: None,
                        rated: Vec::new(),
                        interests: None,
                        answered: None,
                        shared: None,
                        answers_in: None,
                        interests_in: None,
                        counts: None,
                        narrowing: None,
                        explain: format!(
                            "the device with key {} says nothing of itself, so its link carries the \
                             versions of the trust context of {ns} to it and nothing else; it links \
                             fully once it knows this device by them",
                            admitted.fingerprint
                        ),
                    }),
                    ..Admission::default()
                }
            }
            Some(Enrollment::News(ns, introductions)) => {
                let introduced = introductions.clone();
                let context = rdr_prefix(ns);
                // Which version is the newest is unsigned: anybody could say
                // that the held one is, and what is held would count as
                // looked up just now. Versions are taken by their own names
                // and over the sync group alone.
                let (taken, pointer) = (context.clone(), rdr_metadata_name(ns));
                let certificate = Arc::new(self.new_certificate(ns, &admitted.fingerprint));
                let (sent, asked) = (Arc::clone(&certificate), Arc::clone(&certificate));
                let (within, heard) = (context.clone(), introductions.clone());
                Admission {
                    verdict: LinkVerdict::default(),
                    scope: Some(LinkScope {
                        receives: Carries::Everything,
                        sends: Carries::Everything,
                        names: Box::new(move |name: &Name| {
                            name.has_prefix(&context)
                                || introduced.as_ref().is_some_and(|s| s.0.carries(name))
                                || certificate.gives(name)
                                || certificate.asks(name)
                        }),
                        rate: ENROLLMENT_ANSWERS,
                        bandwidth: None,
                        rated: Vec::new(),
                        interests: Some(NEWS_INTERESTS),
                        answered: None,
                        shared: None,
                        // Asked for over it, it is refused here at once: what
                        // looks for a newer version goes on by name then.
                        answers_in: Some(ndn_face_quic::AnswersIn {
                            names: Box::new(move |name: &Name| {
                                (name.has_prefix(&taken) && !name.has_prefix(&pointer))
                                    || asked.asks(name)
                            }),
                            asked: true,
                        }),
                        interests_in: Some(ndn_face_quic::InterestsIn {
                            names: Box::new(move |name: &Name| {
                                name.has_prefix(&within)
                                    || heard.as_ref().is_some_and(|s| s.0.carries(name))
                                    || sent.gives(name)
                            }),
                            by_hint: false,
                        }),
                        counts: None,
                        narrowing: None,
                        explain: format!(
                            "the certificate of the device with key {} doesn't hold in the trust \
                             context of {ns} held here, so its link carries that trust context \
                             alone, for whichever of the two has the older one, and the \
                             certificate that a recovery made for that key, if one did{}; it \
                             links fully once it is certified again",
                            admitted.fingerprint,
                            if introductions.is_some() {
                                ", and the Interests of the introduction an open offer needs"
                            } else {
                                ""
                            }
                        ),
                    }),
                    ..Admission::default()
                }
            }
            Some(Enrollment::Introduction(surface)) => {
                let carried = surface.clone();
                Admission {
                    verdict: LinkVerdict::default(),
                    scope: Some(LinkScope {
                        receives: Carries::Interests,
                        sends: Carries::Answers,
                        names: Box::new(move |name: &Name| carried.0.carries(name)),
                        rate: ENROLLMENT_INTERESTS,
                        bandwidth: None,
                        rated: Vec::new(),
                        interests: None,
                        answered: None,
                        shared: None,
                        answers_in: None,
                        interests_in: None,
                        counts: None,
                        narrowing: None,
                        explain: format!(
                            "the introduction link of key {} carries only the Interests of the \
                             introduction an open offer needs (the offer's record and the ask), \
                             or the record of an open pairing code, \
                             and their answers; it links fully once this device holds the \
                             namespace of the device it reaches",
                            admitted.fingerprint
                        ),
                    }),
                    ..Admission::default()
                }
            }
            Some(Enrollment::Departure(marks)) => {
                let key = admitted.fingerprint;
                let record = marks.first().map(|d| d.record.clone());
                Admission {
                    verdict: LinkVerdict::default(),
                    scope: Some(LinkScope {
                        receives: Carries::Interests,
                        sends: Carries::Answers,
                        names: self.departure_names(departing(key, marks)),
                        rate: ENROLLMENT_INTERESTS,
                        bandwidth: None,
                        rated: Vec::new(),
                        interests: None,
                        answered: None,
                        shared: None,
                        answers_in: None,
                        interests_in: None,
                        counts: None,
                        narrowing: None,
                        explain: format!(
                            "the departure link of key {key} carries only the Interests for the \
                             members record {} that lets that person go (its pieces and its cut) \
                             and the key and certificate names that validate it, and their \
                             answers; it closes once the record was carried, or after a short \
                             hold",
                            record.map_or_else(|| "none".to_string(), |r| r.to_string())
                        ),
                    }),
                    ..Admission::default()
                }
            }
            Some(Enrollment::Device(ns)) => {
                let keyring = Arc::clone(self.keyring());
                let scoped = vec![ns.clone()];
                let label = self.label(admitted);
                Admission {
                    verdict: LinkVerdict::default(),
                    scope: Some(LinkScope {
                        receives: Carries::Answers,
                        sends: Carries::Interests,
                        names: Box::new(move |name: &Name| {
                            in_enrollment(&keyring, &scoped, name, false)
                                || is_pairing_record(&scoped[0], name)
                        }),
                        rate: ENROLLMENT_ANSWERS,
                        bandwidth: None,
                        rated: Vec::new(),
                        interests: None,
                        answered: None,
                        shared: None,
                        answers_in: None,
                        interests_in: None,
                        counts: None,
                        narrowing: None,
                        explain: format!(
                            "the link to {label} carries only this device's enrollment in {ns} (its \
                             CA, trust context and certificates) until this device enrolls"
                        ),
                    }),
                    ..Admission::default()
                }
            }
        }
    }

    /// How messages name the admitted peer: its label, else its device and
    /// key.
    pub(crate) fn label(&self, admitted: &Admitted) -> String {
        admitted
            .peer
            .map(|i| self.peers.label(i))
            .unwrap_or_else(|| admitted.describe())
    }
}

/// Whether a recovery made this version or one before it: it revokes a key of the
/// namespace's CA.
fn revokes_a_ca(ctx: &SignedTrustContext) -> bool {
    let ca = ctx.namespace().clone().append("CA").append("KEY");
    ctx.revocations().iter().any(|r| r.has_prefix(&ca))
}

/// The admission matrix, once the peer's certificates are judged
/// (`identities`: every identity it proved, never empty when `Ok`) and its
/// peer entry found (`peer`). `may_ask`: it may be a device of this one's person that asks again
/// after a recovery.
#[allow(clippy::too_many_arguments, reason = "the matrix's inputs")]
fn decide_known(
    judge: &Judge<'_>,
    fingerprint: KeyFingerprint,
    identities: Result<Vec<Identity>, Unidentified>,
    peer: Option<PeerId>,
    dialed: Option<PeerId>,
    may_ask: bool,
    enrollment_target: Option<&Name>,
) -> Result<Admitted, Refusal> {
    // A remembered peer (ndn-link §17C) is a peer entry for the dial this
    // device made and for no link it did not dial: a link that came in is
    // judged as any stranger's, by the serving policy.
    let peer =
        peer.filter(|i| dialed == Some(*i) || !judge.peers.get(*i).is_some_and(|p| p.remembered));
    let config = peer.and_then(|i| judge.peers.get(i));
    // The expected key admits a device that shows no identity, except for a
    // remembered peer, whose key only pins the dial.
    let key_expected = config
        .as_ref()
        .is_some_and(|p| p.key == Some(fingerprint) && !p.remembered);
    // Only a held namespace confirms a device a peer entry names.
    let identities = match identities {
        Ok(ids) if config.is_some() => {
            let (held, served): (Vec<Identity>, Vec<Identity>) =
                ids.into_iter().partition(|id| id.served.is_none());
            if held.is_empty() {
                let namespaces: Vec<Name> = served.into_iter().map(|id| id.namespace).collect();
                Err(Unidentified::Unusable(
                    LinkDetail::new(
                        code::NAMESPACE_NOT_HELD,
                        format!(
                            "its certificate is of {}, a namespace this device does not hold",
                            list(&namespaces)
                        ),
                    )
                    .with("namespaces", list(&namespaces)),
                ))
            } else {
                Ok(held)
            }
        }
        other => other,
    };
    let admitted = |identities, enrollment, quota, quotas| Admitted {
        fingerprint,
        identities,
        proved: Vec::new(),
        peer,
        enrollment,
        quota,
        quotas,
        grant: None,
        follows: Vec::new(),
        ca: Vec::new(),
        end: Arc::default(),
        reads_only: false,
    };

    if let Some(p) = &config {
        if let Some(expected) = p.key
            && expected != fingerprint
        {
            return Err(Refusal::new(
                CloseReason::NotTheExpectedDevice,
                LinkDetail::new(
                    code::NOT_EXPECTED_KEY,
                    format!(
                        "this device expects {} to link with key {expected}, and yours is \
                         {fingerprint}",
                        p.label
                    ),
                )
                .with("peer", &p.label)
                .with("expected", expected)
                .with("key", fingerprint),
            ));
        }
        if p.remembered
            && let Err(why) = &identities
        {
            // Rule 4: a remembered peer is admitted only as an identified
            // device; its key alone admits no one.
            let why = why.detail();
            return Err(Refusal::new(
                CloseReason::Unrecognized,
                LinkDetail::new(
                    code::EXPECTED_DEVICE_UNCONFIRMED,
                    format!(
                        "this device remembers {} by its key and links with it only as an \
                         identified device, and it cannot confirm you are one: {}. A remembered \
                         key admits no one on its own: it links again once this device holds \
                         the namespace of the device and its certificate validates there, and a \
                         device removed from that namespace is not linked",
                        p.label, why.text
                    ),
                )
                .with("key", fingerprint)
                .caused_by(why),
            ));
        }
        if let Some(device) = &p.device {
            match &identities {
                Ok(ids) if !ids.iter().any(|id| id.device == *device) => {
                    // The first link of a code's dial (`unidentified_routes`, not yet made
                    // again) reached whoever answers at the code's address — the namespace's
                    // relay as often as the device the code names. A party showing another
                    // device is admitted unidentified: the introduction's routes alone, never
                    // remembered, taken down by the join's undial when the record it fetches
                    // does not hold. The link made again expects the entry's device.
                    if p.unidentified_routes.is_some()
                        && !peer.is_some_and(|i| judge.relinked.lock().contains(&i))
                    {
                        if let Some(refusal) = public_relay_refusal(judge, peer, &fingerprint, ids)
                        {
                            return Err(refusal);
                        }
                        return Ok(admitted(Vec::new(), None, None, Vec::new()));
                    }
                    let devices: Vec<Name> = ids.iter().map(|id| id.device.clone()).collect();
                    return Err(Refusal::new(
                        CloseReason::NotTheExpectedDevice,
                        LinkDetail::new(
                            code::NOT_EXPECTED_DEVICE,
                            format!(
                                "this device expects {device} here, and you are {}",
                                list(&devices)
                            ),
                        )
                        .with("expected", device)
                        .with("devices", list(&devices)),
                    ));
                }
                Err(why) if !key_expected => {
                    // Not enrolled in the namespace of the relay it
                    // dialled, this device cannot confirm it yet, and
                    // links to it for its enrollment only.
                    let ns = judge.namespace_of(device);
                    if dialed.is_some() && judge.own_role_in(&ns).is_none() {
                        return Ok(admitted(
                            Vec::new(),
                            Some(Enrollment::Device(ns)),
                            None,
                            Vec::new(),
                        ));
                    }
                    let why = why.detail();
                    return Err(Refusal::new(
                        CloseReason::Unrecognized,
                        LinkDetail::new(
                            code::EXPECTED_DEVICE_UNCONFIRMED,
                            format!(
                                "this device expects {device} here and cannot confirm you are it: \
                                 {}. It links once it holds {device}'s namespace, or once its \
                                 peer entry names your key",
                                why.text
                            ),
                        )
                        .with("device", device)
                        .caused_by(why),
                    ));
                }
                _ => {}
            }
        }
    }

    // Nobody asked for the link: it may be an enrollment link.
    let unasked = dialed.is_none() && config.is_none();
    match identities {
        Ok(mut ids) => {
            // The device a peer entry expects decides the link.
            let expected = config.as_ref().and_then(|p| p.device.as_ref());
            if let Some(at) = expected.and_then(|d| ids.iter().position(|id| id.device == *d)) {
                let id = ids.remove(at);
                ids.insert(0, id);
            }
            // Each identity in a held namespace is judged by that
            // namespace's link policy; the peer is admitted by the ones it
            // allows.
            let mut refused: Option<Refusal> = None;
            let mut allowed = Vec::new();
            for (i, id) in ids.into_iter().enumerate() {
                match link_policy_refusal(judge, &id, peer) {
                    None => allowed.push(id),
                    Some(refusal) if i == 0 && expected.is_some() => return Err(refusal),
                    Some(refusal) => {
                        refused.get_or_insert(refusal);
                    }
                }
            }
            let Some(first) = refused.filter(|_| allowed.is_empty()) else {
                // A remembered peer that first dialled in is judged on the
                // dial this device makes as it was on the link it made: by
                // the serving policy and the grants, which tag the link with
                // its grant, quota and scope (so a grant's end closes it).
                // Any other peer entry admits what it names.
                if config
                    .as_ref()
                    .is_some_and(|p| !(p.remembered && p.linked_in))
                {
                    return Ok(admitted(allowed, None, None, Vec::new()));
                }
                return serve(judge, fingerprint, peer, allowed, unasked);
            };
            Err(first)
        }
        Err(why) if !key_expected => {
            // A device this relay does not know may enroll over it.
            let no_enrollment_link = if unasked {
                match judge.enrollment_namespaces(&fingerprint, may_ask) {
                    Ok(namespaces) => {
                        return Ok(admitted(
                            Vec::new(),
                            Some(Enrollment::Relay(namespaces, judge.open_introductions())),
                            None,
                            Vec::new(),
                        ));
                    }
                    Err(why_not) => {
                        // A community relay (Open or Listed) serving a namespace may forward
                        // strictly scoped enrollment/hint/recovery traffic for an unauthenticated
                        // joiner naming that namespace, while at least one device of it is linked.
                        if matches!(why, Unidentified::NoCertificate)
                            && config.is_none()
                            && matches!(
                                judge.serve,
                                ServePolicy::Open { .. } | ServePolicy::Listed { .. }
                            )
                            && let Some(target) = enrollment_target
                            && let Some(ns) = judge.quotas.serving_namespace_for(target)
                        {
                            return Ok(admitted(
                                Vec::new(),
                                Some(Enrollment::OpenRelay(ns)),
                                None,
                                Vec::new(),
                            ));
                        }
                        Some(why_not)
                    }
                }
            } else {
                None
            };
            let fragment = no_enrollment_link
                .as_ref()
                .map(|d| format!(" {}", d.text))
                .unwrap_or_default();
            if matches!(why, Unidentified::NoCertificate) && config.is_none() {
                let serves = match judge.serve {
                    ServePolicy::Own => None,
                    ServePolicy::Listed { .. } => Some((
                        "listed",
                        "this relay serves devices of its own and of listed namespaces",
                    )),
                    ServePolicy::Open { .. } => {
                        Some(("open", "an open relay serves devices of namespaces"))
                    }
                };
                if let Some((policy, serves)) = serves {
                    let mut detail = LinkDetail::new(
                        code::NOT_SERVED_NO_CERTIFICATE,
                        format!(
                            "{serves}: it routes your device name from your certificate, and your \
                             hello carries none.{fragment} Enroll this device in a namespace, or have \
                             the other device expect key {fingerprint}"
                        ),
                    )
                    .with("policy", policy)
                    .with("key", fingerprint);
                    detail.causes.extend(no_enrollment_link);
                    return Err(Refusal::new(CloseReason::NotServed, detail));
                }
            }
            let held: Vec<String> = judge
                .keyring()
                .contexts()
                .iter()
                .map(|c| c.namespace().to_string())
                .collect();
            let held = held.join(", ");
            let why = why.detail();
            let mut detail = LinkDetail::new(
                code::UNRECOGNIZED_KEY,
                format!(
                    "this device links with devices of the namespaces it holds ({}) and with \
                     the keys its peer entries expect; your key {fingerprint} is neither \
                     ({}).{fragment} Enroll this device in the namespace, or have the other device \
                     expect key {fingerprint}",
                    if held.is_empty() { "none" } else { &held },
                    why.text
                ),
            )
            .with("key", fingerprint)
            .caused_by(why);
            if !held.is_empty() {
                detail = detail.with("held", held);
            }
            detail.causes.extend(no_enrollment_link);
            Err(Refusal::new(CloseReason::Unrecognized, detail))
        }
        Err(why) => {
            // The peer's key is the expected one and it shows no identity. A
            // peer this device dialled from an introduction code
            // (`unidentified_routes`) is a device of the code's namespace only
            // by the code's claim. Once this device holds that namespace its
            // link is made again ([`Judge::relinked`]) so the device shows a
            // certificate of it: a party that still shows none is not that
            // device, and is not admitted again with the introduction's
            // routes.
            if let Some(p) = &config
                && p.unidentified_routes.is_some()
                && peer.is_some_and(|i| judge.relinked.lock().contains(&i))
                && let Some(device) = &p.device
                && let Some(ctx) = judge.keyring().held_for(device)
            {
                let why = why.detail();
                return Err(Refusal::new(
                    CloseReason::Unrecognized,
                    LinkDetail::new(
                        code::EXPECTED_DEVICE_UNCONFIRMED,
                        format!(
                            "this device dialled {device} from an introduction code and holds \
                             {} now, so that device shows a certificate of it; your key \
                             {fingerprint} shows no certificate this device holds ({}), so you \
                             are not {device}. This link is closed and its routes removed: join \
                             again with a new code from the inviter, and check the address and \
                             the code you were given",
                            ctx.namespace(),
                            why.text
                        ),
                    )
                    .with("device", device)
                    .with("namespace", ctx.namespace())
                    .with("key", fingerprint)
                    .caused_by(why),
                ));
            }
            if let Some(refusal) = public_relay_refusal(judge, peer, &fingerprint, &[]) {
                return Err(refusal);
            }
            Ok(admitted(Vec::new(), None, None, Vec::new()))
        }
    }
}

/// Why the first contact `peer`, judged a relay of the namespace this device
/// follows ([`Judge::first_contacts`]), is not admitted again: the party now
/// shows no device of that namespace (`ids`: what it proved). `None`: not such
/// a first contact, or the party proves a device of the namespace.
fn public_relay_refusal(
    judge: &Judge<'_>,
    peer: Option<PeerId>,
    fingerprint: &KeyFingerprint,
    ids: &[Identity],
) -> Option<Refusal> {
    let ns = judge
        .first_contacts
        .lock()
        .get(&peer?)?
        .relay_of
        .get()
        .cloned()?;
    if ids
        .iter()
        .any(|id| id.served.is_none() && id.namespace == ns)
    {
        return None;
    }
    Some(Refusal::new(
        CloseReason::Unrecognized,
        LinkDetail::new(
            code::EXPECTED_DEVICE_UNCONFIRMED,
            format!(
                "this device reached a relay of {ns} at this first contact's address and follows \
                 {ns}; your key {fingerprint} shows no device of {ns} now, so you are not its \
                 relay. This link is closed and its routes removed: dial the person's Hub again \
                 at an address they give"
            ),
        )
        .with("namespace", &ns)
        .with("key", fingerprint),
    ))
}

/// Why the link policy of `id`'s namespace refuses it here, if it does:
/// its role may not link, or may not relay when this device reaches others
/// through it (`peer` is a relay). A served identity has no policy here.
fn link_policy_refusal(judge: &Judge<'_>, id: &Identity, peer: Option<PeerId>) -> Option<Refusal> {
    if id.served.is_some() {
        return None;
    }
    let ctx = judge.keyring().context_for(&id.device);
    let policy = ctx.link_policy();
    if !policy.allows_link(id.role.as_str()) {
        return Some(Refusal::new(
            CloseReason::RoleNotAllowed,
            LinkDetail::new(
                code::ROLE_MAY_NOT_LINK,
                format!(
                    "{}'s link policy (trust context v{}) does not let {} devices link",
                    id.namespace, id.version, id.role
                ),
            )
            .with("namespace", &id.namespace)
            .with("version", id.version)
            .with("role", id.role.as_str()),
        ));
    }
    if peer.is_some_and(|p| judge.peers.is_relay(p)) && !policy.allows_relay(id.role.as_str()) {
        return Some(Refusal::new(
            CloseReason::RoleNotAllowed,
            LinkDetail::new(
                code::ROLE_MAY_NOT_RELAY,
                format!(
                    "this device reaches others through you, and {}'s link policy (trust \
                     context v{}) does not let {} devices relay",
                    id.namespace, id.version, id.role
                ),
            )
            .with("namespace", &id.namespace)
            .with("version", id.version)
            .with("role", id.role.as_str()),
        ));
    }
    None
}

/// The serving policy's decision on a peer nobody asked for, over the
/// identities its link policies allow (`ids`, never empty): it is served by
/// each identity the policy serves, the ones of this device's own
/// namespaces (never under quota) first, then those served without limits,
/// then those under quotas — the first decides the link's scope. Refused
/// with the first refusal when the policy serves none.
fn serve(
    judge: &Judge<'_>,
    fingerprint: KeyFingerprint,
    peer: Option<PeerId>,
    ids: Vec<Identity>,
    unasked: bool,
) -> Result<Admitted, Refusal> {
    let mut served: Vec<(Identity, Option<QuotaSlot>)> = Vec::new();
    let mut refused: Option<(Refusal, bool)> = None;
    // The identities the policy merely declines to serve, not the ones it
    // refuses for quotas or a name collision: a grant may admit them.
    let mut declined: Vec<Identity> = Vec::new();
    for id in ids {
        match judge.serves(&id) {
            Ok(quota) => served.push((id, quota)),
            Err(refusal) => {
                if [
                    code::NOT_SERVED_OWN,
                    code::NOT_SERVED_UNLISTED,
                    code::NOT_SERVED_UNCERTIFIED,
                ]
                .iter()
                .any(|c| refusal.detail.is(c))
                {
                    declined.push(id.clone());
                }
                refused.get_or_insert((refusal, id.served.is_some()));
            }
        }
    }
    // Only where the policy serves none (a grant never adds to a link the
    // policy already serves): the grant of this key, in its namespaces.
    let mut grant = None;
    if served.is_empty() {
        let (mut refusal, foreign) = refused.expect("an identity was judged");
        if !declined.is_empty() {
            match judge.grant_for(fingerprint, &declined) {
                GrantOutcome::Admitted(ids, granted) => {
                    served = ids.into_iter().map(|(id, slot)| (id, Some(slot))).collect();
                    grant = Some(granted);
                }
                GrantOutcome::Refused(why) => return Err(why),
                GrantOutcome::Departing(marks) => {
                    // No entry stands but a mark of the key does: the narrow
                    // link of §8.7/§8.8, in the enrollment slots, with no
                    // identity recorded, no route and no quota.
                    return Ok(Admitted {
                        fingerprint,
                        identities: Vec::new(),
                        proved: Vec::new(),
                        peer,
                        enrollment: Some(Enrollment::Departure(marks)),
                        quota: None,
                        quotas: Vec::new(),
                        grant: None,
                        follows: Vec::new(),
                        ca: Vec::new(),
                        end: Arc::default(),
                        reads_only: false,
                    });
                }
                GrantOutcome::No(Some(detail)) => {
                    // What the key's holder most needs to read — its grant
                    // ended, or is of other namespaces — comes first: a peer's
                    // words are bounded where they are read, and the refusal
                    // sentence is long.
                    refusal.detail.text = format!("{}. {}", detail.text, refusal.detail.text);
                    refusal.detail.causes.push(detail);
                }
                GrantOutcome::No(None) => {}
            }
        }
        if grant.is_none() {
            // A device of another namespace gets no enrollment link: it
            // proved whom it is, and this relay does not serve it.
            if refusal.reason == CloseReason::NotServed
                && foreign
                && unasked
                && let Ok(namespaces) = judge.enrollment_namespaces(&fingerprint, false)
            {
                refusal.detail.append(
                    ". ",
                    LinkDetail::new(
                        code::ENROLLMENT_POSSIBLE,
                        format!(
                            "A device enrolls in {} over this relay while its hello holds no \
                             certificate of another namespace",
                            list(&namespaces)
                        ),
                    )
                    .with("namespaces", list(&namespaces)),
                );
            }
            return Err(refusal);
        }
    }
    served.sort_by_key(|(_, quota)| match quota {
        None => 0,
        Some(slot) if slot.limits.is_none() => 1,
        Some(_) => 2,
    });
    let mut admitted = Admitted {
        fingerprint,
        identities: Vec::with_capacity(served.len()),
        proved: Vec::new(),
        peer,
        enrollment: None,
        quota: None,
        quotas: Vec::new(),
        grant,
        follows: Vec::new(),
        ca: Vec::new(),
        end: Arc::default(),
        reads_only: false,
    };
    for (i, (id, quota)) in served.into_iter().enumerate() {
        admitted.identities.push(id);
        match quota {
            Some(slot) if i == 0 => admitted.quota = Some(slot),
            Some(slot) => admitted.quotas.push(slot),
            None => {}
        }
    }
    Ok(admitted)
}

/// This device's certificate chain as a link hello (and a punch message)
/// carries it: [`LinkTrust::own_chain`], ending in its namespace's root
/// ([`with_root`]).
pub(crate) fn hello_chain(trust: &dyn LinkTrust) -> Vec<Bytes> {
    with_root(trust.keyring(), trust.own_chain())
}

/// `chain` (a certificate and its issuers as this device keeps them),
/// ending in the self-signed root certificate of its namespace — the
/// anchor of the held trust context, which the chain a device keeps does
/// not hold — so a relay that does not hold the namespace can check it
/// against its root.
pub(crate) fn with_root(keyring: &Keyring, mut chain: Vec<Bytes>) -> Vec<Bytes> {
    let Some(last) = chain
        .last()
        .and_then(decode_certificate)
        .filter(|c| !is_self_signed(c))
    else {
        return chain;
    };
    let anchor = last.issuer.as_deref().and_then(|issuer| {
        let ctx = keyring.context_for(issuer);
        if ctx.namespace().is_empty() {
            return None;
        }
        ctx.anchor_for(issuer)
    });
    if let Some(wire) = anchor.and_then(|a| a.data_wire()) {
        chain.push(wire);
    }
    chain
}

/// This device's memberships as a hello or a punch message shows them:
/// one per namespace it is a member of with a key other than `link` (its
/// link key), its chain ending in the namespace's root, bound to `link` on
/// `channel`; only the one of `namespace` when given. A link hello
/// (`namespace` is `None`) then shows each CA key this device holds
/// ([`LinkTrust::own_ca_keys`]) the same way. At most [`MEMBERSHIPS_MAX`]
/// in all. A membership whose key cannot sign is left out, and said so.
pub(crate) async fn own_memberships(
    trust: &dyn LinkTrust,
    link: &LinkKey,
    channel: &ChannelBinding,
    namespace: Option<&Name>,
) -> Vec<Membership> {
    let link_public = PeerKey::from_spki(link.spki())
        .map(|k| k.ndn_public_key())
        .ok();
    let fingerprint = link.fingerprint();
    let mut shown: Vec<Name> = Vec::new();
    let mut out = Vec::new();
    for m in trust.own_memberships() {
        if out.len() >= MEMBERSHIPS_MAX {
            break;
        }
        if namespace.is_some_and(|ns| *ns != m.namespace) || shown.contains(&m.namespace) {
            continue;
        }
        let Some(cert) = m.chain.first().and_then(decode_certificate) else {
            continue;
        };
        if link_public.as_ref() == Some(&cert.public_key) {
            continue;
        }
        let chain = with_root(trust.keyring(), m.chain.clone());
        match Membership::sign(m.signer.as_ref(), &fingerprint, channel, chain).await {
            Ok(membership) => {
                shown.push(m.namespace.clone());
                out.push(membership);
            }
            Err(e) => tracing::warn!(
                target: "face.quic",
                namespace = %m.namespace,
                "this device's membership of {} is not shown on its links: {e}",
                m.namespace
            ),
        }
    }
    // A link hello (no punch: `namespace` is `None`) also shows each CA key
    // this device holds, bound the same way, within the same bound
    // (ndn-link.md §10 "CA routes").
    if namespace.is_none() {
        for m in trust.own_ca_keys() {
            if out.len() >= MEMBERSHIPS_MAX {
                tracing::warn!(
                    target: "face.quic",
                    namespace = %m.namespace,
                    "the CA key of {} is not shown on this link: the hello holds {MEMBERSHIPS_MAX} \
                     memberships already",
                    m.namespace
                );
                break;
            }
            let chain = with_root(trust.keyring(), m.chain.clone());
            match Membership::sign(m.signer.as_ref(), &fingerprint, channel, chain).await {
                Ok(membership) => out.push(membership),
                Err(e) => tracing::warn!(
                    target: "face.quic",
                    namespace = %m.namespace,
                    "the CA key of {} is not shown on this device's links: {e}",
                    m.namespace
                ),
            }
        }
    }
    out
}

/// A certificate Data wire, decoded.
pub(crate) fn decode_certificate(wire: &Bytes) -> Option<Certificate> {
    decode_with_data(wire).ok().map(|(_, cert)| cert)
}

/// A certificate Data wire, decoded, with its Data.
fn decode_with_data(wire: &Bytes) -> Result<(Data, Certificate), String> {
    let data = Data::decode(wire.clone()).map_err(|e| e.to_string())?;
    let cert = Certificate::decode(&data).map_err(|e| e.to_string())?;
    Ok((data, cert))
}

/// The device a certificate name `/<ns>/<role>/<device>/KEY/…` is of: the
/// name before its first `KEY` component.
pub(crate) fn device_of(cert: &Name) -> Option<Name> {
    let key = cert.components().iter().position(|c| {
        c.typ == ndn_packet::tlv_type::NAME_COMPONENT && c.value.as_ref() == b"KEY"
    })?;
    Some(Name::from_components(
        cert.components()[..key].iter().cloned(),
    ))
}

/// The trust context of `ns` as `ndn-cert` makes a namespace — its schema
/// (authoritative), its CA at `<ns>/CA` — without anchors, revocations or
/// link policy; `None` when `ns` is not a valid namespace name.
fn namespace_context(ns: &Name) -> Option<SignedTrustContext> {
    let schema = ndn_cert::namespace_schema(ns).ok()?;
    let ctx = SignedTrustContext::hierarchical(ns.clone())
        .with_schema_blobs(schema.blobs())
        .ok()?
        .schema_authoritative()
        .with_ca_endpoint(ns.clone().append("CA"));
    Some(ctx)
}

/// Whether `cert` is signed by its own key.
fn is_self_signed(cert: &Certificate) -> bool {
    cert.issuer.as_deref().map(key_name_of) == Some(cert.key_name())
}

/// The identity of a key name `<identity>/KEY/<key-id>`.
fn key_identity(key: &Name) -> Option<Name> {
    let components = key.components();
    let at = components.len().checked_sub(2)?;
    (components[at].value.as_ref() == b"KEY")
        .then(|| Name::from_components(components[..at].iter().cloned()))
}

/// Whether `name` is within the enrollment in one of `namespaces`: an
/// Interest (or its answer) for the namespace's trust context, for a CA
/// endpoint its held trust context names, for a key or certificate name
/// in it (`<identity>/KEY/<key-id>[/<issuer>/<version>]`: the certificates
/// an enrollment fetches, the issued one and its issuers), or for the
/// namespace's sealed encryption material a recovery opens its escrow with
/// ([`ndn_cert::enc_material`]: person and escrow key certificates, grant
/// sets and grants under `<ns>/32=enc`; sealed, but their names and counts
/// are visible to the first contact, ndn-link.md §13.3A). On a relay
/// (`relay`), only while the namespace's link policy still admits
/// enrollment links.
pub(crate) fn in_enrollment(
    keyring: &Keyring,
    namespaces: &[Name],
    name: &Name,
    relay: bool,
) -> bool {
    namespaces.iter().any(|ns| {
        if !name.has_prefix(ns) {
            return false;
        }
        let ctx = keyring.contexts().into_iter().find(|c| c.namespace() == ns);
        if relay && !ctx.as_ref().is_some_and(|c| c.admits_enrollment_links()) {
            return false;
        }
        name.has_prefix(&rdr_prefix(ns))
            || ctx.is_some_and(|c| c.ca_endpoints().iter().any(|ca| name.has_prefix(ca)))
            || is_key_or_certificate_name(&name.components()[ns.len()..])
            || ndn_cert::enc_material(ns, name).is_some()
    })
}

/// Whether `name` is permitted on a community relay's blind enrollment link for `ns`: trust context
/// (`32=trust-context`), CA endpoint (`<ns>/CA`), keys/certificates (`KEY`), sealed recovery escrow
/// material (`32=enc`), or pairing hint/introduction records under a device of `ns`
/// (`<ns>/<role>/<dev>/32=hint` or `32=intro`). Data-plane names (`32=obj`, `32=sync`, `32=pol`,
/// `32=acl`, `32=chan`, etc.) and names outside `ns` are always refused.
pub(crate) fn in_open_enrollment(ns: &Name, name: &Name) -> bool {
    if ns.is_empty() || !name.has_prefix(ns) || name.is_host_scoped() {
        return false;
    }
    let tail = &name.components()[ns.len()..];
    if name.has_prefix(&rdr_prefix(ns))
        || name.has_prefix(&ns.clone().append("CA"))
        || is_key_or_certificate_name(tail)
        || ndn_cert::enc_material(ns, name).is_some()
    {
        return true;
    }
    // Pairing hint or introduction record under a device of `ns`: `<ns>/<role>/<dev>/32=hint|intro/...`
    use ndn_packet::tlv_type::{KEYWORD, NAME_COMPONENT};
    tail.len() >= 3
        && tail[0].typ == NAME_COMPONENT
        && matches!(
            tail[0].value.as_ref(),
            b"admin" | b"member" | b"guest" | b"node"
        )
        && tail[1].typ == NAME_COMPONENT
        && tail[2].typ == KEYWORD
        && matches!(tail[2].value.as_ref(), b"hint" | b"intro")
}

/// Whether this device, running `ns`'s CA with a role that may not relay, admits the
/// enrollment link of key `peer` at its CA: a pairing code of `ns` is open, a recovery made here
/// lets devices ask again and the peer may be one (`may_ask`), or the CA keeps a
/// request a code made whose joiner named `peer` as its link key (§8.1).
pub(crate) fn ca_admits(
    codes: &dyn crate::introduce::PairingCodes,
    ns: &Name,
    peer: &KeyFingerprint,
    may_ask: bool,
) -> bool {
    codes.code_open_for(ns)
        || (may_ask && codes.asks_again_for(ns))
        || !codes.code_requests_for(ns, peer).is_empty()
}

/// Why a device running the CA of `ns` (one namespace or a list) takes no enrollment link of
/// a peer at it, and what to do (`enrollment-ca-no-open-code`).
fn no_open_code_text(ns: impl std::fmt::Display) -> String {
    format!(
        "this device runs {ns}'s CA but has no pairing code of it open and no pairing request \
         of yours from a code pending, and its role may not relay; make a pairing code on it and \
         pair again, or enroll over a relay of {ns}"
    )
}

/// The certificate that a recovery made for the key a device has, over a link for the news of
/// its person's trust context ([`Enrollment::News`]): the person had that device in their hand,
/// and it needs no pairing. Between a person's own devices alone, and one way: who has it
/// answers for the one key that this link's handshake proved, and for the CA's that made it;
/// who was cut off asks for its own. Judged at every packet by the version held then.
struct NewCertificate {
    namespace: Name,
    keyring: Arc<Keyring>,
    /// The peer's key names, each with the key of the CA that certified it again.
    of_peer: Vec<(Name, Name)>,
    /// This device's key, and its certificate's names as this link was made.
    own: Option<(Name, Vec<Name>)>,
}

/// `<key>/NDNCERT` and under it.
fn certificate_of(key: &Name, name: &Name) -> bool {
    let issuer = name.components().get(key.len());
    name.has_prefix(key)
        && issuer.is_some_and(|c| c.value == ndn_security::cert_name::NDNCERT_ISSUER.as_bytes())
}

impl NewCertificate {
    fn revoked(&self, name: &Name) -> bool {
        (self.keyring.held(&self.namespace)).is_none_or(|ctx| ctx.is_revoked(name))
    }

    /// Whether the peer may ask for `name`.
    fn gives(&self, name: &Name) -> bool {
        self.of_peer.iter().any(|(key, ca)| {
            (certificate_of(key, name) || name.has_prefix(ca))
                && !self.revoked(key)
                && !self.revoked(ca)
        })
    }

    /// Whether this device asks the peer for `name`: its own certificate doesn't hold any more.
    fn asks(&self, name: &Name) -> bool {
        self.own.as_ref().is_some_and(|(key, shown)| {
            let ca = self.namespace.clone().append("CA").append("KEY");
            (certificate_of(key, name) || name.has_prefix(&ca) && name.len() > ca.len())
                && !self.revoked(key)
                && (shown.is_empty() || shown.iter().any(|c| self.revoked(c)))
        })
    }
}

impl Judge<'_> {
    fn new_certificate(&self, ns: &Name, peer: &KeyFingerprint) -> NewCertificate {
        let own_devices = self.own_role_in(ns).is_some();
        let known = match own_devices {
            true => self.trust.known_certificates_of_key(peer),
            false => Vec::new(),
        };
        let ca = ns.clone().append("CA").append("KEY");
        let of_peer = (known.into_iter())
            .filter(|c| parse_device_key(ns, &c.name).is_some() && c.is_valid_now())
            .filter_map(|c| {
                let by = key_name_of(c.issuer.as_deref()?);
                by.has_prefix(&ca).then(|| (c.key_name(), by))
            })
            .collect();
        let own = (self.own_key.clone())
            .filter(|key| parse_device_key(ns, key).is_some())
            .map(|key| {
                let chain = self.trust.own_chain();
                let certs = chain.iter().filter_map(decode_certificate);
                let names = certs.filter(|c| c.name.has_prefix(ns));
                (key, names.map(|c| (*c.name).clone()).collect())
            });
        NewCertificate {
            namespace: ns.clone(),
            keyring: Arc::clone(self.keyring()),
            of_peer,
            own,
        }
    }
}

/// Which of a scope's filters asks [`AtCa::carries`].
#[derive(Clone, Copy)]
enum Filter {
    /// The scope's names: what crosses the link either way.
    Scope,
    /// The peer's Interests (`LinkScope::interests_in`), by name or by every delegation of
    /// their ForwardingHint.
    Interests,
}

/// The namespaces of an enrollment link this device admitted only as their CA's device
/// (§8.1), judged at every packet. While a code of the namespace is open, or devices may ask
/// again, the link carries its enrollment at the CA; while requests of the peer a code made are
/// kept, it carries what any of them allows: each one's status and the CA's own key and certificates (what validates
/// that status, approved or denied), and, unless it is denied, the NDNCERT exchange its polls
/// run (`<ns>/CA/NEW`, `<ns>/CA/CHALLENGE/…`, which the CA judges itself), the keys and
/// certificates of the keys the held context lists as the root device's or as the person
/// key's (what validates the grant SUCCESS carries; the root device, which runs the CA,
/// answers them) and the certificate of the key it requested, fetched hinted toward the CA.
/// No other key or certificate of the namespace: the CA device's role may not relay, and a
/// guessed device key name must not be answered from beyond it. Once neither holds for any
/// of them and the link relays no other namespace, the link is closed.
struct AtCa {
    namespaces: Vec<Name>,
    /// The link relays no namespace besides these: it ends with them.
    ends_link: bool,
    keyring: Arc<Keyring>,
    codes: Option<Arc<dyn crate::introduce::PairingCodes>>,
    peer: KeyFingerprint,
    end: Arc<LinkEnd>,
}

impl AtCa {
    /// Whether `filter` takes `name` for one of the namespaces that still admit the peer; with
    /// none left (and nothing else relayed) the link is ended.
    fn carries(&self, name: &Name, filter: Filter) -> bool {
        let Some(codes) = self.codes.as_deref() else {
            return self.none_left();
        };
        let mut held = false;
        for ns in &self.namespaces {
            let ns_only = std::slice::from_ref(ns);
            let open = codes.code_open_for(ns) || codes.asks_again_for(ns);
            held |= open;
            let at_ca = open
                && match filter {
                    Filter::Scope => in_enrollment(&self.keyring, ns_only, name, true),
                    Filter::Interests => at_ca_endpoint(&self.keyring, ns_only, name),
                };
            // Beside that, what a request of the peer's own needs.
            let carried = at_ca || {
                let requests = codes.code_requests_for(ns, &self.peer);
                held |= !requests.is_empty();
                requests.iter().any(|request| {
                    name.has_prefix(&request.status)
                        // The CA's own key and certificates: what validates the status answer
                        // (approved or denied) and the issued certificate.
                        || under_ca_key(&self.keyring, ns, name)
                        || request.poll.as_ref().is_some_and(|poll| {
                            name.has_prefix(&poll.new)
                                || name.has_prefix(&poll.challenge)
                                // The root device's and the person key's keys and
                                // certificates: what validates the person-key grant SUCCESS
                                // carries, which the joiner opens before its link is made again.
                                // No other key, no grant or grant set.
                                || validates_grant(&self.keyring, ns, name)
                                || match filter {
                                    Filter::Scope => name.has_prefix(&poll.key),
                                    // A hint delegation toward the CA: the Interest's name itself
                                    // is judged by the scope's names, which take the requested
                                    // key's alone.
                                    Filter::Interests => {
                                        at_ca_endpoint(&self.keyring, ns_only, name)
                                    }
                                }
                        })
                })
            };
            if carried {
                return true;
            }
        }
        if !held {
            return self.none_left();
        }
        false
    }

    /// No namespace of the link admits the peer any more: end the link when it relays none.
    fn none_left(&self) -> bool {
        if self.ends_link && !self.namespaces.is_empty() {
            self.end.end(|| {
                format!(
                    "{}: {}",
                    code::ENROLLMENT_CA_NO_OPEN_CODE,
                    no_open_code_text(list(&self.namespaces))
                )
            });
        }
        false
    }
}

/// Whether `name` is under `<endpoint>/KEY` of a CA endpoint `ns`'s held context lists: the CA's
/// own key and certificate names.
fn under_ca_key(keyring: &Keyring, ns: &Name, name: &Name) -> bool {
    let ctx = keyring.context_for(ns);
    ctx.namespace() == ns
        && ctx.ca_endpoints().iter().any(|ca| {
            name.has_prefix(ca)
                && name.components().get(ca.len()).is_some_and(|c| {
                    c.typ == ndn_packet::tlv_type::NAME_COMPONENT && c.value.as_ref() == b"KEY"
                })
        })
}

/// Whether `name` is, or is a certificate of, a key `ns`'s held context lists with
/// [`KeyRole::ROOT_DEVICE`] or [`KeyRole::PERSON_ENCRYPTION`]: what validates the person-key
/// grant an enrollment's SUCCESS carries (its signer's chain and the person key's).
fn validates_grant(keyring: &Keyring, ns: &Name, name: &Name) -> bool {
    use ndn_security::KeyRole;
    let ctx = keyring.context_for(ns);
    if ctx.namespace() != ns {
        return false;
    }
    let key = key_name_of(name);
    [KeyRole::ROOT_DEVICE, KeyRole::PERSON_ENCRYPTION]
        .into_iter()
        .any(|role| ctx.keys_with_role(role).any(|k| *k == key || k == name))
}

/// Whether `name` is under a CA endpoint the held context of one of
/// `namespaces` lists, while that context admits enrollment links: what an
/// enrollment link of a namespace whose CA runs on this device carries of
/// the peer's Interests (ndn-link.md §8.1), the CA being the endpoint's
/// only producer here.
pub(crate) fn at_ca_endpoint(keyring: &Keyring, namespaces: &[Name], name: &Name) -> bool {
    keyring.contexts().into_iter().any(|ctx| {
        namespaces.contains(ctx.namespace())
            && ctx.admits_enrollment_links()
            && ctx.ca_endpoints().iter().any(|ca| name.has_prefix(ca))
    })
}

/// Whether `name` is that of a record of `ns`'s CA for a pairing code: a device that is offered a
/// code over its enrollment link asks for it there, before it holds the namespace.
#[cfg(feature = "pairing")]
fn is_pairing_record(ns: &Name, name: &Name) -> bool {
    ndn_pair_code::parse_hint_name(name).is_some_and(|(ca, _)| ca == ns.clone().append("CA"))
}

#[cfg(not(feature = "pairing"))]
fn is_pairing_record(_: &Name, _: &Name) -> bool {
    false
}

/// Whether `name` is public key material of the namespace `ns`: its trust
/// context (and the context's RDR metadata), or a key or certificate name of
/// it ([`is_key_or_certificate_name`]).
pub(crate) fn public_key_material(ns: &Name, name: &Name) -> bool {
    name.has_prefix(&rdr_prefix(ns))
        || (name.has_prefix(ns) && is_key_or_certificate_name(&name.components()[ns.len()..]))
}

/// Whether a first contact's scope (its routes, and the namespace whose
/// public key material and sealed encryption material
/// ([`ndn_cert::enc_material`]) it carries once it is judged a relay of one
/// this device follows) carries `name`.
fn in_dialled(carried: &(Vec<Name>, Option<Arc<std::sync::OnceLock<Name>>>), name: &Name) -> bool {
    let (routes, relay) = carried;
    routes.iter().any(|r| name.has_prefix(r))
        || relay.as_ref().and_then(|r| r.get()).is_some_and(|ns| {
            public_key_material(ns, name) || ndn_cert::enc_material(ns, name).is_some()
        })
}

/// `KEY/<key-id>`, optionally followed by `<issuer>` and a typed version,
/// where `components` is the name under a namespace and `KEY` follows the
/// identity part at once: nothing (the root's), `CA` (the CA's), `32=enc`
/// (the person encryption key's, trust-context.md §3.3.14) or
/// `<role>/<device>` with a role of the namespace schema (a device's), every
/// other component before the version a generic one. Any other name that
/// spells a `KEY` component — the namespace's own data (`shared/KEY/a`), a
/// collection (`32=data/…`) — is no key name.
pub(crate) fn is_key_or_certificate_name(components: &[ndn_packet::NameComponent]) -> bool {
    use ndn_packet::tlv_type::{NAME_COMPONENT, VERSION};
    let generic = |c: &ndn_packet::NameComponent| c.typ == NAME_COMPONENT;
    let Some(key) = components
        .iter()
        .position(|c| generic(c) && c.value.as_ref() == b"KEY")
    else {
        return false;
    };
    let identity = &components[..key];
    let enc = ndn_packet::NameComponent::keyword(bytes::Bytes::from_static(b"enc"));
    let identity_shaped = match identity {
        [] => true,
        [only] if *only == enc => true,
        _ if !identity.iter().all(generic) => false,
        [ca] => ca.value.as_ref() == b"CA",
        [role, _device] => Role::ALL
            .iter()
            .any(|r| r.as_str().as_bytes() == role.value.as_ref()),
        _ => false,
    };
    let after = &components[key + 1..];
    identity_shaped
        && match after {
            [id] | [id, _] if after.iter().all(generic) => !id.value.is_empty(),
            [_, _, version] => after[..2].iter().all(generic) && version.typ == VERSION,
            _ => false,
        }
}

/// Whether `name` is a key or certificate name of some namespace: a `KEY`
/// component with the identity part before it and the key id (issuer,
/// version) after it of [`is_key_or_certificate_name`], under whatever prefix.
pub(crate) fn names_a_key(name: &Name) -> bool {
    let comps = name.components();
    comps.iter().enumerate().any(|(at, c)| {
        c.typ == ndn_packet::tlv_type::NAME_COMPONENT
            && c.value.as_ref() == b"KEY"
            && (at.saturating_sub(IDENTITY_PART_MAX)..=at)
                .any(|from| is_key_or_certificate_name(&comps[from..]))
    })
}

/// The most components an identity (`<role>/<device>`) has before `KEY` in a
/// key or certificate name under its namespace.
const IDENTITY_PART_MAX: usize = 2;

pub(crate) fn list(names: &[Name]) -> String {
    names
        .iter()
        .map(Name::to_string)
        .collect::<Vec<_>>()
        .join(", ")
}

/// The most characters of a name a peer sent that a refusal shows.
const RECEIVED_NAME_MAX: usize = 200;

/// A name a peer sent, as a refusal shows it: without control or invisible characters
/// (the peer chose it) and, when long, shortened with `…`.
fn received_name(name: &Name) -> String {
    bounded_text(&clean_text(&name.to_string()), RECEIVED_NAME_MAX)
}

/// A certificate of `ns` that is not named `<ns>/<role>/<device>/KEY/<key-id>/…`
/// identifies no device (`which` is [`code::NOT_DEVICE_CERTIFICATE`], or
/// [`code::FOREIGN_NOT_DEVICE_CERTIFICATE`] with `root`, the root certificate of a
/// namespace this device does not hold). It says the shape expected, the name the
/// certificate had, and what to do (ndn-link.md §7.1).
fn not_a_device_certificate(
    which: &str,
    certificate: &Name,
    ns: &Name,
    root: Option<&Name>,
) -> LinkDetail {
    let received = received_name(certificate);
    let expected = format!("{ns}/<role>/<device>");
    let whose = root.map_or_else(String::new, |root| {
        format!(", the namespace of its root {}", received_name(root))
    });
    let detail = LinkDetail::new(
        which,
        format!(
            "{received} is not a device certificate of {ns}{whose}. The shape expected is \
             /<namespace>/<role>/<device>, here {expected}: a device certificate is named \
             {expected}/KEY/<key-id>/<issuer>/<version>, the role being one component naming \
             what the device does there, such as member. Issue this device's certificate under \
             that shape, for example {ns}/member/<device>"
        ),
    )
    .with("certificate", &received)
    .with("namespace", ns)
    .with("expected", &expected);
    match root {
        Some(root) => detail.with("root", received_name(root)),
        None => detail,
    }
}

/// A peer's certificate `certificate` is outside its validity period: it
/// renews it.
fn certificate_expired(certificate: &Name) -> LinkDetail {
    LinkDetail::new(
        code::CERTIFICATE_EXPIRED,
        format!("its certificate {certificate} is outside its validity period (renew it)"),
    )
    .with("certificate", certificate)
}

/// A peer's certificate `certificate` is not signed by a key of `ns`.
fn certificate_unauthenticated(certificate: &Name, ns: &Name) -> LinkDetail {
    LinkDetail::new(
        code::CERTIFICATE_UNAUTHENTICATED,
        format!(
            "its certificate {certificate} is not signed by a key of {ns} (a DigestSha256 proves \
             integrity, not who made it)"
        ),
    )
    .with("certificate", certificate)
    .with("namespace", ns)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Only the shapes of a key or certificate name count: the root's
    /// (`KEY/…`), the CA's (`CA/KEY/…`) and a device's (`<role>/<device>/KEY/…`,
    /// a role of the namespace schema), each a key id, an issuer and a typed
    /// version after `KEY`. A name of the namespace's own data that spells a
    /// `KEY` component (`shared/KEY/a`) is no key name.
    #[test]
    fn only_the_shapes_of_key_and_certificate_names_are_key_names() {
        let under = |s: &str| n(s).components().to_vec();
        for name in [
            "/KEY/k",
            "/KEY/k/self",
            "/CA/KEY/ca/NA/v=5",
            "/member/laptop/KEY/1",
            "/node/hub/KEY/1/NDNCERT/v=1",
        ] {
            assert!(is_key_or_certificate_name(&under(name)), "{name}");
        }
        for name in [
            "/shared/KEY/a",
            "/photos/2024/KEY/x/y/v=1",
            "/member/laptop/KEY/1/NDNCERT/5",
            "/member/laptop/KEY",
            "/32=data/x/KEY/1",
        ] {
            assert!(!is_key_or_certificate_name(&under(name)), "{name}");
        }
    }
    use crate::grants::GrantRole;
    use crate::peer::{PeerSpec, RelaySource, RelayUse};
    use crate::serving::Quotas;
    use ndn_security::{AdvertisedRelay, Ed25519Signer, LinkPolicy, Signer, encode_cert_data};

    fn n(s: &str) -> Name {
        s.parse().unwrap()
    }

    fn keyring_with(ctx: SignedTrustContext) -> Keyring {
        let keyring = Keyring::new();
        keyring.adopt(Arc::new(ctx)).unwrap();
        keyring
    }

    #[test]
    fn an_enrollment_link_carries_only_the_enrollment() {
        let ctx = || {
            SignedTrustContext::hierarchical(n("/home"))
                .with_version(1)
                .with_ca_endpoint(n("/home/CA"))
        };
        let keyring = keyring_with(ctx());
        let ns = [n("/home")];
        let trust_context = rdr_prefix(&ns[0]).append("x");
        for (name, carried) in [
            (trust_context.clone(), true),
            (n("/home/CA/NEW"), true),
            (n("/home/CA/CHALLENGE/abc"), true),
            (n("/home/member/phone/KEY/k1/NDNCERT/v=1"), true),
            (n("/home/KEY/root"), true),
            (n("/home/member/phone/album"), false),
            (n("/home/node/relay/hello"), false),
            (n("/home/member/phone/KEY"), false),
            (n("/home/member/phone/files/KEY/a/b/c/d"), false),
            (
                n("/home/member/phone/32=log/home/32=data/diary/KEY/x/seq=3"),
                false,
            ),
            (
                n("/home/member/phone/32=log/home/32=data/diary/KEY/x"),
                false,
            ),
            (n("/home/32=data/KEY/x"), false),
            // The person key's certificate opens the pairing grant SUCCESS
            // carries; a recovery's escrow material is the namespace's sealed
            // grants, grant sets and escrow certificates (R53). Nothing else
            // under `<ns>/32=enc`.
            (n("/home/32=enc/KEY/0011223344556677"), true),
            (n("/home/32=enc/KEY/0011223344556677/NDNCERT/v=1"), true),
            (n("/home/32=enc/ESCROW/0011223344556677"), true),
            (n("/home/32=enc/ESCROW/0011223344556677/NDNCERT/v=1"), true),
            (n("/home/32=enc/32=grant/0011223344556677/32=set"), true),
            (n("/home/32=enc/32=grant/0011223344556677/32=set/v=1"), true),
            (
                n(
                    "/home/32=enc/32=grant/0011223344556677/%00%01%02%03%04%05%06%07%08%09%0A%0B%0C%0D%0E%0F",
                ),
                true,
            ),
            (n("/home/32=enc/32=grant/0011223344556677/short"), false),
            (
                n("/home/32=enc/32=grant/0011223344556677/32=set/v=1/x"),
                false,
            ),
            (n("/home/32=enc/other"), false),
            (n("/home/32=enc/32=grant/not-a-kid/32=set/v=1"), false),
            (n("/home/32=enc/32=grant/0011223344556677"), false),
            (n("/home/shared/x"), false),
            (n("/elsewhere/CA/NEW"), false),
        ] {
            for relay in [true, false] {
                assert_eq!(
                    in_enrollment(&keyring, &ns, &name, relay),
                    carried,
                    "{name} (relay: {relay})"
                );
            }
        }
        // A relay stops carrying enrollments once the namespace's link
        // policy turns enrollment links off.
        let off = keyring_with(ctx().with_link_policy(LinkPolicy {
            enrollment_links: false,
            ..LinkPolicy::default()
        }));
        assert!(!in_enrollment(&off, &ns, &n("/home/CA/NEW"), true));
        assert!(in_enrollment(&off, &ns, &n("/home/CA/NEW"), false));
    }

    /// SHAPES-R2R3 §2.5 step 3/4/7: a relay's enrollment link carries a
    /// pairing code's hint record `/<ns>/CA/32=hint/<T>` (it is under the CA
    /// endpoint) as well as NDNCERT, and nothing else of the namespace's
    /// `32=hint` family.
    #[test]
    fn a_relay_enrollment_link_carries_the_pairing_hint_under_the_ca_endpoint() {
        let keyring = keyring_with(
            SignedTrustContext::hierarchical(n("/home"))
                .with_version(1)
                .with_ca_endpoint(n("/home/CA")),
        );
        let ns = [n("/home")];
        for (name, carried) in [
            (n("/home/CA/32=hint/tok"), true),
            (n("/home/CA/INFO"), true),
            (n("/home/CA/NEW"), true),
            (n("/home/admin/laptop/32=hint/tok"), false),
        ] {
            assert_eq!(in_enrollment(&keyring, &ns, &name, true), carried, "{name}");
        }
    }

    /// Trust data: a keyring, this device's own chain, and at most one
    /// certificate of a peer's key it knows.
    struct Bare(Arc<Keyring>, Option<Certificate>, Vec<Bytes>);

    impl LinkTrust for Bare {
        fn keyring(&self) -> &Arc<Keyring> {
            &self.0
        }
        fn own_chain(&self) -> Vec<Bytes> {
            self.2.clone()
        }
        fn known_certificate(&self, _: &Name) -> Option<Certificate> {
            None
        }
        fn known_certificate_of_key(&self, fingerprint: &KeyFingerprint) -> Option<Certificate> {
            self.1
                .clone()
                .filter(|c| KeyFingerprint::of_ndn_key(&c.public_key) == *fingerprint)
        }
    }

    /// What a judge judges over.
    struct World {
        trust: Box<dyn LinkTrust>,
        peers: Peers,
        serve: ServePolicy,
        quotas: QuotaState,
        grants: Grants,
        departures: Departures,
        introductions: Option<Arc<dyn Introductions>>,
        pairing_codes: Option<Arc<dyn crate::introduce::PairingCodes>>,
        relinked: parking_lot::Mutex<std::collections::HashSet<PeerId>>,
        introduced:
            parking_lot::Mutex<std::collections::HashMap<PeerId, Vec<std::net::SocketAddr>>>,
        first_contacts: parking_lot::Mutex<
            std::collections::HashMap<PeerId, crate::introduce::FirstContactState>,
        >,
        followed_groups: parking_lot::Mutex<Vec<Name>>,
        own_key: Option<Name>,
        lines: Lines,
        news_need_proof: bool,
        /// Each judge is asked from another address.
        judges: std::sync::atomic::AtomicU32,
    }

    impl World {
        fn new(trust: impl LinkTrust, peers: Vec<PeerSpec>, serve: ServePolicy) -> Self {
            Self {
                trust: Box::new(trust),
                peers: Peers::new(peers),
                serve,
                quotas: QuotaState::default(),
                grants: Grants::default(),
                departures: Departures::default(),
                introductions: None,
                pairing_codes: None,
                relinked: Default::default(),
                introduced: Default::default(),
                first_contacts: Default::default(),
                followed_groups: Default::default(),
                own_key: None,
                lines: Lines::default(),
                news_need_proof: false,
                judges: Default::default(),
            }
        }

        fn judge(&self) -> Judge<'_> {
            Judge {
                trust: self.trust.as_ref(),
                relinked: &self.relinked,
                introduced: &self.introduced,
                first_contacts: &self.first_contacts,
                peers: &self.peers,
                serve: &self.serve,
                quotas: &self.quotas,
                grants: &self.grants,
                departures: &self.departures,
                introductions: self.introductions.clone(),
                pairing_codes: self.pairing_codes.clone(),
                followed_groups: &self.followed_groups,
                memory: None,
                own_key: self.own_key.clone(),
                lines: &self.lines,
                news_need_proof: self.news_need_proof,
                from: std::net::Ipv4Addr::from(
                    self.judges
                        .fetch_add(1, std::sync::atomic::Ordering::Relaxed),
                )
                .into(),
            }
        }
    }

    fn spec(key: Option<KeyFingerprint>, device: Option<&str>) -> PeerSpec {
        PeerSpec {
            label: "p".into(),
            key,
            device: device.map(n),
            persistent: false,
            ..PeerSpec::default()
        }
    }

    const THEIRS: KeyFingerprint = KeyFingerprint([7; 32]);

    fn decide(
        keyring: Keyring,
        peers: Vec<PeerSpec>,
        peer: Option<PeerId>,
        dialed: Option<PeerId>,
    ) -> Result<Admitted, Refusal> {
        let world = World::new(
            Bare(Arc::new(keyring), None, Vec::new()),
            peers,
            ServePolicy::Own,
        );
        decide_identified(
            &world.judge(),
            THEIRS,
            Err(Unidentified::NoCertificate),
            peer,
            dialed,
        )
    }

    fn now_ns() -> u64 {
        let since = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap();
        u64::try_from(since.as_nanos()).unwrap()
    }

    /// A certificate Data of `key` (a key name) for `public_key`, issued by
    /// `issuer`, valid from an hour ago for a day.
    async fn certificate(
        key: &Name,
        public_key: [u8; 32],
        issuer: &Ed25519Signer,
        issuer_id: &str,
    ) -> Bytes {
        let hour = 3_600_000_000_000;
        let name = ndn_security::cert_name::new_cert_name(key, issuer_id);
        encode_cert_data(
            &name,
            &public_key,
            issuer,
            now_ns() - hour,
            now_ns() + 24 * hour,
        )
        .await
        .unwrap()
    }

    /// A namespace as `ndn-cert` makes one: a root key with its self-signed
    /// certificate, and the CA (`<ns>/CA`) the root certified.
    struct Namespace {
        name: Name,
        root: Bytes,
        root_key: [u8; 32],
        ca: Ed25519Signer,
        ca_cert: Bytes,
    }

    async fn namespace(name: &str, seed: u8) -> Namespace {
        let name = n(name);
        let root = Ed25519Signer::from_seed(&[seed; 32], name.clone().append("KEY").append("root"));
        let root_cert = certificate(root.key_name(), root.public_key_bytes(), &root, "self").await;
        let ca = Ed25519Signer::from_seed(
            &[seed + 1; 32],
            name.clone().append("CA").append("KEY").append("ca"),
        );
        let ca_cert = certificate(ca.key_name(), ca.public_key_bytes(), &root, "NA").await;
        Namespace {
            name,
            root: root_cert,
            root_key: root.public_key_bytes(),
            ca,
            ca_cert,
        }
    }

    impl Namespace {
        fn root_fingerprint(&self) -> KeyFingerprint {
            KeyFingerprint::of_ndn_key(&self.root_key)
        }

        /// Its trust context, as a device holding it has it.
        fn context(&self) -> SignedTrustContext {
            let ctx = namespace_context(&self.name).unwrap().with_version(1);
            assert!(ctx.add_anchor(
                Certificate::decode(&Data::decode(self.root.clone()).unwrap()).unwrap()
            ));
            ctx
        }

        /// A device `/<ns>/<role>/<device>`: its link key and its
        /// certificate chain as it keeps it (its certificate, then its CA's).
        async fn device(&self, role: &str, device: &str, seed: u8) -> (PeerKey, Vec<Bytes>) {
            let name = self
                .name
                .clone()
                .append(role)
                .append(device)
                .append("KEY")
                .append("k");
            let key = Ed25519Signer::from_seed(&[seed; 32], name);
            let cert =
                certificate(key.key_name(), key.public_key_bytes(), &self.ca, "NDNCERT").await;
            let peer =
                PeerKey::from_spki(&ndn_security::spki::wrap_ed25519(&key.public_key_bytes()))
                    .unwrap();
            (peer, vec![cert, self.ca_cert.clone()])
        }
    }

    fn hello(certificates: Vec<Bytes>) -> LinkHello {
        LinkHello {
            certificates,
            ..LinkHello::default()
        }
    }

    /// A connection's binding value, for hellos without memberships.
    const CH: ChannelBinding = [0; 32];

    /// A relay holding `held` and linking with the certificate of
    /// `/a/node/relay` in `own`, under `serve`. Its namespace turns
    /// enrollment links off, so refusals are not softened into them.
    async fn relay(own: &Namespace, held: &[&Namespace], serve: ServePolicy) -> World {
        let keyring = Keyring::new();
        keyring
            .adopt(Arc::new(own.context().with_link_policy(LinkPolicy {
                enrollment_links: false,
                ..LinkPolicy::default()
            })))
            .unwrap();
        for ns in held {
            keyring.adopt(Arc::new(ns.context())).unwrap();
        }
        let (_, chain) = own.device("node", "relay", 90).await;
        World::new(Bare(Arc::new(keyring), None, chain), Vec::new(), serve)
    }

    /// A CA-endpoint membership of `key`'s link: `chain` (the CA's
    /// certificate first) bound by `signer` on `channel`.
    async fn ca_membership(
        signer: &Ed25519Signer,
        key: &PeerKey,
        channel: &ChannelBinding,
        chain: Vec<Bytes>,
    ) -> Membership {
        Membership::sign(signer, &key.fingerprint(), channel, chain)
            .await
            .unwrap()
    }

    fn ca_endpoints(admitted: &Admitted) -> Vec<Name> {
        admitted.ca.iter().map(|c| c.endpoint.clone()).collect()
    }

    /// A device of the namespace that shows, bound to this link, the key of
    /// a CA endpoint its context names (certified under its anchor, valid,
    /// unrevoked) is routed that endpoint; one bound to another connection,
    /// or by another key than the certificate's, is refused as for any
    /// membership.
    #[tokio::test]
    async fn a_full_link_proving_the_ca_key_routes_the_ca_endpoint() {
        let a = namespace("/a", 10).await;
        let world = relay(&a, &[], ServePolicy::Own).await;
        let judge = world.judge();
        let (key, chain) = a.device("admin", "laptop", 12).await;
        let ca_chain = vec![a.ca_cert.clone(), a.root.clone()];
        let mut shown = hello(chain.clone());
        shown.memberships = vec![ca_membership(&a.ca, &key, &CH, ca_chain.clone()).await];
        let admitted = judge.decide(&key, &shown, &CH, None).await.unwrap();
        assert_eq!(ca_endpoints(&admitted), [n("/a/CA")]);
        assert!(
            crate::routes::routes_for(&Peers::new(Vec::new()), &admitted, false, None)
                .iter()
                .any(|r| r.prefix == n("/a/CA") && r.cost == 0)
        );
        // Without it: the device name alone.
        let plain = judge
            .decide(&key, &hello(chain.clone()), &CH, None)
            .await
            .unwrap();
        assert!(plain.ca.is_empty());
        // Bound to another connection.
        shown.memberships = vec![ca_membership(&a.ca, &key, &[1; 32], ca_chain.clone()).await];
        let refusal = judge.decide(&key, &shown, &CH, None).await.err().unwrap();
        assert_eq!(refusal.reason, CloseReason::MembershipNotBound);
        // Signed by a key the CA certificate does not certify.
        let wrong = Ed25519Signer::from_seed(&[99; 32], a.ca.key_name().clone());
        shown.memberships = vec![ca_membership(&wrong, &key, &CH, ca_chain).await];
        let refusal = judge.decide(&key, &shown, &CH, None).await.err().unwrap();
        assert_eq!(refusal.reason, CloseReason::MembershipNotBound);
    }

    /// No route without the whole proof: a CA certificate the context
    /// revokes, one under another root than the context's anchor, or a CA
    /// key of an endpoint the context does not name routes nothing, and the
    /// device's link stays admitted by its own certificate.
    #[tokio::test]
    async fn a_ca_key_not_proven_under_the_held_context_routes_nothing() {
        let a = namespace("/a", 10).await;
        let (_, relay_chain) = a.device("node", "relay", 90).await;
        let (key, chain) = a.device("admin", "laptop", 12).await;
        let root = Ed25519Signer::from_seed(&[10; 32], n("/a/KEY/root"));
        let judged = |ctx: SignedTrustContext| {
            World::new(
                Bare(Arc::new(keyring_with(ctx)), None, relay_chain.clone()),
                Vec::new(),
                ServePolicy::Own,
            )
        };
        let cert_name = |wire: &Bytes| {
            Certificate::decode(&Data::decode(wire.clone()).unwrap())
                .unwrap()
                .name
        };

        // Revoked: a second CA key, certified by the root, then revoked.
        let ca2 = Ed25519Signer::from_seed(&[44; 32], n("/a/CA/KEY/ca2"));
        let ca2_cert = certificate(ca2.key_name(), ca2.public_key_bytes(), &root, "NA").await;
        let world = judged(a.context().with_revocation((*cert_name(&ca2_cert)).clone()));
        let mut shown = hello(chain.clone());
        shown.memberships =
            vec![ca_membership(&ca2, &key, &CH, vec![ca2_cert.clone(), a.root.clone()]).await];
        let admitted = world.judge().decide(&key, &shown, &CH, None).await.unwrap();
        assert!(admitted.ca.is_empty(), "a revoked CA certificate");
        // Not revoked, it is proven.
        let world = judged(a.context());
        let admitted = world.judge().decide(&key, &shown, &CH, None).await.unwrap();
        assert_eq!(ca_endpoints(&admitted), [n("/a/CA")]);

        // Another root's certificate of a key named under the CA endpoint.
        let other = Ed25519Signer::from_seed(&[77; 32], n("/a/KEY/root"));
        let other_root =
            certificate(other.key_name(), other.public_key_bytes(), &other, "self").await;
        let evil = Ed25519Signer::from_seed(&[78; 32], n("/a/CA/KEY/evil"));
        let evil_cert = certificate(evil.key_name(), evil.public_key_bytes(), &other, "NA").await;
        shown.memberships =
            vec![ca_membership(&evil, &key, &CH, vec![evil_cert, other_root]).await];
        let admitted = world.judge().decide(&key, &shown, &CH, None).await.unwrap();
        assert!(admitted.ca.is_empty(), "a CA certificate of another root");

        // A context that names no CA endpoint.
        let bare = SignedTrustContext::hierarchical(n("/a"))
            .with_schema_blobs(ndn_cert::namespace_schema(&n("/a")).unwrap().blobs())
            .unwrap()
            .schema_authoritative()
            .with_version(1);
        assert!(
            bare.add_anchor(Certificate::decode(&Data::decode(a.root.clone()).unwrap()).unwrap())
        );
        let world = judged(bare);
        shown.memberships =
            vec![ca_membership(&a.ca, &key, &CH, vec![a.ca_cert.clone(), a.root.clone()]).await];
        let admitted = world.judge().decide(&key, &shown, &CH, None).await.unwrap();
        assert!(admitted.ca.is_empty(), "no CA endpoint in the context");
    }

    /// Under the default policy a relay serves the devices of its own
    /// namespace only: one of a namespace it holds but holds no certificate
    /// in, or of one it does not hold, is refused as not served, saying
    /// whom it serves.
    #[tokio::test]
    async fn own_serves_only_the_namespaces_this_device_is_in() {
        let (a, b, c) = (
            namespace("/a", 10).await,
            namespace("/b", 20).await,
            namespace("/c", 30).await,
        );
        let world = relay(&a, &[&b], ServePolicy::Own).await;
        let judge = world.judge();

        let (key, chain) = a.device("member", "laptop", 12).await;
        let admitted = judge.decide(&key, &hello(chain), &CH, None).await.unwrap();
        assert!(admitted.quota.is_none());
        assert_eq!(admitted.identity().unwrap().device, n("/a/member/laptop"));

        let (key, chain) = b.device("member", "phone", 22).await;
        let refusal = judge
            .decide(&key, &hello(chain), &CH, None)
            .await
            .err()
            .unwrap();
        assert_eq!(
            refusal.reason,
            CloseReason::NotServed,
            "{}",
            refusal.detail.text
        );
        assert!(
            refusal.detail.is(code::NOT_SERVED_UNCERTIFIED),
            "{:?}",
            refusal.detail
        );
        assert_eq!(refusal.detail.param("own"), Some("/a"));

        let (key, mut chain) = c.device("member", "phone", 32).await;
        chain.push(c.root.clone());
        let refusal = judge
            .decide(&key, &hello(chain), &CH, None)
            .await
            .err()
            .unwrap();
        assert_eq!(
            refusal.reason,
            CloseReason::NotServed,
            "{}",
            refusal.detail.text
        );
        assert!(
            refusal.detail.is(code::NOT_SERVED_OWN),
            "{:?}",
            refusal.detail
        );
        assert_eq!(
            refusal.detail.param("root"),
            Some(c.root_fingerprint().to_string().as_str())
        );
    }

    /// A grant in force for `key`, for `namespaces`, for an hour.
    fn granted(key: &PeerKey, namespaces: &[&str], role: GrantRole) -> Grant {
        Grant {
            key: key.fingerprint(),
            namespaces: namespaces.iter().map(|s| n(s)).collect(),
            role,
            folder: n("/a/32=data/notes"),
            until: Some(std::time::SystemTime::now() + std::time::Duration::from_secs(3600)),
        }
    }

    /// Where `own` refuses a device of a held namespace it has no certificate
    /// in, a grant of the device's key serves it in the namespaces the grant
    /// lists — by key and namespace both: another key of the namespace, the
    /// same key presenting another namespace, and a device of a namespace
    /// this device does not hold (served by its own root's certificate) are
    /// refused, whatever the grant lists. Only the granted identities are
    /// admitted, under the default quotas.
    #[tokio::test]
    async fn a_grant_serves_its_key_in_its_namespaces_where_own_refuses_and_no_other() {
        let (a, b, c, d) = (
            namespace("/a", 10).await,
            namespace("/b", 20).await,
            namespace("/c", 30).await,
            namespace("/d", 40).await,
        );
        let world = relay(&a, &[&b, &c], ServePolicy::Own).await;
        let judge = world.judge();
        let (bob, bob_chain) = b.device("member", "phone", 22).await;
        let (carol, carol_chain) = b.device("member", "tablet", 23).await;

        // No grant: refused, and told that an invitation grants a link.
        let refusal = judge
            .decide(&bob, &hello(bob_chain.clone()), &CH, None)
            .await
            .err()
            .unwrap();
        assert!(
            refusal.detail.is(code::NOT_SERVED_UNCERTIFIED),
            "{:?}",
            refusal.detail
        );
        assert!(
            refusal.detail.text.contains("inviting you"),
            "{}",
            refusal.detail.text
        );

        // Granted: served, as the granted namespace's person only, within quotas.
        world.grants.put(granted(&bob, &["/b"], GrantRole::Writer));
        let admitted = judge
            .decide(&bob, &hello(bob_chain.clone()), &CH, None)
            .await
            .unwrap();
        assert_eq!(admitted.identities.len(), 1);
        assert_eq!(admitted.identity().unwrap().device, n("/b/member/phone"));
        assert_eq!(
            admitted.grant.as_ref().map(|g| g.key),
            Some(bob.fingerprint())
        );
        assert!(
            admitted.quota.as_ref().is_some_and(|q| q.limits.is_some()),
            "a grant link is under the default quotas"
        );
        assert!(judge.admission_for(&admitted).scope.is_some());

        // Another key of the same namespace gets nothing from Bob's grant.
        let refusal = judge
            .decide(&carol, &hello(carol_chain), &CH, None)
            .await
            .err()
            .unwrap();
        assert_eq!(
            refusal.reason,
            CloseReason::NotServed,
            "{}",
            refusal.detail.text
        );
        assert!(refusal.detail.is(code::NOT_SERVED_UNCERTIFIED));

        // The grant lists another namespace than the one Bob's certificate is
        // of: refused, and the refusal names the grant.
        world.grants.put(granted(&bob, &["/c"], GrantRole::Writer));
        let refusal = judge
            .decide(&bob, &hello(bob_chain), &CH, None)
            .await
            .err()
            .unwrap();
        assert!(
            refusal
                .detail
                .causes
                .iter()
                .any(|c| c.is(code::GRANT_UNMATCHED)),
            "{:?}",
            refusal.detail
        );

        // A device of a namespace this device does not hold is served by its
        // own root's certificate only; a grant listing the namespace does not
        // serve it.
        let (dan, mut dan_chain) = d.device("member", "phone", 42).await;
        dan_chain.push(d.root.clone());
        world.grants.put(granted(&dan, &["/d"], GrantRole::Writer));
        let refusal = judge
            .decide(&dan, &hello(dan_chain), &CH, None)
            .await
            .err()
            .unwrap();
        assert!(
            refusal.detail.is(code::NOT_SERVED_OWN),
            "{:?}",
            refusal.detail
        );
    }

    /// R12 H1 + M2: a grant link's scope bounds what its member may ask (its own bucket of
    /// Interests below the frames'), the data layer's asks (a class of rated names of their
    /// own) and the bytes this device answers it.
    #[tokio::test]
    async fn a_grant_links_scope_bounds_its_asks_its_interests_and_what_it_is_answered() {
        use crate::policy::{DATA_ASKS, GRANT_ANSWERED, GRANT_INTERESTS};
        let (a, b) = (namespace("/a", 10).await, namespace("/b", 20).await);
        let world = relay(&a, &[&b], ServePolicy::Own).await;
        let judge = world.judge();
        let (bob, chain) = b.device("member", "phone", 22).await;
        world.grants.put(granted(&bob, &["/b"], GrantRole::Writer));
        let admitted = judge.decide(&bob, &hello(chain), &CH, None).await.unwrap();
        let scope = judge.admission_for(&admitted).scope.unwrap();
        let same = |got: Option<ndn_face_quic::RateLimit>, want: ndn_face_quic::RateLimit| {
            got.is_some_and(|g| (g.burst, g.per_sec) == (want.burst, want.per_sec))
        };
        assert!(
            same(scope.interests, GRANT_INTERESTS),
            "a grant link's Interests have no bucket of their own below its frames'"
        );
        assert!(
            same(scope.answered, GRANT_ANSWERED),
            "what this device answers a grant link's member is not bounded"
        );
        let rated_for = |name: &str| {
            let name = n(name);
            scope.rated.iter().position(|class| (class.names)(&name))
        };
        let grant_ask = rated_for("/a/member/laptop/32=grant/abc");
        assert!(
            grant_ask.is_some(),
            "grant asks are not rated in a class of their own"
        );
        assert_eq!(
            scope.rated[grant_ask.unwrap()].rate.burst,
            DATA_ASKS.burst,
            "the class takes the data asks' rate"
        );
        assert_eq!(rated_for("/a/member/laptop/32=log/abc"), None);
        assert_eq!(rated_for("/b/member/phone/seal"), None);
    }

    /// After a recovery the recovered device and every other one hold versions in which the other's
    /// certificate doesn't stand. Each links with the other for the trust context alone, whoever
    /// dialled, and as nobody.
    #[tokio::test]
    async fn devices_on_two_sides_of_a_recovery_link_for_the_trust_context_alone() {
        let (old, new) = (namespace("/a", 10).await, namespace("/a", 40).await);
        let (hub, hub_chain) = old.device("node", "hub", 21).await;
        let (desk, desk_chain) = new.device("admin", "desk", 22).await;
        let (_, own) = old.device("member", "laptop", 23).await;
        let entry = |device: &str| PeerSpec {
            endpoints: vec!["127.0.0.1:1".into()],
            ..spec(None, Some(device))
        };
        // The recovered device's version: the old authority is revoked, the old root still
        // known, as a kit's version keeps it.
        let revoked = || old.context().with_revocation(n("/a/CA/KEY/ca"));
        let worlds = [
            (revoked(), &hub, hub_chain, "/a/node/hub"),
            (old.context(), &desk, desk_chain, "/a/admin/desk"),
        ];
        for (ctx, peer, chain, name) in worlds {
            let keyring = Arc::new(keyring_with(ctx));
            let trust = || Bare(Arc::clone(&keyring), None, own.clone());
            let world = World::new(trust(), vec![entry(name)], ServePolicy::Own);
            let stranger = World::new(trust(), Vec::new(), ServePolicy::Own);
            for (world, dialed) in [(&world, Some(PeerId(0))), (&world, None), (&stranger, None)] {
                let judge = world.judge();
                let admitted = judge
                    .decide(peer, &hello(chain.clone()), &CH, dialed)
                    .await
                    .unwrap_or_else(|r| panic!("{name}: {}", r.detail.text));
                assert_eq!(admitted.enrollment, Some(Enrollment::News(n("/a"), None)));
                assert!(admitted.identities.is_empty() && admitted.proved.is_empty());
                let admission = judge.admission_for(&admitted);
                assert!(!admission.channel.carry);
                let scope = admission.scope.expect("bounded");
                let news = rdr_prefix(&n("/a"));
                let within = scope.answers_in.as_ref().expect("bounded");
                assert!(within.asked);
                let taken = &within.names;
                for version in [
                    news.clone().append_version(9),
                    n("/a/32=trust-context/32=sync/x/seg=9"),
                ] {
                    assert!((scope.names)(&version) && taken(&version), "{version}");
                }
                // Asked, this device says which version is its newest; it
                // takes nobody's word for theirs.
                let pointer = rdr_metadata_name(&n("/a"))
                    .append_version(1)
                    .append_segment(0);
                assert!((scope.names)(&pointer) && !taken(&pointer));
                for other in [
                    "/a/32=obj/x",
                    "/a/CA/NEW",
                    "/a/admin/desk/KEY/k",
                    "/a/32=enc/KEY/0011223344556677",
                    "/b/32=trust-context/v=1",
                ] {
                    assert!(!(scope.names)(&n(other)), "{other} crosses");
                }
            }
        }
    }

    /// ok7-1: over the link for the news alone a device asks for the certificate the recovery made
    /// for the key it proved, and for its CA's; the one who has it answers that, and asks for
    /// nothing of the kind. Not for another key's, nor anything else of the CA's or the device's;
    /// not by another person's device; and not once the key is revoked by name.
    #[tokio::test]
    async fn ok7_a_devices_new_certificate_crosses_the_link_for_the_news() {
        let (old, new) = (namespace("/a", 10).await, namespace("/a", 40).await);
        let new = Namespace {
            ca: Ed25519Signer::from_seed(&[44; 32], n("/a/CA/KEY/new")),
            ..new
        };
        let (tablet, chain) = old.device("member", "tablet", 21).await;
        let (_, again) = new.device("member", "tablet", 21).await;
        let (desk, desk_chain) = new.device("admin", "desk", 22).await;
        let cert = |c: &Bytes| Certificate::decode(&Data::decode(c.clone()).unwrap()).unwrap();
        let recovered = || new.context().with_revocation(n("/a/CA/KEY/ca"));
        let its = "/a/member/tablet/KEY/k/NDNCERT";
        let of_ca = "/a/CA/KEY/new/NA";
        let never = [
            "/a/member/tablet/KEY/k",
            "/a/member/tablet/KEY/other/NDNCERT/v=1",
            "/a/member/tablet/32=obj",
            "/a/member/phone/KEY/k/NDNCERT/v=1",
            "/a/CA/NEW",
            "/a/CA/KEY",
            "/a/32=enc/KEY/00/NDNCERT/v=1",
        ];

        // On the desk that recovered. Its own certificate, of the new CA; or another person's.
        let elsewhere = namespace("/b", 60)
            .await
            .device("admin", "desk", 22)
            .await
            .1;
        for (own, known, revoked, gives) in [
            (&desk_chain, Some(&again[0]), None, true),
            (&desk_chain, Some(&chain[0]), None, false),
            (&desk_chain, None, None, false),
            (
                &desk_chain,
                Some(&again[0]),
                Some("/a/member/tablet/KEY/k"),
                false,
            ),
            (&elsewhere, Some(&again[0]), None, false),
        ] {
            let keyring = Arc::new(keyring_with(recovered()));
            let trust = Bare(Arc::clone(&keyring), known.map(cert), own.clone());
            let world = World::new(trust, Vec::new(), ServePolicy::Own);
            let judge = world.judge();
            let news = Admitted::for_news(tablet.fingerprint(), None, n("/a"), None);
            let scope = judge.admission_for(&news).scope.unwrap();
            if let Some(revoked) = revoked {
                let next = recovered().with_revocation(n(revoked)).with_version(2);
                keyring.adopt_update(Arc::new(next)).unwrap();
            }
            let heard = &scope.interests_in.as_ref().unwrap().names;
            let taken = &scope.answers_in.as_ref().unwrap().names;
            for name in [its, &format!("{its}/v=9"), &format!("{of_ca}/v=9")] {
                let name = n(name);
                let crosses = ((scope.names)(&name) && heard(&name), taken(&name));
                assert_eq!(crosses, (gives, false), "{name}");
            }
            for name in never.map(n) {
                assert!(!heard(&name) && !taken(&name), "{name}");
            }
        }

        // On the tablet: only once the version that ends its certificate is held.
        let keyring = Arc::new(keyring_with(old.context()));
        let trust = Bare(Arc::clone(&keyring), None, chain.clone());
        let mut world = World::new(trust, Vec::new(), ServePolicy::Own);
        world.own_key = Some(n("/a/member/tablet/KEY/k"));
        let judge = world.judge();
        let news = Admitted::for_news(desk.fingerprint(), None, n("/a"), None);
        let scope = judge.admission_for(&news).scope.unwrap();
        let heard = &scope.interests_in.as_ref().unwrap().names;
        let asked = &scope.answers_in.as_ref().unwrap().names;
        let theirs = [n(its), n(&format!("{its}/v=9")), n(&format!("{of_ca}/v=9"))];
        for cut_off in [false, true] {
            if cut_off {
                let next = old
                    .context()
                    .with_revocation(n("/a/CA/KEY/ca"))
                    .with_version(2);
                keyring.adopt_update(Arc::new(next)).unwrap();
            }
            for name in &theirs {
                let crosses = ((scope.names)(name) && asked(name), heard(name));
                assert_eq!(crosses, (cut_off, false), "{name}");
            }
            for name in never.map(n) {
                assert!(!heard(&name) && !asked(&name), "{name}");
            }
        }
        let next = old
            .context()
            .with_revocation(n("/a/CA/KEY/ca"))
            .with_version(3);
        let next = next.with_revocation(n("/a/member/tablet/KEY/k"));
        keyring.adopt_update(Arc::new(next)).unwrap();
        assert!(!theirs.iter().any(asked), "a revoked key asks for nothing");
    }

    /// A device that has taken the recovery shows no certificate until it is paired again. Who
    /// has an entry with its key and dials it, as a laptop its Hub, still gets the news of it; an
    /// entry without a key, which anybody at the address would meet, gives none.
    #[tokio::test]
    async fn a_device_that_took_the_recovery_gives_its_news_with_no_certificate() {
        let a = namespace("/a", 10).await;
        let (hub, _) = a.device("node", "hub", 21).await;
        let (_, own) = a.device("member", "laptop", 22).await;
        for (key, gives) in [(Some(hub.fingerprint()), true), (None, false)] {
            let trust = Bare(Arc::new(keyring_with(a.context())), None, own.clone());
            let entry = PeerSpec {
                remembered: key.is_some(),
                ..spec(key, Some("/a/node/hub"))
            };
            let world = World::new(trust, vec![entry], ServePolicy::Own);
            let (judge, hello) = (world.judge(), hello(Vec::new()));
            let decided = judge.decide(&hub, &hello, &CH, Some(PeerId(0))).await;
            let news = decided.is_ok_and(|a| a.enrollment == Some(Enrollment::News(n("/a"), None)));
            assert_eq!(news, gives);
        }
    }

    /// Who recovered dials its Hub by the entry the trust context makes, which expects its key.
    /// The Hub took the first version and shows no certificate: that link routes none of its
    /// names, or the new certificate's Interests go to the old Hub. A computer that recovered
    /// from nothing knows no certificate of it. Where nobody recovered, or the one known is no
    /// revoked CA's, it is linked with as before.
    #[tokio::test]
    async fn a_hub_dialled_by_its_key_after_a_recovery_is_no_full_link() {
        let a = namespace("/a", 10).await;
        let (hub, chain) = a.device("node", "hub", 21).await;
        let (_, own) = a.device("admin", "desk", 22).await;
        let known = Certificate::decode(&Data::decode(chain[0].clone()).unwrap()).unwrap();
        let revoking = |ca: &str| a.context().with_revocation(n(ca));
        for (ctx, known, news) in [
            (revoking("/a/CA/KEY/ca"), Some(&known), true),
            (a.context(), Some(&known), false),
            // Paired again since the recovery, and its certificate lapsed.
            (revoking("/a/CA/KEY/old"), Some(&known), false),
            (revoking("/a/CA/KEY/old"), None, true),
        ] {
            let trust = Bare(Arc::new(keyring_with(ctx)), known.cloned(), own.clone());
            let entry = spec(Some(hub.fingerprint()), Some("/a/node/hub"));
            let world = World::new(trust, vec![entry], ServePolicy::Own);
            let (judge, hello) = (world.judge(), hello(Vec::new()));
            let decided = judge.decide(&hub, &hello, &CH, Some(PeerId(0))).await;
            let link = decided.unwrap_or_else(|e| panic!("{}", e.detail.text));
            let is = news.then(|| Enrollment::News(n("/a"), None));
            assert_eq!(link.enrollment, is);
        }
    }

    /// A Hub that has taken the first of a recovery's versions has no certificate left, and nobody
    /// it serves. Who recovered dials it, and the rest of the versions reach it; a new computer
    /// with no certificate, which recovers through it, reads them there. Without a recovery it
    /// refuses both as before, and so does who only follows them.
    #[tokio::test]
    async fn a_hub_cut_off_by_a_recovery_takes_the_versions_after_it() {
        let a = namespace("/a", 40).await;
        let (desk, chain) = a.device("admin", "desk", 22).await;
        let recovered = a.context().with_revocation(n("/a/CA/KEY/old"));
        let again = a.context().with_revocation(n("/a/CA/KEY/old"));
        for (ctx, key, cut_off) in [
            (recovered, "/a/node/hub/KEY/1", true),
            (again, "/b/node/hub/KEY/1", false),
            (a.context(), "/a/node/hub/KEY/1", false),
        ] {
            let trust = Bare(Arc::new(keyring_with(ctx)), None, Vec::new());
            let mut world = World::new(trust, Vec::new(), ServePolicy::Own);
            world.own_key = Some(n(key));
            let judge = world.judge();
            for (shows, refused) in [
                (chain.clone(), CloseReason::NotServed),
                (Vec::new(), CloseReason::Unrecognized),
            ] {
                match judge.decide(&desk, &hello(shows), &CH, None).await {
                    Ok(admitted) => {
                        assert!(cut_off, "a follower gives news to nobody it doesn't serve");
                        assert_eq!(admitted.enrollment, Some(Enrollment::News(n("/a"), None)));
                        assert!(admitted.identities.is_empty() && admitted.peer.is_none());
                    }
                    Err(refusal) => {
                        assert!(!cut_off, "{}", refusal.detail.text);
                        assert_eq!(refusal.reason, refused);
                    }
                }
            }
        }
    }

    /// A device whose certificate a recovery ended still looks for its own person's devices, and for
    /// nobody else's; one removed doesn't, nor one that no recovery cut off.
    #[tokio::test]
    async fn only_a_device_cut_off_by_a_recovery_may_come_back() {
        let a = namespace("/a", 40).await;
        let own = "/a/member/laptop/KEY/1";
        let recovered = || a.context().with_revocation(n("/a/CA/KEY/old"));
        for (ctx, key, may) in [
            (recovered(), own, true),
            (recovered().with_revocation(n(own)), own, false),
            (recovered(), "/b/member/laptop/KEY/1", false),
            (a.context(), own, false),
        ] {
            let trust = Bare(Arc::new(keyring_with(ctx)), None, Vec::new());
            let mut world = World::new(trust, Vec::new(), ServePolicy::Own);
            world.own_key = Some(n(key));
            assert_eq!(world.judge().may_come_back_to(&n("/a")), may, "{key}");
            assert!(!world.judge().may_come_back_to(&n("/b")));
        }
    }

    /// The news go to a device revoked itself if its authority is revoked too, as a recovery does
    /// it, and to no device removed for itself, nor in place of the device an entry names.
    #[tokio::test]
    async fn a_removed_device_and_one_in_anothers_place_get_no_news() {
        let a = namespace("/a", 10).await;
        let (phone, chain) = a.device("member", "phone", 21).await;
        let ca = || a.context().with_revocation(n("/a/CA/KEY/ca"));
        let certificate = decode_with_data(&chain[0]).unwrap().1;
        for (ctx, cut_off) in [(ca(), true), (a.context(), false)] {
            let ctx = Arc::new(keyring_with(ctx.with_revocation(certificate.key_name())));
            let shown = Bare(Arc::clone(&ctx), None, Vec::new());
            let known = Bare(ctx, Some(certificate.clone()), Vec::new());
            for trust in [shown, known] {
                let world = World::new(trust, Vec::new(), ServePolicy::Own);
                let judge = world.judge();
                match judge.decide(&phone, &hello(chain.clone()), &CH, None).await {
                    Ok(admitted) => {
                        assert!(cut_off, "a removed device gets the news");
                        let news = Some(Enrollment::News(n("/a"), None));
                        assert_eq!(admitted.enrollment, news);
                        assert!(!judge.rests_on_key(&admitted));
                    }
                    Err(refused) => {
                        assert!(!cut_off, "{}", refused.detail.text);
                        assert_eq!(refused.reason, CloseReason::Revoked);
                    }
                }
            }
        }
        for entry in [spec(Some(THEIRS), None), spec(None, Some("/a/node/hub"))] {
            let trust = Bare(Arc::new(keyring_with(ca())), None, Vec::new());
            let world = World::new(trust, vec![entry], ServePolicy::Own);
            let (judge, hello) = (world.judge(), hello(chain.clone()));
            let refused = judge.decide(&phone, &hello, &CH, Some(PeerId(0))).await;
            assert!(refused.is_err(), "in another's place");
        }
    }

    /// Which links carry channel frames (ndn-link.md §17A): an own namespace's
    /// admin, member and node on a full link, with no quota; a guest, a relay's
    /// stranger, an enrollment link and an unidentified peer, not at all; a grant
    /// link under its namespace's fair share, which its links share.
    #[tokio::test]
    async fn admission_for_decides_which_links_carry_channel_frames() {
        let (a, b) = (namespace("/a", 10).await, namespace("/b", 20).await);
        let world = relay(&a, &[&b], ServePolicy::Own).await;
        let judge = world.judge();

        for (role, device, seed) in [
            ("admin", "laptop", 21),
            ("member", "phone", 22),
            ("node", "vps", 24),
        ] {
            let (key, chain) = a.device(role, device, seed).await;
            let admitted = judge.decide(&key, &hello(chain), &CH, None).await.unwrap();
            let channel = judge.admission_for(&admitted).channel;
            assert!(channel.carry, "an own namespace's {role} carries channels");
            assert!(
                channel.quota.is_none(),
                "and takes no quota: the link's congestion control decides"
            );
        }

        let (guest, chain) = a.device("guest", "tablet", 23).await;
        let admitted = judge
            .decide(&guest, &hello(chain), &CH, None)
            .await
            .unwrap();
        let channel = judge.admission_for(&admitted).channel;
        assert!(
            !channel.carry && channel.quota.is_none(),
            "a guest is no space member"
        );

        // Two grant links of one namespace: carried, under one pool.
        let (bob, bob_chain) = b.device("member", "phone", 25).await;
        let (carol, carol_chain) = b.device("member", "tablet", 26).await;
        world.grants.put(granted(&bob, &["/b"], GrantRole::Writer));
        world
            .grants
            .put(granted(&carol, &["/b"], GrantRole::Reader));
        let bob_link = judge
            .decide(&bob, &hello(bob_chain), &CH, None)
            .await
            .unwrap();
        let carol_link = judge
            .decide(&carol, &hello(carol_chain), &CH, None)
            .await
            .unwrap();
        let (bob_channel, carol_channel) = (
            judge.admission_for(&bob_link).channel,
            judge.admission_for(&carol_link).channel,
        );
        assert!(bob_channel.carry && carol_channel.carry);
        let (bob_pool, carol_pool) = (bob_channel.quota.unwrap(), carol_channel.quota.unwrap());
        assert_eq!(bob_pool.capacity(), ndn_face_quic::FAIR_CAPACITY);
        let member = bob_pool.join();
        assert!(member.admit(ndn_face_quic::Flow::Tx, 1).is_ok());
        assert_eq!(
            carol_pool.active(),
            1,
            "the namespace's links count against one pool"
        );

        // A relay's stranger (a device of a namespace it serves under quotas).
        let open = relay(
            &a,
            &[&b],
            ServePolicy::Open {
                quotas: Quotas::default(),
            },
        )
        .await;
        let (stranger, chain) = b.device("member", "watch", 27).await;
        let admitted = open
            .judge()
            .decide(&stranger, &hello(chain), &CH, None)
            .await
            .unwrap();
        assert!(admitted.quota.as_ref().is_some_and(|q| q.limits.is_some()));
        let channel = open.judge().admission_for(&admitted).channel;
        assert!(
            !channel.carry && channel.quota.is_none(),
            "a stranger's quota link carries none"
        );

        // A device with no certificate gets an enrollment link; a key expected
        // alone is unidentified: neither carries.
        let (_, own) = a.device("node", "laptop", 90).await;
        let enrolling = World::new(
            Bare(Arc::new(keyring_with(a.context())), None, own),
            Vec::new(),
            ServePolicy::Own,
        );
        let (newcomer, _) = a.device("member", "new", 28).await;
        let judge = enrolling.judge();
        let admitted = judge
            .decide(&newcomer, &hello(Vec::new()), &CH, None)
            .await
            .unwrap();
        assert!(admitted.enrollment.is_some());
        let channel = judge.admission_for(&admitted).channel;
        assert!(!channel.carry && channel.quota.is_none());
        let unidentified = Admitted {
            fingerprint: newcomer.fingerprint(),
            identities: Vec::new(),
            proved: Vec::new(),
            peer: None,
            enrollment: None,
            quota: None,
            quotas: Vec::new(),
            grant: None,
            follows: Vec::new(),
            ca: Vec::new(),
            end: Arc::default(),
            reads_only: false,
        };
        assert!(!judge.admission_for(&unidentified).channel.carry);
    }

    /// R12 L2(a): a guest of a namespace this device holds a certificate in is not
    /// "own namespace, never limited": its link takes the grant link's rates and bounds
    /// (frames, bytes, Interests, what it is answered, the ask classes), as a granted
    /// person's does, and carries every name as before; a member's link has none.
    #[tokio::test]
    async fn a_guest_of_an_own_namespace_takes_grant_style_limits_and_a_member_none() {
        use crate::policy::{GRANT_ANSWERED, GRANT_FRAMES, GRANT_INTERESTS};
        let a = namespace("/a", 10).await;
        let world = relay(&a, &[], ServePolicy::Own).await;
        let judge = world.judge();

        let (member, chain) = a.device("member", "phone", 22).await;
        let admitted = judge
            .decide(&member, &hello(chain), &CH, None)
            .await
            .unwrap();
        assert!(admitted.quota.is_none(), "a member's link is never limited");
        assert!(judge.admission_for(&admitted).scope.is_none());

        let (guest, chain) = a.device("guest", "tablet", 23).await;
        let admitted = judge
            .decide(&guest, &hello(chain), &CH, None)
            .await
            .expect("a guest of an own namespace links");
        assert!(
            admitted.quota.as_ref().is_some_and(|q| q.limits.is_some()),
            "a guest's link is under no limit: own namespace, never limited"
        );
        let scope = judge
            .admission_for(&admitted)
            .scope
            .expect("a guest's link has a scope");
        let same = |got: Option<ndn_face_quic::RateLimit>, want: ndn_face_quic::RateLimit| {
            got.is_some_and(|g| (g.burst, g.per_sec) == (want.burst, want.per_sec))
        };
        assert_eq!(
            (scope.rate.burst, scope.rate.per_sec),
            (GRANT_FRAMES.burst, GRANT_FRAMES.per_sec)
        );
        assert!(same(scope.interests, GRANT_INTERESTS));
        assert!(same(scope.answered, GRANT_ANSWERED));
        assert_eq!(scope.rated.len(), 1, "the data asks");
        assert!(scope.shared.is_some() && scope.bandwidth.is_some());
        assert!(
            (scope.names)(&n("/a/member/laptop/32=log/x")) && (scope.names)(&n("/elsewhere/x")),
            "a guest's link carries what an own-namespace link did"
        );
        assert_eq!(
            (scope.receives, scope.sends),
            (Carries::Everything, Carries::Everything)
        );
        assert!(scope.narrowing.is_none() && scope.answers_in.is_none());
    }

    /// R12 L2(b): the certificate of an identity that lapses is found by the pure decision
    /// the timer uses: the earliest NotAfter of the leaf and its issuers, recorded at
    /// admission, and lapsed once the clock is past it.
    #[tokio::test]
    async fn an_identity_records_when_its_chain_first_lapses() {
        use std::time::{Duration, SystemTime};
        let a = namespace("/a", 10).await;
        let world = relay(&a, &[], ServePolicy::Own).await;
        let judge = world.judge();
        let (member, chain) = a.device("member", "phone", 22).await;
        let admitted = judge
            .decide(&member, &hello(chain), &CH, None)
            .await
            .unwrap();
        let id = admitted.identity().unwrap();
        let (cert, at) = id
            .lapses
            .clone()
            .expect("the identity does not say when its certificate lapses");
        let day = Duration::from_secs(24 * 3600);
        let now = SystemTime::now();
        assert!(
            at > now + day - Duration::from_secs(60) && at < now + day + Duration::from_secs(60),
            "the certificates in the test are valid for 24 hours"
        );
        assert!(id.certificates.contains(&cert), "{cert} is in the chain");
        assert!(id.lapse(now).is_none(), "not lapsed while it is valid");
        assert!(id.lapse(at).is_none(), "valid at its NotAfter");
        let lapsed = id.lapse(at + Duration::from_secs(1)).expect("lapsed");
        assert!(
            lapsed.contains(&cert.to_string()) && lapsed.contains("NotAfter"),
            "the reason names the certificate and when it lapsed: {lapsed}"
        );
        let mut none = id.clone();
        none.lapses = None;
        assert!(none.lapse(at + day).is_none(), "no NotAfter, no lapse");
    }

    /// A key known to be revoked in `/a` is no device of `/a` by another certificate of it either, under a name the
    /// revocation does not cover; and it is the device of `/b` it shows it is.
    #[tokio::test]
    async fn a_known_revoked_key_is_refused_in_its_namespace_by_any_name_and_judged_in_others() {
        let (a, b) = (namespace("/a", 10).await, namespace("/b", 20).await);
        let (phone, was) = a.device("member", "phone", 22).await;
        let keyring = keyring_with(a.context().with_revocation(n("/a/member/phone/KEY/k")));
        keyring.adopt(Arc::new(b.context())).unwrap();
        let (_, own) = a.device("node", "relay", 90).await;
        let known = Certificate::decode(&Data::decode(was[0].clone()).unwrap()).unwrap();
        let bare = Bare(Arc::new(keyring), Some(known), own);
        let world = World::new(bare, Vec::new(), ServePolicy::Own);
        let judge = world.judge();
        // The same key, certified anew by either CA under another name.
        for (ns, taken) in [(&a, false), (&b, true)] {
            let (same, chain) = ns.device("member", "tablet", 22).await;
            assert_eq!(same.fingerprint(), phone.fingerprint());
            match judge.identify(&same, &hello(chain), &CH).await {
                Ok(proven) => {
                    assert!(taken && proven.identities.len() == 1, "{}", ns.name);
                    assert_eq!(proven.identities[0].device, n("/b/member/tablet"));
                }
                Err(refusal) => {
                    assert!(!taken, "{refusal:?}");
                    assert_eq!(refusal.reason, CloseReason::Revoked);
                }
            }
        }
    }

    /// Dialled as an entry for its key, a device whose key `/a` revokes is refused, though it shows it is of `/b`: the
    /// entry was made for who the key was. One that names the device it is in `/b` stands, and so does a code's.
    #[tokio::test]
    async fn a_dial_by_the_entry_of_a_revoked_key_is_refused_unless_it_names_who_the_key_is_now() {
        let (a, b) = (namespace("/a", 10).await, namespace("/b", 20).await);
        let (_, was) = a.device("member", "phone", 22).await;
        let (phone, chain) = b.device("member", "phone", 22).await;
        let (_, own) = a.device("node", "relay", 90).await;
        let known = Certificate::decode(&Data::decode(was[0].clone()).unwrap()).unwrap();
        let by_key = |device| spec(Some(phone.fingerprint()), device);
        let of_a_code = PeerSpec {
            unidentified_routes: Some(Vec::new()),
            ..by_key(None)
        };
        for (entry, taken) in [
            (by_key(None), false),
            (by_key(Some("/b/member/phone")), true),
            (of_a_code, true),
        ] {
            let keyring = keyring_with(a.context().with_revocation(n("/a/member/phone/KEY/k")));
            keyring.adopt(Arc::new(b.context())).unwrap();
            let bare = Bare(Arc::new(keyring), Some(known.clone()), own.clone());
            let world = World::new(bare, vec![entry.clone()], ServePolicy::Own);
            let decided = world
                .judge()
                .decide(&phone, &hello(chain.clone()), &CH, Some(PeerId(0)))
                .await;
            match decided {
                Ok(_) => assert!(taken, "{entry:?}"),
                Err(refusal) => {
                    assert!(!taken, "{entry:?}: {refusal:?}");
                    assert_eq!(refusal.reason, CloseReason::Revoked);
                }
            }
        }
    }

    /// The hello may carry an issuer's old certificate, lapsed, beside its renewed one: the chain was not verified
    /// through the old one, and the identity does not lapse by it, link after link.
    #[tokio::test]
    async fn an_identity_does_not_lapse_by_an_issuer_it_was_not_verified_through() {
        let a = namespace("/a", 10).await;
        let (member, mut chain) = a.device("member", "phone", 22).await;
        let root = Ed25519Signer::from_seed(&[10; 32], n("/a/KEY/root"));
        let hour = 3_600_000_000_000;
        let old = encode_cert_data(
            &ndn_security::cert_name::new_cert_name(a.ca.key_name(), "NA"),
            &a.ca.public_key_bytes(),
            &root,
            now_ns() - 2 * hour,
            now_ns() - hour,
        )
        .await
        .unwrap();
        chain.push(old);
        let world = relay(&a, &[], ServePolicy::Own).await;
        let admitted = world
            .judge()
            .decide(&member, &hello(chain), &CH, None)
            .await
            .unwrap();
        let id = admitted
            .identity()
            .expect("the renewed certificate verifies it");
        assert_eq!(id.lapse(std::time::SystemTime::now()), None);
    }

    /// A grant that ended is named in the refusal of the key's next link,
    /// and serves nothing.
    #[tokio::test]
    async fn an_ended_grant_serves_nothing_and_is_named_in_the_refusal() {
        let (a, b) = (namespace("/a", 10).await, namespace("/b", 20).await);
        let world = relay(&a, &[&b], ServePolicy::Own).await;
        let judge = world.judge();
        let (bob, chain) = b.device("member", "phone", 22).await;
        let mut grant = granted(&bob, &["/b"], GrantRole::Writer);
        grant.until = Some(std::time::SystemTime::now() - std::time::Duration::from_secs(1));
        world.grants.put(grant);
        let refusal = judge
            .decide(&bob, &hello(chain), &CH, None)
            .await
            .err()
            .unwrap();
        let ended = refusal
            .detail
            .causes
            .iter()
            .find(|c| c.is(code::GRANT_ENDED))
            .unwrap_or_else(|| panic!("{:?}", refusal.detail));
        assert_eq!(ended.param("ended"), Some("expired"));
        assert!(
            refusal.detail.text.contains("it expired"),
            "{}",
            refusal.detail.text
        );
    }

    /// A served device's hello may carry any certificate beside its chain, under any
    /// name. Only the issuers its chain was verified through are routed toward it: a
    /// name slipped in between them, one of this host's management here, is not.
    #[tokio::test]
    async fn a_served_device_is_routed_only_the_issuers_its_chain_was_verified_through() {
        let (a, b) = (namespace("/a", 10).await, namespace("/b", 20).await);
        let open = relay(
            &a,
            &[],
            ServePolicy::Open {
                quotas: Quotas::default(),
            },
        )
        .await;
        let (bob, mut chain) = b.device("member", "phone", 22).await;
        for slipped in ["/localhost/nfd/rib", "/a/CA/KEY/ca"] {
            chain.push(certificate(&n(slipped), [7; 32], &b.ca, "NA").await);
        }
        chain.push(b.root.clone());
        let admitted = open
            .judge()
            .decide(&bob, &hello(chain), &CH, None)
            .await
            .unwrap();
        assert!(admitted.identity().unwrap().served.is_some());
        let routed: Vec<Name> =
            crate::routes::routes_for(&Peers::new(Vec::new()), &admitted, false, None)
                .into_iter()
                .map(|r| r.prefix)
                .collect();
        for issuer in ["/b/CA/KEY/ca", "/b/KEY/root"] {
            assert!(routed.contains(&n(issuer)), "{issuer} in {routed:?}");
        }
        assert!(
            routed.iter().all(|p| p.has_prefix(&n("/b"))),
            "routed a name its chain was not verified through: {routed:?}"
        );
    }

    /// A served device's hello names the space groups it follows: the
    /// decision carries them, and they route exactly those groups over the
    /// link, beside the group of the namespace the device was served for.
    /// Another space of a followed owner is not routed.
    #[tokio::test]
    async fn a_served_devices_follows_are_carried_and_route_their_groups_only() {
        let (a, b) = (namespace("/a", 10).await, namespace("/b", 20).await);
        let open = relay(
            &a,
            &[&b],
            ServePolicy::Open {
                quotas: Quotas::default(),
            },
        )
        .await;
        let (bob, chain) = b.device("member", "phone", 22).await;
        let mut claim = hello(chain);
        claim.follows = vec![n("/c/32=sync/x"), n("/a/32=sync/y"), n("/c/d/32=sync/x/y")];
        let admitted = open.judge().decide(&bob, &claim, &CH, None).await.unwrap();
        assert_eq!(admitted.follows, claim.follows);
        let routed: Vec<Name> =
            crate::routes::routes_for(&Peers::new(Vec::new()), &admitted, false, None)
                .into_iter()
                .map(|r| r.prefix)
                .collect();
        for group in [
            "/b/32=sync",
            "/c/32=sync/x",
            "/a/32=sync/y",
            "/c/d/32=sync/x/y",
        ] {
            assert!(routed.contains(&n(group)), "{group} in {routed:?}");
        }
        assert!(
            routed
                .iter()
                .all(|p| p.has_prefix(&n("/b")) || claim.follows.iter().any(|g| p == g)),
            "a claim routed more than the groups it names: {routed:?}"
        );
        for whole in ["/a/32=sync", "/c/32=sync", "/c/d/32=sync"] {
            assert!(
                !routed.contains(&n(whole)),
                "the owner's whole group {whole} was routed: {routed:?}"
            );
        }
    }

    /// Under `open` a grant adds nothing: the policy serves the device (under
    /// its quotas) and the link is not the grant's. Under `listed` with
    /// quotas a grant is bound by them: it never serves what they refuse.
    #[tokio::test]
    async fn a_grant_adds_nothing_under_open_and_never_beats_the_quotas() {
        let (a, b) = (namespace("/a", 10).await, namespace("/b", 20).await);
        let open = relay(
            &a,
            &[&b],
            ServePolicy::Open {
                quotas: Quotas::default(),
            },
        )
        .await;
        let (bob, chain) = b.device("member", "phone", 22).await;
        open.grants.put(granted(&bob, &["/b"], GrantRole::Reader));
        let admitted = open
            .judge()
            .decide(&bob, &hello(chain), &CH, None)
            .await
            .unwrap();
        assert!(admitted.grant.is_none(), "open served the device itself");

        let listed = relay(
            &a,
            &[&b],
            ServePolicy::Listed {
                roots: Vec::new(),
                quotas: Some(Quotas {
                    links_per_namespace: 1,
                    ..Quotas::default()
                }),
            },
        )
        .await;
        let judge = listed.judge();
        let (carol, carol_chain) = b.device("member", "tablet", 23).await;
        let (bob, bob_chain) = b.device("member", "phone", 22).await;
        listed.grants.put(granted(&bob, &["/b"], GrantRole::Writer));
        listed
            .grants
            .put(granted(&carol, &["/b"], GrantRole::Writer));
        let first = judge
            .decide(&bob, &hello(bob_chain), &CH, None)
            .await
            .unwrap();
        assert!(first.grant.is_some());
        let refusal = judge
            .decide(&carol, &hello(carol_chain), &CH, None)
            .await
            .err()
            .unwrap();
        assert_eq!(refusal.reason, CloseReason::Busy, "{}", refusal.detail.text);
        assert!(refusal.detail.is(code::QUOTA_NAMESPACE_LINKS));
        drop(first);
    }

    /// An open relay serves a device of a namespace it holds the trust
    /// context of but no certificate in — an inviter holds the namespace of
    /// the person it introduced, whom `own` refuses — checked as any device
    /// of it and under the quotas, the namespace bound to one of the held
    /// context's anchors.
    #[tokio::test]
    async fn open_serves_a_device_of_a_held_namespace_under_quotas() {
        let (a, b) = (namespace("/a", 10).await, namespace("/b", 20).await);
        let serve = ServePolicy::Open {
            quotas: Quotas {
                links_per_namespace: 1,
                ..Quotas::default()
            },
        };
        let world = relay(&a, &[&b], serve).await;
        let judge = world.judge();

        let (key, chain) = b.device("member", "phone", 22).await;
        let first = judge.decide(&key, &hello(chain), &CH, None).await.unwrap();
        let id = first.identity().unwrap();
        assert_eq!((id.device.clone(), id.served), (n("/b/member/phone"), None));
        assert!(first.quota.as_ref().is_some_and(|q| q.limits.is_some()));

        let (key, chain) = b.device("member", "laptop", 23).await;
        let refusal = judge
            .decide(&key, &hello(chain), &CH, None)
            .await
            .err()
            .unwrap();
        assert_eq!(refusal.reason, CloseReason::Busy, "{}", refusal.detail.text);
        assert!(
            refusal.detail.is(code::QUOTA_NAMESPACE_LINKS),
            "{:?}",
            refusal.detail
        );
    }

    /// A kit made while one of a person's devices is linked adds an anchor, which may be the
    /// first by its fingerprint, and a recovery takes the old one away: their other devices are
    /// that person's still.
    #[tokio::test]
    async fn another_root_of_the_same_person_shuts_none_of_their_devices_out() {
        let (a, b) = (namespace("/a", 10).await, namespace("/b", 20).await);
        let mut kits = Vec::new();
        for seed in 100..=150 {
            let kit = namespace("/b", seed).await;
            if kit.root_fingerprint() < b.root_fingerprint() {
                kits.push(kit);
            }
        }
        let anchor =
            |of: &Namespace| Certificate::decode(&Data::decode(of.root.clone()).unwrap()).unwrap();
        let world = relay(&a, &[&b], ServePolicy::Own).await;
        let judge = world.judge();
        let mut links = Vec::new();
        for (version, device) in (1..).zip(["phone", "laptop", "tablet"]) {
            if version > 1 {
                // Beside the old one, then without it.
                let kit = &kits[version as usize - 2];
                let ctx = namespace_context(&b.name).unwrap().with_version(version);
                assert!(ctx.add_anchor(anchor(kit)));
                if version == 2 {
                    assert!(ctx.add_anchor(anchor(&b)));
                }
                world.trust.keyring().adopt_update(Arc::new(ctx)).unwrap();
            }
            let by = if version < 3 { &b } else { &kits[1] };
            let (key, chain) = by.device("member", device, 21 + version as u8).await;
            world.grants.put(granted(&key, &["/b"], GrantRole::Writer));
            let decided = judge.decide(&key, &hello(chain), &CH, None).await;
            links.push(decided.unwrap_or_else(|e| panic!("{device}: {}", e.detail.text)));
        }
    }

    /// A link path to a relay routes the namespaces it is used for — a
    /// relay the person added: those this device holds a certificate in; a
    /// relay a namespace advertises: the advertising namespace — then each
    /// namespace this device follows (holds the trust context of without a
    /// certificate in it). Relays are chosen over the certificate
    /// namespaces alone.
    #[tokio::test]
    async fn a_relay_also_routes_the_followed_namespaces() {
        let (a, b) = (namespace("/a", 10).await, namespace("/b", 20).await);
        let keyring = Keyring::new();
        keyring
            .adopt(Arc::new(a.context().with_relays(vec![AdvertisedRelay {
                device: n("/a/node/relay"),
                key: None,
                endpoints: vec!["relay.example:6363".into()],
                preference: 0,
            }])))
            .unwrap();
        keyring.adopt(Arc::new(b.context())).unwrap();
        let (_, chain) = a.device("member", "laptop", 12).await;
        let world = World::new(
            Bare(Arc::new(keyring), None, chain),
            Vec::new(),
            ServePolicy::Own,
        );
        let judge = world.judge();
        assert_eq!(judge.own_namespaces(), [n("/a")]);
        assert_eq!(judge.followed_namespaces(), [n("/b")]);

        let relay = |source| PeerSpec {
            label: "relay".into(),
            device: Some(n("/a/node/relay")),
            relay_use: Some(RelayUse {
                source,
                preference: 0,
            }),
            ..PeerSpec::default()
        };
        let user = relay(RelaySource::User);
        let advertised = relay(RelaySource::Namespace(n("/a")));
        assert_eq!(judge.relay_routed_namespaces(&user), [n("/a"), n("/b")]);
        assert_eq!(
            judge.relay_routed_namespaces(&advertised),
            [n("/a"), n("/b")]
        );
        let own = judge.own_namespaces();
        assert_eq!(judge.relay_namespaces_of(&user, &own), [n("/a")]);
        assert_eq!(judge.relay_namespaces_of(&advertised, &own), [n("/a")]);
        // A relay this device uses is told the space groups the host says it
        // follows, and nothing of the namespaces it holds a context of: with
        // no group given it is told none (and still told, so it knows), for
        // a namespace followed names every space of it. A peer that is no
        // such relay, or one with `routes` of its own (it routes those and no
        // more), is told nothing.
        assert_eq!(judge.told_follows(&user), Some(Vec::new()));
        // Its own first: an older relay takes only the first ones.
        *world.followed_groups.lock() = vec![n("/B/32=sync/doc"), n("/a/32=sync/doc")];
        assert_eq!(
            judge.told_follows(&user),
            Some(vec![n("/a/32=sync/doc"), n("/B/32=sync/doc")])
        );
        *world.followed_groups.lock() = vec![n("/b/32=sync/doc")];
        assert_eq!(judge.told_follows(&user), Some(vec![n("/b/32=sync/doc")]));
        assert_eq!(
            judge.told_follows(&advertised),
            Some(vec![n("/b/32=sync/doc")])
        );
        assert_eq!(
            judge.told_follows(&PeerSpec {
                relay_use: None,
                ..user.clone()
            }),
            None
        );
        assert_eq!(
            judge.told_follows(&PeerSpec {
                routes: Some(vec![n("/a")]),
                ..user.clone()
            }),
            None
        );
    }

    /// An older relay routes the first 32 groups without a word: the device
    /// says so, naming how many are left out.
    #[test]
    fn a_relay_that_routes_fewer_groups_than_told_is_named() {
        use crate::relays::routes_too_few;
        use ndn_face_quic::{CHANNEL_CAPS_V1, LinkHello};
        let told: Vec<Name> = (0..35).map(|i| n(&format!("/x/32=sync/{i}"))).collect();
        let why = routes_too_few(&told, CHANNEL_CAPS_V1).unwrap();
        assert!(why.contains(": 3 of") && why.contains("update"), "{why}");
        assert_eq!(routes_too_few(&told[..32], CHANNEL_CAPS_V1), None);
        let of_now = LinkHello::default().channel_caps;
        assert_eq!(routes_too_few(&told, of_now), None);
    }

    /// A listed relay serves a namespace it does not hold by its root key:
    /// the device's hello (as [`hello_chain`] makes it) carries the root,
    /// against which its chain is checked offline. Another root is refused.
    #[tokio::test]
    async fn listed_serves_listed_roots_only() {
        let (a, c, d) = (
            namespace("/a", 10).await,
            namespace("/c", 30).await,
            namespace("/d", 40).await,
        );
        let serve = ServePolicy::Listed {
            roots: vec![c.root_fingerprint()],
            quotas: None,
        };
        let world = relay(&a, &[], serve).await;
        let judge = world.judge();

        let (key, chain) = c.device("member", "phone", 32).await;
        let device_side = Bare(Arc::new(keyring_with(c.context())), None, chain);
        let admitted = judge
            .decide(&key, &hello(hello_chain(&device_side)), &CH, None)
            .await
            .unwrap();
        let id = admitted.identity().unwrap();
        assert_eq!(
            (id.device.clone(), id.served),
            (n("/c/member/phone"), Some(c.root_fingerprint()))
        );
        assert!(admitted.quota.as_ref().is_some_and(|q| q.limits.is_none()));
        assert!(judge.admission_for(&admitted).scope.is_none());

        let (key, mut chain) = d.device("member", "phone", 42).await;
        chain.push(d.root.clone());
        let refusal = judge
            .decide(&key, &hello(chain), &CH, None)
            .await
            .err()
            .unwrap();
        assert_eq!(
            refusal.reason,
            CloseReason::NotServed,
            "{}",
            refusal.detail.text
        );
        assert!(
            refusal.detail.is(code::NOT_SERVED_UNLISTED),
            "{:?}",
            refusal.detail
        );
    }

    /// A relay that admits enrollment links still refuses a device that
    /// proves it is of another namespace it does not serve; a device whose
    /// hello carries no certificate gets the enrollment link.
    #[tokio::test]
    async fn a_device_of_another_namespace_gets_no_enrollment_link() {
        let (a, c) = (namespace("/a", 10).await, namespace("/c", 30).await);
        let keyring = keyring_with(a.context());
        let (_, own) = a.device("node", "relay", 90).await;
        let world = World::new(
            Bare(Arc::new(keyring), None, own),
            Vec::new(),
            ServePolicy::Own,
        );
        let judge = world.judge();

        let (key, mut chain) = c.device("member", "phone", 32).await;
        chain.push(c.root.clone());
        let refusal = judge
            .decide(&key, &hello(chain), &CH, None)
            .await
            .err()
            .unwrap();
        assert_eq!(
            refusal.reason,
            CloseReason::NotServed,
            "{}",
            refusal.detail.text
        );
        assert!(
            refusal
                .detail
                .causes
                .iter()
                .any(|d| d.is(code::ENROLLMENT_POSSIBLE) && d.param("namespaces") == Some("/a")),
            "{:?}",
            refusal.detail
        );

        let admitted = judge
            .decide(&key, &hello(Vec::new()), &CH, None)
            .await
            .unwrap();
        assert_eq!(
            admitted.enrollment,
            Some(Enrollment::Relay(vec![n("/a")], None))
        );
    }

    fn served(namespace: &str, device: &str, root: KeyFingerprint) -> Identity {
        Identity {
            namespace: n(namespace),
            version: 0,
            device: n(device),
            role: Role::Member,
            certificates: Vec::new(),
            served: Some(root),
            lapses: None,
        }
    }

    /// An open relay bounds the links of each namespace and of all, binds
    /// a namespace name to one root while its links live, rate-limits what
    /// served devices send, and refuses a device whose hello carries no
    /// certificate (it routes device names from certificates).
    #[test]
    fn open_enforces_quotas_and_one_root_per_name() {
        let serve = ServePolicy::Open {
            quotas: Quotas {
                links_total: 2,
                links_per_namespace: 1,
                ..Quotas::default()
            },
        };
        let world = World::new(
            Bare(Arc::new(Keyring::new()), None, Vec::new()),
            Vec::new(),
            serve,
        );
        let judge = world.judge();
        let (c, d, x) = (
            KeyFingerprint([3; 32]),
            KeyFingerprint([4; 32]),
            KeyFingerprint([5; 32]),
        );
        let decide = |id: Identity| decide_identified(&judge, THEIRS, Ok(vec![id]), None, None);

        let first = decide(served("/c", "/c/member/a", c)).unwrap();
        let scope = judge.admission_for(&first).scope.unwrap();
        assert_eq!(
            (scope.receives, scope.sends),
            (Carries::Everything, Carries::Everything)
        );
        assert!(scope.shared.is_some());
        let refusal = decide(served("/c", "/c/member/b", c)).err().unwrap();
        assert_eq!(refusal.reason, CloseReason::Busy, "{}", refusal.detail.text);
        assert!(
            refusal.detail.is(code::QUOTA_NAMESPACE_LINKS),
            "{:?}",
            refusal.detail
        );
        let _second = decide(served("/d", "/d/member/a", d)).unwrap();
        let refusal = decide(served("/d", "/d/member/b", x)).err().unwrap();
        assert_eq!(
            refusal.reason,
            CloseReason::NotServed,
            "{}",
            refusal.detail.text
        );
        assert!(
            refusal.detail.is(code::NAMESPACE_COLLIDES),
            "{:?}",
            refusal.detail
        );
        let refusal = decide(served("/x", "/x/member/a", x)).err().unwrap();
        assert_eq!(refusal.reason, CloseReason::Busy, "{}", refusal.detail.text);
        assert!(refusal.detail.is(code::QUOTA_LINKS), "{:?}", refusal.detail);
        // A link that ends gives its place back.
        drop(first);
        let _third = decide(served("/x", "/x/member/a", x)).unwrap();

        let refusal =
            decide_identified(&judge, THEIRS, Err(Unidentified::NoCertificate), None, None)
                .err()
                .unwrap();
        assert_eq!(
            refusal.reason,
            CloseReason::NotServed,
            "{}",
            refusal.detail.text
        );
        assert!(
            refusal.detail.is(code::NOT_SERVED_NO_CERTIFICATE),
            "{:?}",
            refusal.detail
        );
        assert_eq!(refusal.detail.param("policy"), Some("open"));
    }

    #[test]
    fn an_expected_key_admits_an_unknown_device() {
        let admitted = decide(
            Keyring::new(),
            vec![spec(Some(THEIRS), None)],
            Some(PeerId(0)),
            None,
        )
        .unwrap();
        assert_eq!(admitted.peer, Some(PeerId(0)));
        assert!(admitted.enrollment.is_none() && admitted.identity().is_none());
        // Also a device of a namespace this device holds and is not in,
        // which the serving policy (own) does not serve.
        let world = World::new(
            Bare(
                Arc::new(keyring_with(
                    SignedTrustContext::hierarchical(n("/b")).with_version(1),
                )),
                None,
                Vec::new(),
            ),
            vec![spec(Some(THEIRS), None)],
            ServePolicy::Own,
        );
        let id = Identity {
            served: None,
            lapses: None,
            version: 1,
            ..served("/b", "/b/member/phone", THEIRS)
        };
        let admitted =
            decide_identified(&world.judge(), THEIRS, Ok(vec![id]), Some(PeerId(0)), None).unwrap();
        assert!(admitted.identity().is_some() && admitted.quota.is_none());
    }

    #[test]
    fn another_key_than_the_expected_one_is_refused() {
        let other = KeyFingerprint([9; 32]);
        let refusal = decide(
            Keyring::new(),
            vec![spec(Some(other), None)],
            Some(PeerId(0)),
            Some(PeerId(0)),
        )
        .err()
        .unwrap();
        assert_eq!(refusal.reason, CloseReason::NotTheExpectedDevice);
        assert!(
            refusal.detail.is(code::NOT_EXPECTED_KEY),
            "{:?}",
            refusal.detail
        );
    }

    /// A remembered peer's entry: its key pins the dial, its device is the
    /// one it proved when it was remembered.
    fn remembered(device: &str) -> PeerSpec {
        PeerSpec {
            remembered: true,
            ..spec(Some(THEIRS), Some(device))
        }
    }

    /// An identity of `/b`, a namespace this device holds.
    fn held_in_b(device: &str) -> Identity {
        Identity {
            served: None,
            lapses: None,
            version: 1,
            ..served("/b", device, THEIRS)
        }
    }

    fn holding_b(peers: Vec<PeerSpec>) -> World {
        World::new(
            Bare(
                Arc::new(keyring_with(
                    SignedTrustContext::hierarchical(n("/b")).with_version(1),
                )),
                None,
                Vec::new(),
            ),
            peers,
            ServePolicy::Own,
        )
    }

    /// Rule 4 (§17C.2): a remembered peer is never admitted by its expected key
    /// alone. The same entry listed by a host is admitted by it (what a
    /// permissive seam would do), so the refusal is the rule's and nothing
    /// else's.
    #[test]
    fn a_remembered_peer_is_never_admitted_by_its_key_alone() {
        let listed = holding_b(vec![PeerSpec {
            remembered: false,
            ..remembered("/b/member/phone")
        }]);
        let by_key = decide_identified(
            &listed.judge(),
            THEIRS,
            Err(Unidentified::NoCertificate),
            Some(PeerId(0)),
            Some(PeerId(0)),
        );
        assert!(
            by_key.is_ok_and(|a| a.identity().is_none()),
            "a host-listed entry is admitted by its expected key: the seam the rule closes"
        );

        let world = holding_b(vec![remembered("/b/member/phone")]);
        for why in [
            Unidentified::NoCertificate,
            Unidentified::Unusable(LinkDetail::new(code::NO_CERTIFICATE, "its chain is broken")),
        ] {
            let refusal = decide_identified(
                &world.judge(),
                THEIRS,
                Err(why),
                Some(PeerId(0)),
                Some(PeerId(0)),
            )
            .err()
            .expect("a remembered peer that shows no identity is refused, not admitted by its key");
            assert_eq!(refusal.reason, CloseReason::Unrecognized);
            assert!(
                refusal.detail.is(code::EXPECTED_DEVICE_UNCONFIRMED),
                "{:?}",
                refusal.detail
            );
            assert!(
                refusal.detail.text.contains("identified device"),
                "{}",
                refusal.detail.text
            );
        }
    }

    /// A short code's first contact (pairing.md §6.1 step 2) is only where to try: the code
    /// names its CA, and the party at the address is the namespace's relay as often as the CA.
    /// A device that holds the namespace already (paired before, or denied) and dials it again
    /// is not refused because the party shows another device of it, nor admitted as that
    /// device: it is admitted unidentified, carrying the introduction's routes alone, so the
    /// join judges the party by the CA's record and takes the link down when that fails. Once
    /// the link is made again the entry's device is expected as any peer's is.
    #[test]
    fn a_first_contact_showing_another_held_device_is_admitted_unidentified() {
        let first = PeerSpec {
            unidentified_routes: Some(vec![n("/b/CA/32=hint")]),
            ..spec(Some(THEIRS), Some("/b/CA"))
        };
        let world = holding_b(vec![first]);
        let admitted = decide_identified(
            &world.judge(),
            THEIRS,
            Ok(vec![held_in_b("/b/node/relay")]),
            Some(PeerId(0)),
            Some(PeerId(0)),
        )
        .expect("the first contact is admitted");
        assert!(
            admitted.identity().is_none() && admitted.enrollment.is_none(),
            "admitted unidentified: the introduction's routes alone"
        );

        world.relinked.lock().insert(PeerId(0));
        let refusal = decide_identified(
            &world.judge(),
            THEIRS,
            Ok(vec![held_in_b("/b/node/relay")]),
            Some(PeerId(0)),
            Some(PeerId(0)),
        )
        .err()
        .expect("the link made again expects the device the entry names");
        assert!(
            refusal.detail.is(code::NOT_EXPECTED_DEVICE),
            "{:?}",
            refusal.detail
        );
    }

    #[test]
    fn a_remembered_peer_is_admitted_as_the_identified_device_it_was() {
        let world = holding_b(vec![remembered("/b/member/phone")]);
        let admitted = decide_identified(
            &world.judge(),
            THEIRS,
            Ok(vec![held_in_b("/b/member/phone")]),
            Some(PeerId(0)),
            Some(PeerId(0)),
        )
        .unwrap();
        assert_eq!(admitted.peer, Some(PeerId(0)));
        assert_eq!(admitted.identity().unwrap().device, n("/b/member/phone"));
        assert!(admitted.enrollment.is_none());
    }

    #[test]
    fn a_remembered_peer_proving_another_device_or_another_key_is_refused() {
        let world = holding_b(vec![remembered("/b/member/phone")]);
        let refusal = decide_identified(
            &world.judge(),
            THEIRS,
            Ok(vec![held_in_b("/b/member/laptop")]),
            Some(PeerId(0)),
            Some(PeerId(0)),
        )
        .err()
        .unwrap();
        assert!(
            refusal.detail.is(code::NOT_EXPECTED_DEVICE),
            "{:?}",
            refusal.detail
        );
        let refusal = decide_identified(
            &world.judge(),
            KeyFingerprint([9; 32]),
            Ok(vec![held_in_b("/b/member/phone")]),
            Some(PeerId(0)),
            Some(PeerId(0)),
        )
        .err()
        .unwrap();
        assert!(
            refusal.detail.is(code::NOT_EXPECTED_KEY),
            "{:?}",
            refusal.detail
        );
    }

    /// Rule 3 (§17C.2): an identity only a root this device does not hold
    /// vouches for confirms no remembered peer.
    #[test]
    fn a_remembered_peer_of_a_namespace_no_longer_held_is_refused() {
        let world = holding_b(vec![remembered("/b/member/phone")]);
        let refusal = decide_identified(
            &world.judge(),
            THEIRS,
            Ok(vec![served("/b", "/b/member/phone", THEIRS)]),
            Some(PeerId(0)),
            Some(PeerId(0)),
        )
        .err()
        .expect("served by a root this device does not hold: not a held identity");
        assert!(
            refusal.detail.is(code::EXPECTED_DEVICE_UNCONFIRMED),
            "{:?}",
            refusal.detail
        );
        assert!(
            refusal.detail.text.contains("does not hold"),
            "{}",
            refusal.detail.text
        );
    }

    /// A link that came in is not the dial the remembered entry stands for:
    /// it is judged by the serving policy as any stranger's. Under `own` a
    /// device of a namespace this device holds but is not in is refused,
    /// where a host-listed entry (admitted whoever dials) would take it.
    #[test]
    fn a_remembered_entry_does_not_admit_a_link_that_came_in() {
        let listed = holding_b(vec![PeerSpec {
            remembered: false,
            ..remembered("/b/member/phone")
        }]);
        assert!(
            decide_identified(
                &listed.judge(),
                THEIRS,
                Ok(vec![held_in_b("/b/member/phone")]),
                Some(PeerId(0)),
                None,
            )
            .is_ok(),
            "a host-listed entry admits the device whoever dialled"
        );
        let world = holding_b(vec![remembered("/b/member/phone")]);
        let refusal = decide_identified(
            &world.judge(),
            THEIRS,
            Ok(vec![held_in_b("/b/member/phone")]),
            Some(PeerId(0)),
            None,
        )
        .err()
        .expect("a remembered entry is no reason to serve a link that dialled in");
        assert_eq!(
            refusal.reason,
            CloseReason::NotServed,
            "{}",
            refusal.detail.text
        );
        // And a remembered key that shows no identity is not admitted by it
        // either way.
        let refusal = decide_identified(
            &world.judge(),
            THEIRS,
            Err(Unidentified::NoCertificate),
            Some(PeerId(0)),
            None,
        )
        .err()
        .unwrap();
        assert_eq!(refusal.reason, CloseReason::Unrecognized);
        assert!(
            refusal.detail.is(code::UNRECOGNIZED_KEY),
            "refused as any stranger: {:?}",
            refusal.detail
        );
    }

    #[test]
    fn a_device_dialling_a_relay_of_a_namespace_it_is_not_in_links_for_its_enrollment() {
        let peers = vec![spec(None, Some("/home/node/relay"))];
        let admitted = decide(
            Keyring::new(),
            peers.clone(),
            Some(PeerId(0)),
            Some(PeerId(0)),
        )
        .unwrap();
        assert_eq!(admitted.enrollment, Some(Enrollment::Device(n("/home"))));
        // The same peer linking in is not confirmed.
        let refusal = decide(Keyring::new(), peers, Some(PeerId(0)), None)
            .err()
            .unwrap();
        assert_eq!(refusal.reason, CloseReason::Unrecognized);
        assert!(
            refusal.detail.is(code::EXPECTED_DEVICE_UNCONFIRMED),
            "{:?}",
            refusal.detail
        );
        assert!(
            refusal.detail.causes[0].is(code::NO_CERTIFICATE),
            "{:?}",
            refusal.detail
        );
    }

    #[test]
    fn a_relay_without_a_certificate_admits_no_enrollment_link() {
        let keyring = keyring_with(
            SignedTrustContext::hierarchical(n("/home"))
                .with_version(1)
                .with_ca_endpoint(n("/home/CA")),
        );
        let refusal = decide(keyring, Vec::new(), None, None).err().unwrap();
        assert_eq!(refusal.reason, CloseReason::Unrecognized);
        assert!(
            refusal.detail.is(code::UNRECOGNIZED_KEY),
            "{:?}",
            refusal.detail
        );
        assert_eq!(
            refusal.detail.param("key"),
            Some(THEIRS.to_string().as_str())
        );
        let no_enrollment = refusal
            .detail
            .causes
            .iter()
            .find(|d| d.is(code::NO_ENROLLMENT_LINK))
            .unwrap();
        assert!(
            no_enrollment
                .causes
                .iter()
                .any(|d| d.is(code::ENROLLMENT_NO_CERTIFICATE)
                    && d.param("namespace") == Some("/home")),
            "{:?}",
            refusal.detail
        );
    }

    /// [`Bare`], running the CA of each namespace in `.1` ([`LinkTrust::own_ca_keys`]).
    struct RunsCa(Bare, Vec<OwnMembership>);

    impl LinkTrust for RunsCa {
        fn keyring(&self) -> &Arc<Keyring> {
            self.0.keyring()
        }
        fn own_chain(&self) -> Vec<Bytes> {
            self.0.own_chain()
        }
        fn own_ca_keys(&self) -> Vec<OwnMembership> {
            self.1.clone()
        }
        fn known_certificate(&self, name: &Name) -> Option<Certificate> {
            self.0.known_certificate(name)
        }
        fn known_certificate_of_key(&self, fingerprint: &KeyFingerprint) -> Option<Certificate> {
            self.0.known_certificate_of_key(fingerprint)
        }
    }

    /// As a device that may ask again.
    fn decide_identified(
        judge: &Judge<'_>,
        fingerprint: KeyFingerprint,
        identities: Result<Vec<Identity>, Unidentified>,
        peer: Option<PeerId>,
        dialed: Option<PeerId>,
    ) -> Result<Admitted, Refusal> {
        decide_known(judge, fingerprint, identities, peer, dialed, true, None)
    }

    /// Pairing codes open for each namespace of `open` (each listing the record
    /// `<ns>/CA/32=hint/t`), and the requests made from a code the CA still keeps, by
    /// namespace and the link key their joiner named.
    #[derive(Default)]
    struct Codes {
        open: parking_lot::Mutex<Vec<Name>>,
        again: std::sync::atomic::AtomicBool,
        requests: parking_lot::Mutex<Vec<(Name, KeyFingerprint, crate::introduce::CodeRequest)>>,
    }

    impl Codes {
        fn open(namespaces: &[&str]) -> Arc<Self> {
            let codes = Self::default();
            *codes.open.lock() = namespaces.iter().map(|ns| n(ns)).collect();
            Arc::new(codes)
        }
    }

    impl crate::introduce::PairingCodes for Codes {
        fn code_open_for(&self, ns: &Name) -> bool {
            self.open.lock().contains(ns)
        }
        fn asks_again_for(&self, _: &Name) -> bool {
            self.again.load(std::sync::atomic::Ordering::Relaxed)
        }
        fn lists_hint(&self, name: &Name) -> bool {
            self.open
                .lock()
                .iter()
                .any(|ns| *name == n(&format!("{ns}/CA/32=hint/t")))
        }
        fn any_listed(&self) -> bool {
            !self.open.lock().is_empty()
        }
        fn code_requests_for(
            &self,
            ns: &Name,
            peer: &KeyFingerprint,
        ) -> Vec<crate::introduce::CodeRequest> {
            self.requests
                .lock()
                .iter()
                .filter(|(n, k, _)| n == ns && k == peer)
                .map(|(_, _, r)| r.clone())
                .collect()
        }
    }

    /// The admin device `/a/admin/laptop` running A's CA, with pairing codes
    /// open for `codes`.
    async fn ca_device(codes: &[&str]) -> World {
        ca_device_with(Codes::open(codes)).await
    }

    /// The admin device `/a/admin/laptop` running A's CA, making the pairing codes `codes`.
    async fn ca_device_with(codes: Arc<Codes>) -> World {
        ca_device_among(codes, Vec::new()).await
    }

    /// [`ca_device_with`], its peer entries `peers`.
    async fn ca_device_among(codes: Arc<Codes>, peers: Vec<PeerSpec>) -> World {
        let a = namespace("/a", 10).await;
        let keyring = Arc::new(Keyring::new());
        let ctx = namespace_context(&a.name)
            .unwrap()
            .with_version(1)
            .with_key_role(
                ndn_security::KeyRole::ROOT_DEVICE,
                n("/a/admin/laptop/KEY/device"),
            )
            .with_key_role(
                ndn_security::KeyRole::PERSON_ENCRYPTION,
                n("/a/32=enc/KEY/p1"),
            );
        assert!(
            ctx.add_anchor(Certificate::decode(&Data::decode(a.root.clone()).unwrap()).unwrap())
        );
        keyring.adopt(Arc::new(ctx)).unwrap();
        let (_, chain) = a.device("admin", "laptop", 20).await;
        let ca = OwnMembership {
            namespace: a.name.clone(),
            chain: vec![a.ca_cert.clone(), a.root.clone()],
            signer: Arc::new(Ed25519Signer::from_seed(&[11; 32], a.ca.key_name().clone())),
        };
        let mut world = World::new(
            RunsCa(Bare(keyring, None, chain), vec![ca]),
            peers,
            ServePolicy::Own,
        );
        world.pairing_codes = Some(codes);
        world
    }

    /// LinkSec on OK7e: what strangers take while only a recovery lets devices ask again isn't
    /// taken from codes; a link for a code, or of a key with a request, isn't one of those.
    #[tokio::test]
    async fn a_link_only_for_asking_again_is_told_from_one_for_a_code() {
        let codes = Codes::open(&[]);
        let world = ca_device_with(Arc::clone(&codes)).await;
        let judge = world.judge();
        let stranger =
            || decide_identified(&judge, THEIRS, Err(Unidentified::NoCertificate), None, None);
        assert!(stranger().is_err());
        codes
            .again
            .store(true, std::sync::atomic::Ordering::Relaxed);
        let admitted = stranger().unwrap();
        let Some(Enrollment::Relay(namespaces, _)) = &admitted.enrollment else {
            panic!("an enrollment link");
        };
        assert!(judge.only_asks_again(namespaces, &THEIRS));
        let scope = judge.scoped_admission(&admitted).scope.unwrap();
        assert!((scope.interests_in.as_ref().unwrap().names)(&n(
            "/a/CA/NEW"
        )));
        codes.open.lock().push(n("/a"));
        assert!(!judge.only_asks_again(namespaces, &THEIRS));
        codes.open.lock().clear();
        codes.requests.lock().push((
            n("/a"),
            THEIRS,
            crate::introduce::CodeRequest {
                status: n("/a/CA/STATUS/r"),
                poll: None,
            },
        ));
        assert!(!judge.only_asks_again(namespaces, &THEIRS));
    }

    /// While a recovery lets devices ask again, another person's device gets what it got before:
    /// the news where it is known here, with no certificate or an old one, never the link for
    /// asking. A device of this person's, and one nobody knows, gets that link.
    #[tokio::test]
    async fn another_persons_device_is_given_no_link_for_asking_again() {
        let (a, b) = (namespace("/a", 10).await, namespace("/b", 50).await);
        let (bobs, _) = b.device("member", "phone", 51).await;
        let (hers, _) = a.device("member", "tablet", 52).await;
        let entry = |key: &PeerKey, device| PeerSpec {
            remembered: true,
            ..spec(Some(key.fingerprint()), Some(device))
        };
        let known = vec![
            entry(&bobs, "/b/member/phone"),
            entry(&hers, "/a/member/tablet"),
        ];
        let codes = Codes::open(&[]);
        codes
            .again
            .store(true, std::sync::atomic::Ordering::Relaxed);
        let world = ca_device_among(codes, known).await;
        let judge = world.judge();
        judge.keyring().adopt(Arc::new(b.context())).unwrap();
        let link = async |key: &PeerKey, shows: Vec<Bytes>| {
            let decided = judge.decide(key, &hello(shows), &CH, None).await;
            decided.map(|a| a.enrollment).map_err(|r| r.reason)
        };
        let news = Ok(Some(Enrollment::News(n("/a"), None)));
        assert_eq!(link(&bobs, Vec::new()).await, news);
        let asks = Ok(Some(Enrollment::Relay(vec![n("/a")], None)));
        assert_eq!(link(&hers, Vec::new()).await, asks);
        let (nobody, _) = b.device("member", "new", 53).await;
        assert_eq!(link(&nobody, Vec::new()).await, asks);
        world
            .grants
            .put(granted(&nobody, &["/d"], GrantRole::Writer));
        assert_eq!(link(&nobody, Vec::new()).await, news, "by a grant alone");
        // One of a person not held here, by its certificate.
        let c = namespace("/c", 60).await;
        let (carols, shows) = c.device("member", "phone", 61).await;
        let refused = link(&carols, shows).await;
        assert!(
            matches!(
                refused,
                Err(CloseReason::Unrecognized | CloseReason::NotServed)
            ),
            "{refused:?}"
        );
    }

    /// A device's trust data, and the versions it keeps.
    struct Keeps(Box<dyn LinkTrust>, Vec<Bytes>);

    impl LinkTrust for Keeps {
        fn keyring(&self) -> &Arc<Keyring> {
            self.0.keyring()
        }
        fn own_chain(&self) -> Vec<Bytes> {
            self.0.own_chain()
        }
        fn own_ca_keys(&self) -> Vec<OwnMembership> {
            self.0.own_ca_keys()
        }
        fn kept_versions(&self, namespace: &Name) -> Vec<Bytes> {
            let of = |w: &&Bytes| {
                let data = Data::decode((*w).clone()).unwrap();
                data.name.has_prefix(namespace)
            };
            self.1.iter().filter(of).cloned().collect()
        }
        fn known_certificate(&self, name: &Name) -> Option<Certificate> {
            self.0.known_certificate(name)
        }
        fn known_certificate_of_key(&self, fingerprint: &KeyFingerprint) -> Option<Certificate> {
            self.0.known_certificate_of_key(fingerprint)
        }
    }

    impl Namespace {
        /// `ctx`, a version of its trust context, signed by its root, which has the seed `seed`.
        fn signed(&self, ctx: SignedTrustContext, seed: u8) -> Bytes {
            let name = self.name.clone().append("KEY").append("root");
            let root = Ed25519Signer::from_seed(&[seed; 32], name);
            ctx.sign_into_data(&root).unwrap().raw().clone()
        }
    }

    impl World {
        fn keeping(mut self, versions: Vec<Bytes>) -> Self {
            let none = Bare(Arc::new(Keyring::new()), None, Vec::new());
            let trust = std::mem::replace(&mut self.trust, Box::new(none));
            self.trust = Box::new(Keeps(trust, versions));
            self
        }
    }

    /// The proof of the version `packet`, made as ndn-link.md §5.11 says.
    fn line_proof(packet: &[u8], label: &[u8], channel: &ChannelBinding) -> [u8; 32] {
        use hmac::{Hmac, KeyInit, Mac};
        use sha2::{Digest, Sha256};
        let key = Sha256::digest([b"ndn-link line key\0", packet].concat());
        let mut mac = Hmac::<Sha256>::new_from_slice(&key).unwrap();
        mac.update(&[label, &channel[..]].concat());
        mac.finalize().into_bytes().into()
    }

    const DIALS: &[u8] = b"ndn-link line proof, dialer\0";
    const LISTENS: &[u8] = b"ndn-link line proof, listener\0";

    /// Who says nothing of itself but that it knows this person's trust context reads its versions,
    /// whether or not devices may ask again. A proof of another connection, of the other side or
    /// of another context is none, and nobody is told. Without one all is as it was, and a key that
    /// is revoked gets nothing by it.
    #[tokio::test]
    async fn who_shows_that_they_know_the_line_reads_the_versions() {
        let a = namespace("/a", 10).await;
        let version = a.signed(a.context(), 10);
        let (bobs, _) = namespace("/b", 50)
            .await
            .device("member", "phone", 51)
            .await;
        let codes = Codes::open(&[]);
        let world = ca_device_with(Arc::clone(&codes)).await;
        let world = world.keeping(vec![version.clone()]);
        let judge = world.judge();
        let link = async |key: &PeerKey, line_proofs: Vec<[u8; 32]>| {
            let hello = LinkHello {
                line_proofs,
                ..LinkHello::default()
            };
            judge.decide(key, &hello, &CH, None).await
        };
        let good = line_proof(&version, DIALS, &CH);
        let none = [
            Vec::new(),
            vec![[7; 32]],
            vec![line_proof(&version, DIALS, &[1; 32])],
            vec![line_proof(&version, LISTENS, &CH)],
            vec![line_proof(b"another", DIALS, &CH)],
        ];
        for again in [false, true] {
            codes
                .again
                .store(again, std::sync::atomic::Ordering::Relaxed);
            let admitted = link(&bobs, vec![[7; 32], good]).await;
            let admitted = admitted.unwrap_or_else(|e| panic!("{}", e.detail.text));
            assert_eq!(admitted.enrollment, Some(Enrollment::News(n("/a"), None)));
            let scope = judge.scoped_admission(&admitted).scope.unwrap();
            assert_eq!(
                (scope.receives, scope.sends),
                (Carries::Interests, Carries::Answers)
            );
            let of = rdr_prefix(&n("/a"));
            for read in [of.clone().append_version(1), rdr_metadata_name(&n("/a"))] {
                assert!((scope.names)(&read), "{read}");
            }
            let word = |w: &'static str| {
                let word = ndn_packet::NameComponent::keyword(Bytes::from_static(w.as_bytes()));
                of.clone().append_component(word)
            };
            for shut in [
                of.clone(),
                word("stood"),
                word("sync"),
                word("cut"),
                n("/a/CA/NEW"),
            ] {
                assert!(!(scope.names)(&shut), "{shut}");
            }
            for proofs in &none {
                match link(&bobs, proofs.clone()).await {
                    Ok(asks) => {
                        assert!(again && matches!(asks.enrollment, Some(Enrollment::Relay(..))))
                    }
                    Err(e) => assert!(!again && e.reason == CloseReason::Unrecognized),
                }
            }
        }
    }

    /// A key known as revoked gets nothing by knowing the line.
    #[tokio::test]
    async fn a_revoked_key_reads_nothing_by_a_proof() {
        let a = namespace("/a", 10).await;
        let (thief, chain) = a.device("member", "phone", 23).await;
        let (_, own) = a.device("admin", "laptop", 20).await;
        let known = Certificate::decode(&Data::decode(chain[0].clone()).unwrap()).unwrap();
        for revoked in [true, false] {
            let mut ctx = a.context();
            if revoked {
                ctx = ctx.with_revocation(n("/a/member/phone/KEY/k"));
            }
            let version = a.signed(ctx, 10);
            let ctx = Arc::new(
                SignedTrustContext::open_signed(&Data::decode(version.clone()).unwrap())
                    .await
                    .unwrap()
                    .0,
            );
            let keyring = Arc::new(Keyring::new());
            keyring.adopt(ctx).unwrap();
            let trust = Bare(keyring, Some(known.clone()), own.clone());
            let world = World::new(trust, Vec::new(), ServePolicy::Own);
            let world = world.keeping(vec![version.clone()]);
            let hello = LinkHello {
                line_proofs: vec![line_proof(&version, DIALS, &CH)],
                ..LinkHello::default()
            };
            let decided = world.judge().decide(&thief, &hello, &CH, None).await;
            assert_eq!(decided.is_err(), revoked);
        }
    }

    /// The person whose first root has the seed `seed`: a name that proves its key.
    fn person(seed: u8) -> String {
        let root = Ed25519Signer::from_seed(&[seed; 32], Name::root()).public_key_bytes();
        ndn_security::self_certifying::self_certifying_name(&root).to_string()
    }

    /// The two sides hold no version in common, so none can show that it knows the other's. Where
    /// the name doesn't prove its key that may happen to anybody, and the news come without a
    /// proof; where it does, everybody has the first version, and they don't.
    #[tokio::test]
    async fn a_name_that_proves_no_key_needs_no_proof_for_the_news() {
        for (name, gets) in [("/home/bob".to_owned(), true), (person(10), false)] {
            let (held, new) = (namespace(&name, 10).await, namespace(&name, 70).await);
            let (_, own) = held.device("admin", "laptop", 20).await;
            let (tablet, chain) = new.device("member", "tablet", 71).await;
            let keyring = Keyring::of_claim(Arc::new(held.context())).unwrap();
            let world = Bare(Arc::new(keyring), None, own);
            let world = World::new(world, Vec::new(), ServePolicy::Own);
            let mut world = world.keeping(vec![held.signed(held.context(), 10)]);
            world.news_need_proof = true;
            let theirs = new.signed(new.context().with_version(9), 70);
            let hello = LinkHello {
                line_proofs: vec![line_proof(&theirs, DIALS, &CH)],
                ..hello(chain)
            };
            let decided = world.judge().decide(&tablet, &hello, &CH, None).await;
            let news = Some(Enrollment::News(n(&name), None));
            assert_eq!(decided.is_ok_and(|a| a.enrollment == news), gets, "{name}");
        }
    }

    /// Once news need a proof: a made-up certificate gets none, whoever dialled; one with a proof
    /// does, that of the side that shows it; and so does a device's own from before the recovery.
    /// A new computer that shows nothing reads the versions of one that is cut off.
    #[tokio::test]
    async fn news_that_need_a_proof_are_for_nobody_with_a_made_up_certificate() {
        let p = person(10);
        let at = |rest: &str| n(&format!("{p}{rest}"));
        let a = namespace(&p, 10).await;
        let (_, own) = a.device("admin", "laptop", 20).await;
        let (tablet, before) = a.device("member", "tablet", 21).await;
        let other = namespace(&p, 70).await;
        let (stranger, made_up) = other.device("member", "tablet", 71).await;
        let first = a.signed(a.context(), 10);
        let after = a
            .context()
            .with_revocation(at("/CA/KEY/ca"))
            .with_version(2);
        let second = a.signed(after, 10);
        let now = Data::decode(second.clone()).unwrap();
        let world = async |own: Vec<Bytes>, needs| {
            let ctx = SignedTrustContext::open_signed(&now).await.unwrap().0;
            let keyring = Arc::new(Keyring::of_claim(Arc::new(ctx)).unwrap());
            let peers = vec![PeerSpec {
                remembered: true,
                ..spec(None, Some(&format!("{p}/member/tablet")))
            }];
            let world = World::new(Bare(keyring, None, own), peers, ServePolicy::Own);
            let mut world = world.keeping(vec![first.clone(), second.clone()]);
            world.news_need_proof = needs;
            world
        };
        let is_news = |decided: Result<Admitted, Refusal>| {
            decided.is_ok_and(|a| a.enrollment == Some(Enrollment::News(at(""), None)))
        };
        for needs in [false, true] {
            let world = world(own.clone(), needs).await;
            for (dialed, mine, theirs) in
                [(None, DIALS, LISTENS), (Some(PeerId(0)), LISTENS, DIALS)]
            {
                let link = async |key: &PeerKey, chain: &[Bytes], label: Option<&[u8]>| {
                    let hello = LinkHello {
                        line_proofs: (label.iter())
                            .map(|label| line_proof(&first, label, &CH))
                            .collect(),
                        ..hello(chain.to_vec())
                    };
                    is_news(world.judge().decide(key, &hello, &CH, dialed).await)
                };
                assert_eq!(link(&stranger, &made_up, None).await, !needs);
                assert_eq!(link(&stranger, &made_up, Some(theirs)).await, !needs);
                assert!(link(&stranger, &made_up, Some(mine)).await);
                assert!(link(&tablet, &before, None).await, "{needs}, {dialed:?}");
            }
        }
        let mut cut_off = world(Vec::new(), true).await;
        cut_off.own_key = Some(at("/node/hub/KEY/1"));
        let (judge, bare) = (cut_off.judge(), hello(Vec::new()));
        let new = judge.decide(&stranger, &bare, &CH, None).await;
        let new = new.unwrap_or_else(|e| panic!("{}", e.detail.text));
        assert!(new.reads_only && is_news(Ok(new)));
    }

    /// Once news need a proof, a device that shows none gets them by its old certificate: also one
    /// from two recoveries ago, and not one removed for itself, unless a recovery ended who
    /// certified it too. A made-up certificate in the same names gets none. Who asks again at once
    /// isn't looked at.
    #[tokio::test]
    async fn an_old_certificate_gets_the_news_by_a_version_kept() {
        let p = person(10);
        let at = |rest: &str| n(&format!("{p}{rest}"));
        let a = namespace(&p, 10).await;
        let (_, own) = a.device("admin", "laptop", 20).await;
        let (tablet, before) = a.device("member", "tablet", 21).await;
        let other = namespace(&p, 70).await;
        let (stranger, made_up) = other.device("member", "tablet", 71).await;
        let (thief, thiefs) = a.device("member", "phone", 23).await;
        let thiefs = Certificate::decode(&Data::decode(thiefs[0].clone()).unwrap()).unwrap();
        let (removed, ca) = ("/member/tablet/KEY/k", "/CA/KEY/ca");
        for (ends, gets) in [
            (&[&[ca][..], &["/CA/KEY/2"]][..], true),
            (&[&[removed]], false),
            (&[&[removed], &[ca]], true),
            (&[&["/member/phone/KEY/k"], &[ca]], true),
        ] {
            let version = |v: usize| {
                let ended = ends[..v - 1].iter().copied().flatten();
                let ctx = ended.fold(a.context(), |ctx, key| ctx.with_revocation(at(key)));
                ctx.with_version(v as u64)
            };
            let newest = ends.len() + 1;
            let kept = (1..=newest).map(|v| a.signed(version(v), 10)).collect();
            let ctx = version(newest);
            let keyring = Arc::new(Keyring::of_claim(Arc::new(ctx)).unwrap());
            let world = World::new(
                Bare(keyring, Some(thiefs.clone()), own.clone()),
                Vec::new(),
                ServePolicy::Own,
            );
            let mut world = world.keeping(kept);
            world.news_need_proof = true;
            let is_news = async |judge: &Judge<'_>, key: &PeerKey, chain: &[Bytes]| {
                let decided = judge.decide(key, &hello(chain.to_vec()), &CH, None).await;
                decided.is_ok_and(|a| a.enrollment == Some(Enrollment::News(at(""), None)))
            };
            let judge = world.judge();
            assert_eq!(is_news(&judge, &tablet, &before).await, gets, "{ends:?}");
            assert!(!is_news(&judge, &tablet, &before).await, "again at once");
            assert!(!is_news(&world.judge(), &stranger, &made_up).await);
            // A key known as a revoked one, with the tablet's certificate.
            assert!(!is_news(&world.judge(), &thief, &before).await);
            // With the real issuer beside it.
            let mixed = [made_up[0].clone(), before[1].clone()];
            assert!(!is_news(&world.judge(), &stranger, &mixed).await);
        }
    }

    /// Strangers from many addresses take no old device's look away with certificates that no
    /// version fits. With some that name the real issuers they do, but not where this device dialled.
    #[tokio::test]
    async fn strangers_keep_no_old_certificate_from_being_looked_at() {
        let p = person(10);
        let at = |rest: &str| n(&format!("{p}{rest}"));
        let (a, other) = (namespace(&p, 10).await, namespace(&p, 70).await);
        let (_, own) = a.device("admin", "laptop", 20).await;
        let (tablet, before) = a.device("member", "tablet", 21).await;
        let (stranger, made_up) = other.device("member", "tablet", 71).await;
        let mut other_root = made_up.clone();
        other_root[1] = before[0].clone();
        let after = || {
            let ended = a.context().with_revocation(at("/CA/KEY/ca"));
            ended.with_version(2)
        };
        let keyring = Arc::new(Keyring::of_claim(Arc::new(after())).unwrap());
        let peers = vec![PeerSpec {
            remembered: true,
            ..spec(None, Some(&format!("{p}/member/tablet")))
        }];
        let world = World::new(Bare(keyring, None, own), peers, ServePolicy::Own);
        let mut world = world.keeping(vec![a.signed(a.context(), 10), a.signed(after(), 10)]);
        world.news_need_proof = true;
        let is_news = async |key: &PeerKey, chain: &[Bytes], dialed| {
            let hello = hello(chain.to_vec());
            let decided = world.judge().decide(key, &hello, &CH, dialed).await;
            decided.is_ok_and(|a| a.enrollment == Some(Enrollment::News(at(""), None)))
        };
        let many = crate::policy::OLD_CERTIFICATES_AT_ONCE + 1;
        for _ in 0..many {
            assert!(!is_news(&stranger, &other_root, None).await);
        }
        assert!(is_news(&tablet, &before, None).await);
        let mixed = [made_up[0].clone(), before[1].clone()];
        for _ in 0..many {
            assert!(!is_news(&stranger, &mixed, None).await);
        }
        assert!(!is_news(&tablet, &before, None).await);
        assert!(is_news(&tablet, &before, Some(PeerId(0))).await);
    }

    /// R28: an enrollment link a CA device whose role may not relay admitted while a code was
    /// open lives no longer than the code: once it is withdrawn, the peer's next Interest (for
    /// the CA, a key, the trust context) is dropped and the link is closed.
    #[tokio::test]
    async fn a_ca_device_enrollment_link_ends_with_its_last_code() {
        let codes = Codes::open(&["/a"]);
        let world = ca_device_with(Arc::clone(&codes)).await;
        let judge = world.judge();
        let admitted =
            decide_identified(&judge, THEIRS, Err(Unidentified::NoCertificate), None, None)
                .unwrap();
        let scope = judge.scoped_admission(&admitted).scope.unwrap();
        let within = scope.interests_in.as_ref().unwrap();
        assert!((within.names)(&n("/a/CA/NEW")));
        assert!(!admitted.end.is_ended());

        codes.open.lock().clear();
        for name in [
            "/a/CA/NEW",
            "/a/CA/32=hint/t",
            "/a/KEY/root",
            "/a/admin/laptop/KEY/k",
        ] {
            assert!(
                !((scope.names)(&n(name)) && (within.names)(&n(name))),
                "{name} is dropped once no code is open"
            );
        }
        assert!(
            admitted.end.is_ended(),
            "the enrollment link is closed once no code is open"
        );
        let refusal =
            decide_identified(&judge, THEIRS, Err(Unidentified::NoCertificate), None, None)
                .err()
                .expect("no code open, no request pending: no enrollment link");
        assert!(
            no_enrollment_causes(&refusal)
                .iter()
                .any(|d| d.is(code::ENROLLMENT_CA_NO_OPEN_CODE))
        );
    }

    /// R28, L2: a joiner whose request a code made is still kept after the code was used keeps
    /// its enrollment link at the CA for that request alone: its status, and the certificate of
    /// the key it requested fetched hinted toward the CA. No record or other status crosses
    /// it (the namespace's public keys do while it is not denied:
    /// `a_joiners_request_link_carries_what_validates_its_grant`); another key's request admits
    /// nobody; once the CA keeps the request no more the link is closed.
    #[tokio::test]
    async fn a_joiner_whose_code_was_used_fetches_only_its_own_decision() {
        let codes = Arc::new(Codes::default());
        codes.requests.lock().push((
            n("/a"),
            THEIRS,
            crate::introduce::CodeRequest {
                status: n("/a/CA/STATUS/r1"),
                poll: Some(crate::introduce::CodePoll {
                    new: n("/a/CA/NEW"),
                    challenge: n("/a/CA/CHALLENGE"),
                    key: n("/a/member/phone/KEY/k1"),
                }),
            },
        ));
        let world = ca_device_with(Arc::clone(&codes)).await;
        let judge = world.judge();
        let admitted =
            decide_identified(&judge, THEIRS, Err(Unidentified::NoCertificate), None, None)
                .expect("its request is kept: its enrollment link is admitted");
        let scope = judge.scoped_admission(&admitted).scope.unwrap();
        let within = scope.interests_in.as_ref().unwrap();
        assert!(within.by_hint);
        // An Interest of `name`, hinted toward `hint` (none: empty), is carried.
        let carried = |name: &str, hint: &[&str]| {
            let name = n(name);
            (scope.names)(&name)
                && ((within.names)(&name)
                    || (!hint.is_empty() && hint.iter().all(|d| (within.names)(&n(d)))))
        };
        assert!(carried("/a/CA/STATUS/r1", &[]));
        assert!(carried("/a/CA/STATUS/r1/v=2", &[]));
        assert!(carried("/a/CA/NEW/params", &[]));
        assert!(carried("/a/CA/CHALLENGE/s1/round2", &[]));
        assert!(carried("/a/CA/KEY/ca/NA/v=1", &[]));
        assert!(carried("/a/member/phone/KEY/k1/NDNCERT/v=1", &["/a/CA"]));
        for (name, hint) in [
            ("/a/CA/INFO", &[][..]),
            ("/a/member/phone/KEY/k1/NDNCERT/v=1", &[][..]),
            ("/a/CA/PROBE", &[][..]),
            ("/a/CA/32=hint/t", &[][..]),
            ("/a/CA/STATUS/r2", &[][..]),
            ("/a/KEY/root", &["/a/CA"][..]),
            ("/a/member/other/KEY/k2/NDNCERT/v=1", &["/a/CA"][..]),
            ("/a/member/x/KEY/device", &[][..]),
            ("/a/member/x/KEY/device/NDNCERT/v=1", &[][..]),
        ] {
            assert!(
                !carried(name, hint),
                "{name} hinted {hint:?} is not carried"
            );
        }
        assert!(!admitted.end.is_ended());

        let other = KeyFingerprint([9; 32]);
        assert!(
            decide_identified(&judge, other, Err(Unidentified::NoCertificate), None, None).is_err(),
            "another key's request admits nobody else"
        );

        // Denied: its status and the CA's certificates that validate it, no exchange and no
        // certificate of the requested key.
        codes.requests.lock()[0].2.poll = None;
        assert!(carried("/a/CA/STATUS/r1", &[]));
        assert!(
            carried("/a/CA/KEY/ca/NA/v=1", &[]),
            "the status answer's signer"
        );
        for (name, hint) in [
            ("/a/CA/NEW/params", &[][..]),
            ("/a/CA/CHALLENGE/s1", &[][..]),
            ("/a/CA/STATUS/r2", &[][..]),
            ("/a/CA/INFO", &[][..]),
            ("/a/KEY/root", &[][..]),
            ("/a/member/phone/KEY/k1/NDNCERT/v=1", &["/a/CA"][..]),
            ("/a/CA/32=KEY/x", &[][..]),
            ("/a/member/phone/KEY/k1/NDNCERT/v=1", &["/a/CA/KEY/ca"][..]),
        ] {
            assert!(
                !carried(name, hint),
                "{name} hinted {hint:?} is not carried once denied"
            );
        }

        codes.requests.lock().clear();
        assert!(!carried("/a/CA/STATUS/r1", &[]));
        assert!(admitted.end.is_ended());
    }

    /// R53 gap 3: while a joiner's request a code made is not denied, its enrollment link at
    /// the CA carries the namespace's public keys and certificates (the grant SUCCESS carries
    /// is checked against its signer's and the person key's) — never a grant or grant set;
    /// once denied, none of them.
    #[tokio::test]
    async fn a_joiners_request_link_carries_what_validates_its_grant() {
        let codes = Arc::new(Codes::default());
        codes.requests.lock().push((
            n("/a"),
            THEIRS,
            crate::introduce::CodeRequest {
                status: n("/a/CA/STATUS/r1"),
                poll: Some(crate::introduce::CodePoll {
                    new: n("/a/CA/NEW"),
                    challenge: n("/a/CA/CHALLENGE"),
                    key: n("/a/member/phone/KEY/k1"),
                }),
            },
        ));
        let world = ca_device_with(Arc::clone(&codes)).await;
        let judge = world.judge();
        let admitted =
            decide_identified(&judge, THEIRS, Err(Unidentified::NoCertificate), None, None)
                .expect("its request is kept: its enrollment link is admitted");
        let scope = judge.scoped_admission(&admitted).scope.unwrap();
        let within = scope.interests_in.as_ref().unwrap();
        let carried = |name: &str| {
            let name = n(name);
            (scope.names)(&name) && (within.names)(&name)
        };
        // The keys the held context lists as the root device's and as the person key.
        let public = [
            "/a/admin/laptop/KEY/device",
            "/a/admin/laptop/KEY/device/NDNCERT/v=1",
            "/a/32=enc/KEY/p1",
            "/a/32=enc/KEY/p1/NDNCERT/v=1",
        ];
        let again = |on| codes.again.store(on, std::sync::atomic::Ordering::Relaxed);
        for others_ask in [true, false] {
            again(others_ask);
            for name in public {
                assert!(carried(name), "{name} is carried while the request stands");
            }
            for name in [
                "/a/32=enc/32=grant/p1/32=set",
                "/a/32=enc/32=grant/p1/32=set/v=1",
                "/a/32=enc/32=grant/p1/rrrrrrrrrrrrrrrr",
                "/a/shared/KEY/a",
                "/a/KEY/root",
                "/a/member/x/KEY/device",
                "/a/member/x/KEY/device/NDNCERT/v=1",
                "/a/admin/laptop/KEY/k",
                "/a/32=enc/KEY/p2/NDNCERT/v=1",
            ] {
                assert!(!carried(name), "{name} is not carried");
            }
        }
        codes.requests.lock()[0].2.poll = None;
        for name in public {
            assert!(!carried(name), "{name} is not carried once denied");
        }
    }

    /// The causes of a refusal's `no-enrollment-link`.
    fn no_enrollment_causes(refusal: &Refusal) -> Vec<LinkDetail> {
        refusal
            .detail
            .causes
            .iter()
            .find(|d| d.is(code::NO_ENROLLMENT_LINK))
            .unwrap_or_else(|| panic!("no no-enrollment-link: {:?}", refusal.detail))
            .causes
            .clone()
    }

    /// The device running a namespace's CA admits a stranger's enrollment link for that
    /// namespace whatever its own role while a pairing code of it is open: the enrollment
    /// ends at its CA (pairing.md §6.1 step 7, a pairing code made on one network). An admin
    /// device that runs no CA is no relay of the namespace (the default policy lets node
    /// devices relay).
    #[tokio::test]
    async fn the_ca_device_admits_an_enrollment_link_for_its_namespace() {
        let a = namespace("/a", 10).await;
        let keyring = Arc::new(Keyring::new());
        keyring.adopt(Arc::new(a.context())).unwrap();
        let (_, chain) = a.device("admin", "laptop", 20).await;
        let admin = World::new(
            Bare(Arc::clone(&keyring), None, chain),
            Vec::new(),
            ServePolicy::Own,
        );
        let refusal = decide_identified(
            &admin.judge(),
            THEIRS,
            Err(Unidentified::NoCertificate),
            None,
            None,
        )
        .err()
        .unwrap();
        assert!(
            no_enrollment_causes(&refusal)
                .iter()
                .any(|d| d.is(code::ENROLLMENT_ROLE_MAY_NOT_RELAY)),
            "{:?}",
            refusal.detail
        );
        let runs_ca = ca_device(&["/a"]).await;
        let admitted = decide_identified(
            &runs_ca.judge(),
            THEIRS,
            Err(Unidentified::NoCertificate),
            None,
            None,
        )
        .unwrap();
        match admitted.enrollment {
            Some(Enrollment::Relay(namespaces, _)) => assert_eq!(namespaces, [n("/a")]),
            other => panic!("expected an enrollment link for /a, got {other:?}"),
        }
    }

    /// Finding 7: a CA device whose role may not relay takes no stranger's
    /// enrollment link while no pairing code of the namespace is open (one of
    /// another namespace does not count), and says why and what to do.
    #[tokio::test]
    async fn a_ca_device_without_open_codes_refuses_enrollment_links() {
        for codes in [&[][..], &["/b"][..]] {
            let world = ca_device(codes).await;
            let refusal = decide_identified(
                &world.judge(),
                THEIRS,
                Err(Unidentified::NoCertificate),
                None,
                None,
            )
            .err()
            .unwrap_or_else(|| panic!("admitted with codes {codes:?}"));
            let causes = no_enrollment_causes(&refusal);
            let cause = causes
                .iter()
                .find(|d| d.is(code::ENROLLMENT_CA_NO_OPEN_CODE))
                .unwrap_or_else(|| panic!("{:?}", refusal.detail));
            assert_eq!(cause.param("namespace"), Some("/a"));
            assert!(cause.text.contains("make a pairing code"), "{}", cause.text);
        }
    }

    /// Finding 7: the enrollment link a CA device whose role may not relay
    /// admits carries the peer's Interests only to its CA: names under the CA
    /// endpoint, or hinted toward it (the issued certificate's fetch); no
    /// trust context, key or certificate name of the namespace goes on through
    /// this device's routes. A relay of the namespace still carries them.
    #[tokio::test]
    async fn a_ca_device_enrollment_link_reaches_only_its_ca() {
        let world = ca_device(&["/a"]).await;
        let judge = world.judge();
        let admitted =
            decide_identified(&judge, THEIRS, Err(Unidentified::NoCertificate), None, None)
                .unwrap();
        let scope = judge.scoped_admission(&admitted).scope.unwrap();
        let within = scope
            .interests_in
            .as_ref()
            .expect("a CA device's enrollment link bounds the peer's Interests");
        assert!(
            within.by_hint,
            "the issued certificate's hinted fetch is carried"
        );
        let trust_context = rdr_prefix(&n("/a")).append("x");
        for (name, carried) in [
            (n("/a/CA/NEW"), true),
            (n("/a/CA/CHALLENGE/abc"), true),
            (n("/a/CA/32=hint/tok"), true),
            (trust_context.clone(), false),
            (n("/a/KEY/root"), false),
            (n("/a/member/phone/KEY/k1/NDNCERT/v=1"), false),
            (n("/a/admin/laptop/KEY/k"), false),
        ] {
            assert_eq!((within.names)(&name), carried, "{name}");
        }
        // A node device of A relays enrollments: its link carries them all.
        let a = namespace("/a", 10).await;
        let keyring = Arc::new(Keyring::new());
        keyring.adopt(Arc::new(a.context())).unwrap();
        let (_, chain) = a.device("node", "relay", 21).await;
        let relay = World::new(Bare(keyring, None, chain), Vec::new(), ServePolicy::Own);
        let judge = relay.judge();
        let admitted =
            decide_identified(&judge, THEIRS, Err(Unidentified::NoCertificate), None, None)
                .unwrap();
        let scope = judge.scoped_admission(&admitted).scope.unwrap();
        assert!(scope.interests_in.is_none());
        assert!((scope.names)(&trust_context));
    }

    /// One TLV element (types and lengths in NDN's variable-size encoding).
    fn tlv(typ: u64, value: &[u8]) -> Vec<u8> {
        let var = |n: u64| -> Vec<u8> {
            if n < 253 {
                vec![n as u8]
            } else {
                let mut v = vec![253];
                v.extend_from_slice(&(n as u16).to_be_bytes());
                v
            }
        };
        let mut out = var(typ);
        out.extend(var(value.len() as u64));
        out.extend_from_slice(value);
        out
    }

    /// A peer that proved its key in the handshake sends a device
    /// "certificate" for it carrying only a DigestSha256 — which anyone can
    /// compute, so it names no issuer. It identifies nobody: no namespace
    /// key certified it.
    #[tokio::test]
    async fn a_digest_only_certificate_identifies_no_device() {
        use ndn_packet::tlv_type as t;

        let keyring = keyring_with(SignedTrustContext::hierarchical(n("/home")).with_version(1));
        let raw = [3u8; 32];
        let spki = ndn_security::spki::wrap_ed25519(&raw);
        let peer = PeerKey::from_spki(&spki).unwrap();

        let name: Vec<u8> = ["home", "member", "phone", "KEY", "k1", "NDNCERT"]
            .iter()
            .flat_map(|c| tlv(t::NAME_COMPONENT, c.as_bytes()))
            .chain(tlv(0x36, &[1]))
            .collect();
        // ValidityPeriod (0xfd) { NotBefore (0xfe), NotAfter (0xff) }.
        let validity = [tlv(0xfe, b"20200101T000000"), tlv(0xff, b"20990101T000000")].concat();
        let signed = [
            tlv(t::NAME, &name),
            tlv(t::META_INFO, &tlv(t::CONTENT_TYPE, &[2])),
            tlv(t::CONTENT, &spki),
            tlv(
                t::SIGNATURE_INFO,
                &[tlv(t::SIGNATURE_TYPE, &[0]), tlv(0xfd, &validity)].concat(),
            ),
        ]
        .concat();
        let digest = {
            use sha2::{Digest, Sha256};
            Sha256::digest(&signed)
        };
        let cert = tlv(
            t::DATA,
            &[signed, tlv(t::SIGNATURE_VALUE, digest.as_slice())].concat(),
        );
        let hello = hello(vec![Bytes::from(cert)]);

        let world = World::new(
            Bare(Arc::new(keyring), None, Vec::new()),
            Vec::new(),
            ServePolicy::Own,
        );
        let judge = world.judge();
        match judge.identify(&peer, &hello, &CH).await {
            Ok(proven) if proven.identities.is_empty() => {
                assert!(
                    proven.why.detail().is(code::CERTIFICATE_UNAUTHENTICATED),
                    "{:?}",
                    proven.why
                );
            }
            Ok(proven) => panic!(
                "a digest-only certificate identified {}",
                proven.identities[0].device
            ),
            Err(refusal) => panic!("expected an unknown device, refused: {refusal:?}"),
        }
    }

    /// A device whose key is revoked sends no certificate, hoping for an
    /// enrollment link: a relay that knows a certificate of that key refuses
    /// it as revoked.
    #[tokio::test]
    async fn a_revoked_key_sending_no_certificate_is_refused_as_revoked() {
        let keyring = keyring_with(
            SignedTrustContext::hierarchical(n("/home"))
                .with_version(2)
                .with_ca_endpoint(n("/home/CA"))
                .with_revocation(n("/home/member/phone/KEY/k1")),
        );
        let raw = [5u8; 32];
        let peer = PeerKey::from_spki(&ndn_security::spki::wrap_ed25519(&raw)).unwrap();
        let known = |name: &str| Certificate {
            name: Arc::new(n(name)),
            public_key: Bytes::copy_from_slice(&raw),
            valid_from: 0,
            valid_until: u64::MAX,
            issuer: None,
            signed_region: None,
            sig_value: None,
            sig_type: ndn_packet::SignatureType::SignatureEd25519,
        };
        let identify = |trust: Bare| {
            let peer = peer.clone();
            async move {
                let world = World::new(trust, Vec::new(), ServePolicy::Own);
                world
                    .judge()
                    .identify(&peer, &LinkHello::default(), &CH)
                    .await
            }
        };
        let keyring = Arc::new(keyring);
        match identify(Bare(
            Arc::clone(&keyring),
            Some(known("/home/member/phone/KEY/k1/CA/v=1")),
            Vec::new(),
        ))
        .await
        {
            Err(refusal) => {
                assert_eq!(refusal.reason, CloseReason::Revoked);
                assert!(refusal.detail.is(code::KEY_REVOKED), "{:?}", refusal.detail);
                assert_eq!(
                    refusal.detail.param("key"),
                    Some("/home/member/phone/KEY/k1")
                );
            }
            Ok(_) => panic!("a revoked key was not refused"),
        }
        // A key whose known certificate is not revoked, or one this relay
        // knows nothing of, is merely unknown (an enrollment link may admit
        // it).
        for known in [Some(known("/home/member/laptop/KEY/k2/CA/v=1")), None] {
            assert!(matches!(
                identify(Bare(Arc::clone(&keyring), known, Vec::new())).await,
                Ok(proven) if proven.identities.is_empty()
            ));
        }
    }

    /// A remembered peer's redial is judged on the dial this device makes as
    /// the link it made first was: one that first dialled in is judged by the
    /// serving policy and the grants (refused where a stranger would be, and
    /// admitted under its grant, carrying it, so the grant's end closes the
    /// link); one this device dialled itself is admitted by its entry as
    /// before.
    #[tokio::test]
    async fn a_remembered_peer_that_first_linked_in_is_judged_by_the_grants_as_a_stranger_is() {
        let (a, b) = (namespace("/a", 10).await, namespace("/b", 20).await);
        let (bob, chain) = b.device("member", "phone", 22).await;
        let entry = |linked_in| PeerSpec {
            label: "bob".into(),
            key: Some(bob.fingerprint()),
            device: Some(n("/b/member/phone")),
            remembered: true,
            linked_in,
            ..PeerSpec::default()
        };

        let world = relay(&a, &[&b], ServePolicy::Own).await;
        let id = world.peers.add(entry(true));
        let judge = world.judge();
        let refusal = judge
            .decide(&bob, &hello(chain.clone()), &CH, Some(id))
            .await
            .err()
            .expect("a remembered peer that dialled in was admitted by its entry, with no grant");
        assert_eq!(
            refusal.reason,
            CloseReason::NotServed,
            "{}",
            refusal.detail.text
        );

        world.grants.put(granted(&bob, &["/b"], GrantRole::Writer));
        let admitted = judge
            .decide(&bob, &hello(chain.clone()), &CH, Some(id))
            .await
            .expect("the grant of the remembered key serves the redial");
        assert_eq!(admitted.peer, Some(id));
        assert_eq!(
            admitted.grant.as_ref().map(|g| g.key),
            Some(bob.fingerprint()),
            "the redial's link carries no grant, so the grant's end would not close it"
        );
        assert!(
            admitted.quota.as_ref().is_some_and(|q| q.limits.is_some()),
            "the redial's link is under no quota"
        );
        assert!(judge.admission_for(&admitted).scope.is_some());

        // A peer this device dialled itself: its entry admits it, no grant.
        let world = relay(&a, &[&b], ServePolicy::Own).await;
        let id = world.peers.add(entry(false));
        let admitted = world
            .judge()
            .decide(&bob, &hello(chain), &CH, Some(id))
            .await
            .expect("an entry of a peer this device dialled admits it");
        assert!(admitted.grant.is_none() && admitted.quota.is_none());
    }

    /// What the data layer carries, as a double: the introduction under
    /// `/intro`, the folder's names under the folder.
    struct Surface;

    impl Introductions for Surface {
        fn open(&self) -> bool {
            true
        }

        fn carries(&self, name: &Name) -> bool {
            name.has_prefix(&n("/intro"))
        }

        fn grant_carries(&self, folder: &Name, name: &Name) -> bool {
            name.has_prefix(folder)
        }

        fn departure_carries(&self, record: &Name, name: &Name) -> bool {
            name.has_prefix(record)
        }

        /// `<O>/32=data/<rest>` is grouped as `<O>/32=sync/<rest>`, as the
        /// data layer derives its group.
        fn sync_group(&self, folder: &Name) -> Option<Name> {
            let owner = crate::grants::folder_namespace(folder)?;
            let rest = &folder.components()[owner.len() + 1..];
            Some(Name::from_components(
                ndn_security::sync_group(&owner)
                    .components()
                    .iter()
                    .chain(rest)
                    .cloned(),
            ))
        }
    }

    /// A grant link carries the folder's names, the person's own devices, the
    /// introduction and the namespaces' public names — and no other name this
    /// device serves; a grant that is over carries nothing at all, closed or
    /// not.
    #[tokio::test]
    async fn a_grant_links_names_are_the_folders_the_persons_and_the_public_ones() {
        let (a, b) = (namespace("/a", 10).await, namespace("/b", 20).await);
        let mut world = relay(&a, &[&b], ServePolicy::Own).await;
        world.introductions = Some(Arc::new(Surface));
        let (bob, chain) = b.device("member", "phone", 22).await;
        world.grants.put(granted(&bob, &["/b"], GrantRole::Writer));
        let judge = world.judge();
        let admitted = judge
            .decide(&bob, &hello(chain), &CH, None)
            .await
            .expect("the grant serves bob");
        let scope = judge.admission_for(&admitted).scope.expect("a scope");
        let names = scope.names;

        for carried in [
            // The folder's collections, and the folder itself.
            "/a/32=data/notes",
            "/a/32=data/notes/page/32=log/x",
            // The person's own device.
            "/b/member/phone/32=log/anything",
            // The introduction, which a person may ask again.
            "/intro/ask",
            // Sync groups of the grant's namespace and of the folder (its
            // own group's Sync Interests `<group>/v=N`, not the owner's
            // others), the trust context, keys and certificates.
            "/b/32=sync/probe",
            "/a/32=sync/notes/v=2",
            "/b/32=trust-context/32=metadata",
            "/b/member/phone/KEY/k/issuer/v=1",
            // The ask of a channel, to a device of the folder's owner namespace
            // (`<device>/32=chan/<digest>`), and the session answered under it.
            "/a/member/laptop/32=chan/32=sha256digest",
            "/a/node/relay/32=chan",
        ] {
            assert!(names(&n(carried)), "{carried} did not cross the grant link");
        }
        for refused in [
            // Another folder, another collection of the same namespace, an
            // entry of the inviter's own, another device of the person's
            // namespace, the inviter's namespace's other names.
            "/a/32=data/diary",
            "/a/32=data/notes2",
            "/a/member/laptop/32=log/a/32=data/diary/seq=1",
            "/b/member/tablet/32=log/x",
            "/b/32=data/anything",
            // The sync group of another space of the owner, the group of a
            // space nested in the folder (`notes/f1` is a space of its own, its
            // group's name extends the folder's), a name under the folder's
            // group that is no Sync Interest, and the owner's whole group
            // prefix: a grant link carries the folder's Sync Interests only.
            "/a/32=sync/diary/v=2",
            "/a/32=sync/notes/f1/v=2",
            "/a/32=sync/notes/probe",
            "/a/32=sync/probe",
            // Entries of collections whose path has a literal `KEY` component
            // are no key or certificate names.
            "/a/member/laptop/32=log/a/32=data/diary/KEY/x/seq=3",
            "/b/member/tablet/32=log/b/32=data/diary/KEY/x/seq=3",
            "/somewhere/else",
            // A channel ask names a device of the folder's owner namespace: not
            // the namespace itself, not another namespace's device (the grantee's
            // other devices included), and no other keyword.
            "/a/32=chan/32=sha256digest",
            "/c/member/laptop/32=chan/32=sha256digest",
            "/b/member/tablet/32=chan/32=sha256digest",
            "/a/member/laptop/32=chan2/x",
            "/a/member/laptop/32=log/32=chan/x",
        ] {
            assert!(
                !names(&n(refused)),
                "{refused} crossed the grant link, though the grant does not carry it"
            );
        }

        // The grant ends: nothing crosses, the link closed yet or not.
        let mut over = granted(&bob, &["/b"], GrantRole::Writer);
        over.until = Some(std::time::SystemTime::now() - std::time::Duration::from_secs(1));
        world.grants.put(over);
        for was_carried in [
            "/b/member/phone/32=log/anything",
            "/a/32=data/notes",
            "/intro/ask",
            "/a/member/laptop/32=chan/32=sha256digest",
        ] {
            assert!(
                !names(&n(was_carried)),
                "{was_carried} crossed after the grant ended"
            );
        }
    }

    /// A grant in force for `key` in `namespaces`, in `folder`, for an hour.
    fn granted_in(key: &PeerKey, folder: &str, role: GrantRole) -> Grant {
        Grant {
            folder: n(folder),
            ..granted(key, &["/b"], role)
        }
    }

    /// A key's second entry is added beside its first, not in its place; the
    /// link both admitted carries the names of each folder and what the person
    /// may push is judged at every packet by its role in each: a writer in one
    /// folder and a reader in the other pushes under the first's names only, a
    /// promotion or a demotion shows at the next packet with no new link, and
    /// an entry that ended carries nothing while the other still carries.
    #[tokio::test]
    async fn entries_are_added_not_replaced_and_names_and_pushes_are_judged_per_entry() {
        let (a, b) = (namespace("/a", 10).await, namespace("/b", 20).await);
        let mut world = relay(&a, &[&b], ServePolicy::Own).await;
        world.introductions = Some(Arc::new(Surface));
        let (bob, chain) = b.device("member", "phone", 22).await;
        let key = bob.fingerprint();
        let (notes, diary) = ("/a/32=data/notes", "/a/32=data/diary");
        world.grants.put(granted_in(&bob, notes, GrantRole::Writer));
        world.grants.put(granted_in(&bob, diary, GrantRole::Reader));
        assert_eq!(
            world.grants.live_entries(&key, SystemTime::now()).len(),
            2,
            "the second entry did not replace the first"
        );

        let judge = world.judge();
        let admitted = judge
            .decide(&bob, &hello(chain), &CH, None)
            .await
            .expect("the entries serve bob");
        let scope = judge.admission_for(&admitted).scope.expect("a scope");
        let pushes = scope.answers_in.expect("pushes are judged");
        let (names, pushes) = (scope.names, pushes.names);
        let narrowing = scope.narrowing.expect("a grant link narrows in place");
        assert!(!(narrowing.when)(), "entries stand");

        for carried in [format!("{notes}/page"), format!("{diary}/page")] {
            assert!(names(&n(&carried)), "{carried} did not cross");
        }
        assert!(!names(&n("/a/32=data/other")));
        let mine = "/b/member/phone/32=log/x";
        assert!(pushes(&n(&format!("{notes}/page/32=log/x"))));
        assert!(
            !pushes(&n(&format!("{diary}/page/32=log/x"))),
            "a reader entry widens no push"
        );
        assert!(pushes(&n(mine)), "its own devices' answers pass");
        assert!(
            pushes(&n("/a/32=sync/notes/v=2/probe")),
            "a writer entry carries the folder's own group"
        );
        assert!(
            !pushes(&n("/a/32=sync/diary/v=2/probe"))
                && !pushes(&n("/a/32=sync/notes/f1/v=2/probe"))
                && !pushes(&n("/a/32=sync/probe")),
            "the group of a folder the person only reads, of a space nested in the folder, \
             or the owner's others, was pushed"
        );

        // A collection's entry beside them has narrower rules, for all: no
        // word of what else the person does, and no word of theirs on whose
        // context is the newest but their own.
        let (heard, own, newest) = (
            n("/b/32=sync/x"),
            n("/b/32=trust-context/32=metadata"),
            n("/a/32=trust-context/32=metadata"),
        );
        assert!(names(&heard) && pushes(&own) && pushes(&newest));
        let photos = "/a/32=pol/photos";
        world
            .grants
            .put(granted_in(&bob, photos, GrantRole::Writer));
        assert!(!names(&heard) && pushes(&own) && !pushes(&newest));
        assert!(pushes(&n(&format!("{notes}/page/32=log/x"))));
        world.grants.take(&key, &n(photos));

        // A promotion shows at the next packet: no new decision, no new link.
        world.grants.put(granted_in(&bob, diary, GrantRole::Writer));
        assert!(pushes(&n(&format!("{diary}/page/32=log/x"))));
        // And a demotion.
        world.grants.put(granted_in(&bob, notes, GrantRole::Reader));
        assert!(!pushes(&n(&format!("{notes}/page/32=log/x"))));
        assert!(pushes(&n(&format!("{diary}/page/32=log/x"))));
        // Both readers: nothing is pushed but under the person's own devices.
        world.grants.put(granted_in(&bob, diary, GrantRole::Reader));
        assert!(
            !pushes(&n("/a/32=sync/notes/v=2/probe")) && !pushes(&n("/a/32=sync/diary/v=2/probe")),
            "no writer entry stands"
        );
        assert!(!pushes(&n(&format!("{diary}/page/32=log/x"))));
        assert!(pushes(&n(mine)));

        // The notes entry ends: it carries nothing, the diary still does.
        assert!(world.grants.take(&key, &n(notes)).is_some());
        assert!(
            !names(&n(&format!("{notes}/page"))),
            "an ended entry carries nothing"
        );
        assert!(names(&n(&format!("{diary}/page"))));
        assert!(!(narrowing.when)(), "one entry stands: not narrowed");
        // The last ends: nothing of the folders, and the link is narrowed.
        assert!(world.grants.take(&key, &n(diary)).is_some());
        assert!(!names(&n(&format!("{diary}/page"))));
        assert!(
            !names(&n(mine)),
            "nothing crosses with no entry and no mark"
        );
        assert!((narrowing.when)(), "no entry stands: narrowed");
        assert_eq!(
            (narrowing.receives, narrowing.sends),
            (Carries::Interests, Carries::Answers)
        );
    }

    /// A grant link carries channel frames, and the carriage rides the scope's own
    /// narrowing: the link's carrier (`ndn-face-quic`) stops carrying when the scope's
    /// `Narrowing::when` holds, so the entry that ends narrows the NDN scope and stops the
    /// channel frames by one judgement, never two that could differ.
    #[tokio::test]
    async fn a_grant_links_channel_carriage_ends_with_the_narrowing_of_its_last_entry() {
        let (a, b) = (namespace("/a", 10).await, namespace("/b", 20).await);
        let mut world = relay(&a, &[&b], ServePolicy::Own).await;
        world.introductions = Some(Arc::new(Surface));
        let (bob, chain) = b.device("member", "phone", 22).await;
        let key = bob.fingerprint();
        let notes = "/a/32=data/notes";
        world.grants.put(granted_in(&bob, notes, GrantRole::Writer));
        let judge = world.judge();
        let admitted = judge
            .decide(&bob, &hello(chain), &CH, None)
            .await
            .expect("the entry serves bob");
        let admission = judge.admission_for(&admitted);
        assert!(
            admission.channel.carry,
            "a grant link carries channel frames"
        );
        let narrowing = admission
            .scope
            .and_then(|scope| scope.narrowing)
            .expect("a grant link narrows in place");
        assert!(!(narrowing.when)(), "the entry stands: carried");
        assert!(world.grants.take(&key, &n(notes)).is_some());
        assert!(
            (narrowing.when)(),
            "the last entry ended: the scope narrows, and with it the carriage"
        );
    }

    /// A key whose last entry ended and that holds a mark of the folder is
    /// admitted on a departure link: Interests toward this device, answers
    /// toward the peer, the record and the keys that validate it and nothing
    /// else, in no quota; only for a key with a mark, in the namespaces the
    /// mark lists, for as many times as the options say, until the mark's
    /// date; and otherwise the refusal says the grant ended.
    #[tokio::test]
    async fn a_mark_admits_a_departure_link_within_its_bounds_and_nothing_else_does() {
        let (a, b) = (namespace("/a", 10).await, namespace("/b", 20).await);
        let mut world = relay(&a, &[&b], ServePolicy::Own).await;
        world.introductions = Some(Arc::new(Surface));
        let (bob, chain) = b.device("member", "phone", 22).await;
        let (carol, carol_chain) = b.device("member", "tablet", 23).await;
        let key = bob.fingerprint();
        let notes = "/a/32=data/notes";
        let record = "/a/member/laptop/32=log/a/32=data/notes/seq=4";
        let hour = SystemTime::now() + std::time::Duration::from_secs(3600);
        let mark = |key: &PeerKey, until| crate::departures::Departure {
            key: key.fingerprint(),
            namespaces: vec![n("/b")],
            folder: n(notes),
            record: n(record),
            until,
        };
        // The entry ended (by a record, said so), and the mark is held.
        world.grants.put(granted_in(&bob, notes, GrantRole::Writer));
        world.grants.take(&key, &n(notes));
        world.departures.put(mark(&bob, hour), SystemTime::now());

        let judge = world.judge();
        let admitted = judge
            .decide(&bob, &hello(chain.clone()), &CH, None)
            .await
            .expect("the mark admits bob on a departure link");
        let Some(Enrollment::Departure(told)) = &admitted.enrollment else {
            panic!("not a departure link: {:?}", admitted.enrollment);
        };
        assert_eq!(told.len(), 1);
        // Registered: that is the first attempt.
        world.departures.count_attempt(&Who::new(key, []), told);
        assert!(admitted.quota.is_none() && admitted.grant.is_none());
        assert!(admitted.identities.is_empty(), "no identity is recorded");
        let scope = judge.admission_for(&admitted).scope.expect("a scope");
        assert_eq!(
            (scope.receives, scope.sends),
            (Carries::Interests, Carries::Answers)
        );
        assert!(scope.answers_in.is_none() && scope.narrowing.is_none());
        let names = scope.names;
        assert!(names(&n(record)), "the record");
        assert!(names(&n(&format!("{record}/seg=0"))), "its pieces");
        assert!(names(&n("/a/KEY/k1")), "the key that validates it");
        for refused in [
            notes,
            "/a/32=data/notes/page/32=log/x",
            "/a/32=sync/probe",
            "/intro/ask",
            "/b/member/phone/32=log/x",
            "/a/member/laptop/32=log/a/32=data/notes/seq=5",
            // An entry of another collection whose path has a literal `KEY`
            // component is not a key name.
            "/a/member/laptop/32=log/a/32=data/diary/KEY/x/seq=3",
        ] {
            assert!(!names(&n(refused)), "{refused} crossed the departure link");
        }

        // Another key of the namespace has no mark: the refusal of any other.
        let refusal = judge
            .decide(&carol, &hello(carol_chain), &CH, None)
            .await
            .err()
            .expect("a key with no mark is refused");
        assert!(
            refusal.detail.is(code::NOT_SERVED_UNCERTIFIED)
                && !refusal
                    .detail
                    .causes
                    .iter()
                    .any(|c| c.is(code::GRANT_ENDED)),
            "{:?}",
            refusal.detail
        );

        // The attempts bound: three admissions in all, the fourth is refused
        // and says the grant ended.
        for _ in 0..2 {
            let again = judge
                .decide(&bob, &hello(chain.clone()), &CH, None)
                .await
                .expect("within the attempts");
            // The attempt is counted when the link is registered, not here.
            let Some(Enrollment::Departure(marks)) = &again.enrollment else {
                panic!("not a departure link");
            };
            world.departures.count_attempt(&Who::new(key, []), marks);
        }
        let refusal = judge
            .decide(&bob, &hello(chain.clone()), &CH, None)
            .await
            .err()
            .expect("a fourth admission is refused");
        assert!(
            refusal
                .detail
                .causes
                .iter()
                .any(|c| c.is(code::GRANT_ENDED)),
            "{:?}",
            refusal.detail
        );

        // A new record is a new mark with its own attempts; a mark past its
        // date admits no one, with the same refusal.
        world.departures.put(
            crate::departures::Departure {
                record: n("/a/member/laptop/32=log/a/32=data/notes/seq=9"),
                ..mark(&bob, hour)
            },
            SystemTime::now(),
        );
        judge
            .decide(&bob, &hello(chain.clone()), &CH, None)
            .await
            .expect("a new record is a new mark with its own attempts");
        world.departures.put(
            mark(
                &bob,
                SystemTime::now() + std::time::Duration::from_millis(50),
            ),
            SystemTime::now(),
        );
        tokio::time::sleep(std::time::Duration::from_millis(80)).await;
        let refusal = judge
            .decide(&bob, &hello(chain), &CH, None)
            .await
            .err()
            .expect("the mark expired");
        assert!(
            refusal
                .detail
                .causes
                .iter()
                .any(|c| c.is(code::GRANT_ENDED))
        );
    }

    /// A device certificate whose key is named `key_name` (not necessarily under the device
    /// shape), issued by the CA of `ns`, with the chain a hello carries.
    async fn misnamed(ns: &Namespace, key_name: &str, seed: u8) -> (PeerKey, Vec<Bytes>) {
        let key = Ed25519Signer::from_seed(&[seed; 32], n(key_name));
        let cert = certificate(key.key_name(), key.public_key_bytes(), &ns.ca, "NDNCERT").await;
        let peer =
            PeerKey::from_spki(&ndn_security::spki::wrap_ed25519(&key.public_key_bytes())).unwrap();
        (peer, vec![cert, ns.ca_cert.clone()])
    }

    /// What every refusal "not a device certificate" says: the shape expected, what the
    /// certificate's name was, and what to do.
    fn assert_says_the_shape(why: &LinkDetail, ns: &str, received: &str) {
        for part in [
            "/<namespace>/<role>/<device>".to_owned(),
            format!("{ns}/<role>/<device>/KEY/<key-id>/<issuer>/<version>"),
            "one component naming what the device does there, such as member".to_owned(),
            received.to_owned(),
            format!(
                "Issue this device's certificate under that shape, for example {ns}/member/<device>"
            ),
        ] {
            assert!(
                why.text.contains(&part),
                "{part:?} is not in {:?}",
                why.text
            );
        }
        assert_eq!(
            why.param("expected"),
            Some(format!("{ns}/<role>/<device>").as_str())
        );
        assert_eq!(why.param("namespace"), Some(ns));
        assert!(
            why.param("certificate")
                .is_some_and(|c| c.starts_with(received)),
            "{:?}",
            why.params
        );
    }

    /// A certificate of a held namespace that is not named `<ns>/<role>/<device>/KEY/…`
    /// (here a device named with no role) identifies nobody, and the refusal says the
    /// shape, what the name was and what to do (ndn-link.md §7.1).
    #[tokio::test]
    async fn a_certificate_not_of_the_device_shape_is_refused_with_the_shape_and_what_to_do() {
        let home = namespace("/home", 1).await;
        let (peer, chain) = misnamed(&home, "/home/phone/KEY/k", 20).await;
        let world = World::new(
            Bare(Arc::new(keyring_with(home.context())), None, Vec::new()),
            Vec::new(),
            ServePolicy::Own,
        );
        let proven = world
            .judge()
            .identify(&peer, &hello(chain), &CH)
            .await
            .expect("a certificate of the wrong shape identifies nobody; it does not refuse");
        assert!(proven.identities.is_empty());
        let why = proven.why.detail();
        assert!(why.is(code::NOT_DEVICE_CERTIFICATE), "{why:?}");
        assert_says_the_shape(&why, "/home", "/home/phone/KEY/k");
    }

    /// The same for a device of a namespace this device does not hold, checked against the
    /// root its hello carries.
    #[tokio::test]
    async fn a_foreign_certificate_not_of_the_device_shape_is_refused_with_the_shape_and_what_to_do()
     {
        let mine = namespace("/a", 1).await;
        let theirs = namespace("/b", 5).await;
        let (peer, mut chain) = misnamed(&theirs, "/b/phone/KEY/k", 21).await;
        chain.push(theirs.root.clone());
        let world = World::new(
            Bare(Arc::new(keyring_with(mine.context())), None, Vec::new()),
            Vec::new(),
            ServePolicy::Own,
        );
        let proven = world
            .judge()
            .identify(&peer, &hello(chain), &CH)
            .await
            .expect("a certificate of the wrong shape identifies nobody; it does not refuse");
        assert!(proven.identities.is_empty());
        let why = proven.why.detail();
        assert!(why.is(code::FOREIGN_NOT_DEVICE_CERTIFICATE), "{why:?}");
        assert_says_the_shape(&why, "/b", "/b/phone/KEY/k");
        assert!(why.param("root").is_some(), "{:?}", why.params);
    }

    /// The name of a certificate a hostile peer sent is shown cleaned of control and invisible
    /// characters and shortened, in the text and in the fact.
    #[tokio::test]
    async fn the_received_certificate_name_is_cleaned_and_shortened() {
        let hostile = n("/home/x").append("a\u{202e}b\u{7}c\nd");
        let shown = received_name(&hostile);
        assert!(
            !shown.chars().any(|c| c.is_control() || c == '\u{202e}'),
            "{shown:?}"
        );
        assert_eq!(received_name(&n("/home/x/y")), "/home/x/y");

        let long = "y".repeat(400);
        let home = namespace("/home", 1).await;
        let (peer, chain) = misnamed(&home, &format!("/home/phone/{long}/KEY/k"), 22).await;
        let world = World::new(
            Bare(Arc::new(keyring_with(home.context())), None, Vec::new()),
            Vec::new(),
            ServePolicy::Own,
        );
        let proven = world
            .judge()
            .identify(&peer, &hello(chain), &CH)
            .await
            .unwrap();
        let why = proven.why.detail();
        let fact = why.param("certificate").unwrap();
        assert!(why.is(code::NOT_DEVICE_CERTIFICATE), "{why:?}");
        assert!(
            fact.chars().count() <= RECEIVED_NAME_MAX && fact.ends_with('…'),
            "{fact:?}"
        );
        assert!(!why.text.contains(&long), "{:?}", why.text);
        assert!(why.text.contains(fact));
    }

    /// An inviter that also admits enrollment links takes a device with no
    /// certificate (a first contact's hello is empty) as an enrollment link;
    /// while an offer is open that link carries the offer's introduction too,
    /// and still the enrollment's names, and no other.
    #[tokio::test]
    async fn an_enrollment_link_carries_an_open_offers_introduction_too() {
        let a = namespace("/a", 10).await;
        let (_, own) = a.device("node", "laptop", 90).await;
        let mut world = World::new(
            Bare(Arc::new(keyring_with(a.context())), None, own),
            Vec::new(),
            ServePolicy::Own,
        );
        let (key, _) = a.device("member", "phone", 32).await;
        async fn decided(world: &World, key: &PeerKey) -> ndn_face_quic::LinkScope {
            let judge = world.judge();
            let admitted = judge
                .decide(key, &hello(Vec::new()), &CH, None)
                .await
                .expect("a device with no certificate gets a link");
            judge
                .admission_for(&admitted)
                .scope
                .expect("an enrollment link is scoped")
        }
        let scope = decided(&world, &key).await;
        assert!((scope.names)(&n("/a/CA/NEW")), "the enrollment is carried");
        assert!(
            !(scope.names)(&n("/intro/offer")),
            "no offer is open: nothing of an introduction is carried"
        );

        world.introductions = Some(Arc::new(Surface));
        let scope = decided(&world, &key).await;
        assert!(
            (scope.names)(&n("/intro/offer")),
            "the open offer's introduction crosses the enrollment link"
        );
        assert!(
            (scope.names)(&n("/a/CA/NEW")),
            "the enrollment is still carried"
        );
        assert!(
            !(scope.names)(&n("/a/member/phone/album")) && !(scope.names)(&n("/other")),
            "nothing else is"
        );
    }

    /// A peer this device dialled from a code (it has `unidentified_routes`)
    /// is admitted unidentified while its device's namespace is not held
    /// here. Once it is, the link is made again so the device shows a
    /// certificate of it, and a party that still shows none is no device of
    /// it — refused, with why and what to do, not admitted again with the
    /// routes of the introduction.
    #[tokio::test]
    async fn a_dialled_party_still_showing_no_certificate_after_the_relink_is_refused() {
        let a = namespace("/a", 10).await;
        let dialled = |key: Option<KeyFingerprint>, routes: Option<Vec<Name>>| PeerSpec {
            label: "/a/member/laptop".into(),
            key,
            device: Some(n("/a/member/laptop")),
            persistent: false,
            unidentified_routes: routes,
            ..PeerSpec::default()
        };
        let introduction = Some(vec![n("/a/member/laptop/32=held")]);
        // `held`: the namespace is held here; `relinked`: this is the link
        // made again because of it.
        let judged = |held: bool, relinked: bool, peer: PeerSpec| {
            let keyring = if held {
                keyring_with(a.context())
            } else {
                Keyring::new()
            };
            let world = World::new(
                Bare(Arc::new(keyring), None, Vec::new()),
                vec![peer],
                ServePolicy::Own,
            );
            if relinked {
                world.relinked.lock().insert(PeerId(0));
            }
            decide_identified(
                &world.judge(),
                THEIRS,
                Err(Unidentified::NoCertificate),
                Some(PeerId(0)),
                Some(PeerId(0)),
            )
            .map(|admitted| admitted.enrollment)
        };

        let refusal = judged(true, true, dialled(Some(THEIRS), introduction.clone())).expect_err(
            "a held namespace's device shows a certificate of it, or is not that device",
        );
        assert_eq!(refusal.reason, CloseReason::Unrecognized);
        assert!(
            refusal.detail.is(code::EXPECTED_DEVICE_UNCONFIRMED),
            "{:?}",
            refusal.detail
        );
        let said = &refusal.detail.text;
        assert!(
            said.contains("/a/member/laptop") && said.contains("no certificate"),
            "{said}"
        );
        assert!(said.contains("new code"), "it says what to do: {said}");

        // The first link of the dial, whatever is held: the unidentified link
        // of the introduction, which the join judges by the record.
        for held in [false, true] {
            assert_eq!(
                judged(held, false, dialled(Some(THEIRS), introduction.clone())).unwrap(),
                None,
                "held {held}: the first link is admitted unidentified"
            );
        }
        // Made again with the namespace not held (nothing to show yet).
        assert_eq!(
            judged(false, true, dialled(Some(THEIRS), introduction)).unwrap(),
            None
        );
        // A host's own entry for a key (no code's routes) is admitted by its
        // key whatever the namespaces held.
        assert_eq!(
            judged(true, true, dialled(Some(THEIRS), None)).unwrap(),
            None,
            "a host-configured key admits the device"
        );
    }

    /// What an unidentified link to a peer dialled from a code carries: the
    /// answers to what this device asks under the routes it was dialled for,
    /// this device's Interests there, and — of the peer's Interests — only
    /// those under this device's own names (the inviter fetches the joiner's
    /// seal key); the others are dropped, never handed to the forwarder.
    #[tokio::test]
    async fn an_unidentified_dialled_link_carries_only_the_introduction_and_asks_for_own_names() {
        let (a, b) = (namespace("/a", 10).await, namespace("/b", 20).await);
        let (_, own) = b.device("member", "phone", 22).await;
        let routes = vec![
            n("/a/member/laptop/32=held"),
            n("/a/member/laptop/32=intro"),
        ];
        let world = World::new(
            Bare(Arc::new(keyring_with(b.context())), None, own),
            vec![PeerSpec {
                label: "/a/member/laptop".into(),
                key: Some(THEIRS),
                device: Some(n("/a/member/laptop")),
                persistent: false,
                unidentified_routes: Some(routes.clone()),
                ..PeerSpec::default()
            }],
            ServePolicy::Own,
        );
        let _ = &a;
        let judge = world.judge();
        let admitted = decide_identified(
            &judge,
            THEIRS,
            Err(Unidentified::NoCertificate),
            Some(PeerId(0)),
            Some(PeerId(0)),
        )
        .expect("a stranger at a first contact's address is admitted unidentified");
        let scope = judge
            .admission_for(&admitted)
            .scope
            .expect("an unidentified dialled link is scoped");
        let interests = scope
            .interests_in
            .expect("the peer's Interests are judged")
            .names;
        let answers = scope.answers_in.expect("the peer's answers are judged");
        let answers = answers.names;
        let held = n("/a/member/laptop/32=held/x");
        let own_name = n("/b/member/phone/32=seal/x");
        let other = n("/c/private");
        // The peer's Interests: this device's own names only.
        assert!((scope.names)(&own_name) && interests(&own_name));
        assert!(
            !((scope.names)(&held) && interests(&held)),
            "an Interest for the introduction's names is not the peer's to send"
        );
        assert!(!((scope.names)(&other) && interests(&other)));
        // Its answers: under what this device asked for.
        assert!((scope.names)(&held) && answers(&held));
        assert!(!((scope.names)(&own_name) && answers(&own_name)));
        assert!(!((scope.names)(&other) && answers(&other)));
        // This device's own Interests (names judged alone) go out under the
        // routes, and nowhere else.
        assert!((scope.names)(&held));
        assert!(!(scope.names)(&other));
    }

    #[test]
    fn open_relay_admits_scoped_enrollment_only_for_live_served_namespace() {
        let alice = n("/alice");
        let bob = n("/bob");
        let alice_root = KeyFingerprint([0x11; 32]);
        let joiner = KeyFingerprint([0x22; 32]);
        let world = World::new(
            Bare(Arc::new(Keyring::new()), None, Vec::new()),
            Vec::new(),
            ServePolicy::Open {
                quotas: Quotas::default(),
            },
        );
        // Before any device of /alice links to the community relay, a stranger naming /alice is refused.
        {
            let judge = world.judge();
            let err = decide_known(
                &judge,
                joiner,
                Err(Unidentified::NoCertificate),
                None,
                None,
                false,
                Some(&alice),
            )
            .err()
            .expect("open relay must refuse enrollment for an offline namespace");
            assert_eq!(err.reason, CloseReason::NotServed);
        }

        // Once a device of /alice is actively served on this open relay, the joiner is admitted on
        // a strictly scoped OpenRelay enrollment link — while offline /bob stays refused.
        let _live_alice = world
            .quotas
            .take(
                &alice,
                crate::serving::RootOf::Shown(alice_root),
                Some(&Quotas::default()),
                Serving::Stranger,
            )
            .expect("root slot")
            .expect("alice served");

        let judge = world.judge();
        let bob_err = decide_known(
            &judge,
            joiner,
            Err(Unidentified::NoCertificate),
            None,
            None,
            false,
            Some(&bob),
        )
        .err()
        .expect("open relay must refuse enrollment for unserved /bob");
        assert_eq!(bob_err.reason, CloseReason::NotServed);

        let admitted = decide_known(
            &judge,
            joiner,
            Err(Unidentified::NoCertificate),
            None,
            None,
            false,
            Some(&n("/alice/admin/laptop")),
        )
        .expect("open relay admits scoped enrollment for live /alice");
        assert_eq!(
            admitted.enrollment,
            Some(Enrollment::OpenRelay(alice.clone()))
        );
        assert!(
            crate::routes::routes_for(&world.peers, &admitted, false, None).is_empty(),
            "open-relay enrollment installs no routes toward the joiner"
        );

        let admission = judge.admission_for(&admitted);
        assert_eq!(admission.verdict.enrollment_link, Some(vec![alice.clone()]));
        let scope = admission.scope.expect("open-relay enrollment is scoped");
        assert_eq!(scope.receives, Carries::Interests);
        assert_eq!(scope.sends, Carries::Answers);

        // Allowed enrollment, hint, intro, CA, cert, and trust-context names under /alice.
        assert!((scope.names)(&n("/alice/32=trust-context/v=1")));
        assert!((scope.names)(&n("/alice/CA/INFO")));
        assert!((scope.names)(&n("/alice/admin/laptop/KEY/k1/ca/v=1")));
        assert!((scope.names)(&n("/alice/admin/laptop/32=hint/tok")));
        assert!((scope.names)(&n("/alice/admin/laptop/32=intro/offer/1")));

        // Data-plane names, other namespaces, and host-scoped names are refused.
        assert!(!(scope.names)(&n("/alice/32=obj/doc")));
        assert!(!(scope.names)(&n("/alice/32=sync/notes")));
        assert!(!(scope.names)(&n("/alice/32=pol/notes")));
        assert!(!(scope.names)(&n("/alice/admin/laptop/32=chan/live")));
        assert!(!(scope.names)(&n("/bob/32=trust-context/v=1")));
        assert!(!(scope.names)(&n("/localhost/ndn-agent/status")));
    }
}
