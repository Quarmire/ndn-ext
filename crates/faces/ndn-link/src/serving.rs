//! Whom this device serves as a relay: its serving policy and the quotas
//! of the devices it serves for other namespaces.
//!
//! A link nobody asked for — no [`PeerSpec`](crate::PeerSpec) dialled it,
//! expects its key or names its device — is admitted by the serving policy
//! ([`ServePolicy`]), which the deployer chooses:
//!
//! - **own** (the default): devices of the namespaces this device holds a
//!   certificate in (its link key's, or a membership's). A device of a
//!   namespace it holds the trust context of but no certificate in, or of
//!   one it does not hold, is refused ([`CloseReason::NotServed`]).
//! - **listed**: also devices of the namespaces whose root key fingerprint
//!   the deployer listed. When this device holds that namespace's trust
//!   context the device is checked as any of its devices (revocations, link
//!   policy); otherwise its certificate chain is checked offline against
//!   the self-signed root certificate its hello carries, whose key must be
//!   the listed one. Without the trust context nothing can be revoked: a
//!   revoked device of such a namespace keeps linking until its certificate
//!   expires, and the namespace's link policy is not known, so it is not
//!   applied (every role is served).
//! - **open**: devices of any namespace whose hello chain ends in a
//!   self-signed root certificate that validates the device's certificate,
//!   checked offline as for listed ones, under [`Quotas`].
//!
//! The namespace of a device served this way is named by its root
//! certificate (`/<ns>/KEY/<id>`), its device by its certificate
//! (`/<ns>/<role>/<device>`); the relay routes that device name over the
//! link. One root serves a namespace name at a time among the live served
//! links: a device of another root claiming the same name — or the name of,
//! or a name under, a namespace this device holds — is refused, since the
//! relay cannot route both. Its own namespaces are never under quota. The
//! rates of a link served under quotas are by its kind: a stranger the policy
//! admits takes [`Quotas`]' tight ones; a member a grant admits takes the
//! grant link's, far higher ([`GRANT_FRAMES`], [`GRANT_BYTES`]), since the
//! member is authenticated, named by a signed grant and revocable.

use std::collections::HashMap;
use std::sync::Arc;

use ndn_cert::roles::Role;
use ndn_face_quic::{CloseReason, FairShare, KeyFingerprint, RateLimit, SharedRate};
use ndn_mgmt_wire::{LinkDetail, link_code as code};
use ndn_packet::Name;
use parking_lot::Mutex;

use crate::admission::{Admitted, Identity, Judge, Refusal, list};
use crate::policy::{
    GRANT_ANSWERED, GRANT_BYTES, GRANT_FRAMES, GRANT_INTERESTS, GRANTS_BYTES, GRANTS_FRAMES,
};

/// Whom this device serves on links nobody asked for. Expected keys and
/// devices of [`PeerSpec`](crate::PeerSpec)s are admitted whatever it is.
#[derive(Clone, Debug, Default)]
pub enum ServePolicy {
    /// Devices of the namespaces this device holds a certificate in.
    #[default]
    Own,
    /// Those, and devices of the namespaces whose root (anchor) key has
    /// one of these fingerprints; `quotas` bound the listed ones.
    Listed {
        roots: Vec<KeyFingerprint>,
        quotas: Option<Quotas>,
    },
    /// Devices of any namespace whose chain validates to the self-signed
    /// root certificate its hello carries, under `quotas` (its own
    /// namespaces excepted).
    Open { quotas: Quotas },
}

impl ServePolicy {
    /// The policy for status: [`SERVE_OWN`](code::SERVE_OWN),
    /// [`SERVE_LISTED`](code::SERVE_LISTED) (param `listed`: how many
    /// roots) or [`SERVE_OPEN`](code::SERVE_OPEN), with the quotas' params
    /// when bounded ([`Quotas::params`]). Sentences: `own namespaces`, `own
    /// namespaces + 2 listed (quotas: …)`, `open (quotas: …)`.
    pub fn detail(&self) -> LinkDetail {
        match self {
            Self::Own => LinkDetail::new(code::SERVE_OWN, "own namespaces"),
            Self::Listed { roots, quotas } => {
                let text = quotas
                    .map(|q| format!(" (quotas: {})", q.describe()))
                    .unwrap_or_default();
                let detail = LinkDetail::new(
                    code::SERVE_LISTED,
                    format!("own namespaces + {} listed{text}", roots.len()),
                )
                .with("listed", roots.len());
                match quotas {
                    Some(q) => q.params(detail),
                    None => detail,
                }
            }
            Self::Open { quotas } => quotas.params(LinkDetail::new(
                code::SERVE_OPEN,
                format!("open (quotas: {})", quotas.describe()),
            )),
        }
    }
}

/// Bounds on the devices a relay serves for namespaces other than its own:
/// the strangers its policy admits. Rates are per second, with bursts; the
/// members a grant admits take the grant link's ([`GRANT_FRAMES`]).
#[derive(Clone, Copy, Debug)]
pub struct Quotas {
    /// Served links at once, all namespaces together.
    pub links_total: usize,
    /// Served links at once of one namespace (one root key).
    pub links_per_namespace: usize,
    /// Packets one served stranger may send.
    pub interests_per_key: RateLimit,
    /// Packets all served strangers of one namespace may send together.
    pub interests_per_namespace: RateLimit,
}

impl Default for Quotas {
    /// 256 links, 32 per namespace; 100/s per key (burst 200), 400/s per
    /// namespace (burst 800): a household's devices browsing and syncing
    /// through a small server, without one namespace starving the others.
    fn default() -> Self {
        Self {
            links_total: 256,
            links_per_namespace: 32,
            interests_per_key: RateLimit {
                burst: 200,
                per_sec: 100,
            },
            interests_per_namespace: RateLimit {
                burst: 800,
                per_sec: 400,
            },
        }
    }
}

impl Quotas {
    /// `256 links, 32 per namespace, 100/s per key, 400/s per namespace`.
    pub fn describe(&self) -> String {
        format!(
            "{} links, {} per namespace, {}/s per key, {}/s per namespace",
            self.links_total,
            self.links_per_namespace,
            self.interests_per_key.per_sec,
            self.interests_per_namespace.per_sec
        )
    }

    /// `detail` with the quotas as params: `links_total`,
    /// `links_per_namespace`, `interests_per_key` and
    /// `interests_per_namespace` (per second).
    pub fn params(&self, detail: LinkDetail) -> LinkDetail {
        detail
            .with("links_total", self.links_total)
            .with("links_per_namespace", self.links_per_namespace)
            .with("interests_per_key", self.interests_per_key.per_sec)
            .with(
                "interests_per_namespace",
                self.interests_per_namespace.per_sec,
            )
    }
}

/// The links served for other namespaces now: how many per root, which root
/// each namespace name is bound to, and each root's shared rate.
#[derive(Default)]
pub(crate) struct QuotaState {
    live: Arc<Mutex<Live>>,
}

#[derive(Default)]
struct Live {
    total: usize,
    roots: HashMap<KeyFingerprint, RootLive>,
    /// What each namespace name is bound to while links of it live.
    names: HashMap<Name, Bound>,
}

struct Bound {
    root: KeyFingerprint,
    /// A device of the namespace as it is held here was served: any anchor of the held
    /// context is the same namespace, also one that came since or is gone.
    held: bool,
    links: usize,
}

/// By what a served device's namespace is told from another of its name.
#[derive(Clone, Copy)]
pub(crate) enum RootOf<'a> {
    /// The root its hello shows: the namespace isn't held here.
    Shown(KeyFingerprint),
    /// The anchors of the context held here.
    Held(&'a [KeyFingerprint]),
}

struct RootLive {
    links: usize,
    /// The rates the strangers of this root share, once one is served.
    stranger: Option<Arc<SharedRate>>,
    /// The rates the granted members of this root share, once one is served.
    granted: Option<Arc<SharedRate>>,
    /// The fair share of channel bytes the granted members of this root
    /// share, once one is served (ndn-link.md §17A).
    channel: Option<FairShare>,
    /// The rates the guests of this root's namespace share, once one is served.
    guests: Option<Arc<SharedRate>>,
}

/// Whom a served link is for, which decides the rates it takes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Serving {
    /// A stranger the serving policy admitted: [`Quotas`]' rates.
    Stranger,
    /// A member a grant admitted: the grant link's rates ([`GRANT_FRAMES`]).
    Granted,
    /// A guest of a namespace this device holds a certificate in: its own
    /// namespace, but a guest is "a friend's device, short-lived", so its link
    /// takes the grant link's rates and bounds, with the guests of the
    /// namespace sharing one bucket (round 12, L2).
    Guest,
}

/// What a served link takes from its peer: its own rates and the buckets its
/// namespace's links share.
#[derive(Clone)]
pub(crate) struct Limits {
    /// Whom the link is for.
    pub(crate) serving: Serving,
    pub(crate) rate: RateLimit,
    pub(crate) bandwidth: Option<RateLimit>,
    /// A bound on the Interests alone, below `rate` ([`GRANT_INTERESTS`]).
    pub(crate) interests: Option<RateLimit>,
    /// A bound on the bytes this device answers the peer ([`GRANT_ANSWERED`]).
    pub(crate) answered: Option<RateLimit>,
    pub(crate) shared: Arc<SharedRate>,
    /// For a grant link: the namespace's fair share of channel bytes, which
    /// the link's channel frames count against; none for any other.
    pub(crate) channel: Option<FairShare>,
}

/// What a link is under when an identity decides it: when the identity that
/// decided it ends and another still admits it, the link stays only if these
/// are the same.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Terms {
    /// The rates it takes, and whose links it shares them with; `None`: none.
    limits: Option<(Serving, KeyFingerprint)>,
    /// It carries channel frames under no limits (a guest's carries none).
    channel: bool,
    /// It is the device the link's peer entry expects.
    expected: bool,
}

/// One served link's place among the quotas; dropping it gives it back.
pub(crate) struct QuotaSlot {
    live: Arc<Mutex<Live>>,
    pub(crate) namespace: Name,
    root: KeyFingerprint,
    /// What the link takes, under quotas.
    pub(crate) limits: Option<Limits>,
}

impl Drop for QuotaSlot {
    fn drop(&mut self) {
        let mut live = self.live.lock();
        live.total -= 1;
        if let Some(root) = live.roots.get_mut(&self.root) {
            root.links -= 1;
            if root.links == 0 {
                live.roots.remove(&self.root);
            }
        }
        if let Some(bound) = live.names.get_mut(&self.namespace) {
            bound.links -= 1;
            if bound.links == 0 {
                live.names.remove(&self.namespace);
            }
        }
    }
}

impl QuotaState {
    /// A slot for a link of `namespace`, known by `root`, under
    /// `quotas` (none: only the one-root-per-name rule), taking the rates of
    /// `serving`. A held namespace has the root its name is bound to, or its
    /// first anchor by fingerprint order; `None`: it has no anchor.
    pub(crate) fn take(
        &self,
        namespace: &Name,
        root: RootOf<'_>,
        quotas: Option<&Quotas>,
        serving: Serving,
    ) -> Option<Result<QuotaSlot, Refusal>> {
        let mut live = self.live.lock();
        let (root, held) = match root {
            RootOf::Shown(root) => (root, false),
            RootOf::Held(anchors) => {
                let bound = live.names.get(namespace);
                let same = bound.filter(|b| b.held || anchors.contains(&b.root));
                (
                    same.map(|b| b.root).or(anchors.iter().min().copied())?,
                    true,
                )
            }
        };
        Some(live.take(&self.live, namespace, (root, held), quotas, serving))
    }

    /// The live served namespace matching `target` (either `target` itself, or a namespace that is
    /// a prefix of `target`), if at least one device of that namespace is currently linked here.
    pub(crate) fn serving_namespace_for(&self, target: &Name) -> Option<Name> {
        let live = self.live.lock();
        if !target.is_empty() && live.names.contains_key(target) {
            return Some(target.clone());
        }
        live.names
            .keys()
            .find(|ns| !ns.is_empty() && target.has_prefix(ns))
            .cloned()
    }
}

impl Live {
    fn take(
        &mut self,
        this: &Arc<Mutex<Live>>,
        namespace: &Name,
        (root, held): (KeyFingerprint, bool),
        quotas: Option<&Quotas>,
        serving: Serving,
    ) -> Result<QuotaSlot, Refusal> {
        let live = self;
        if let Some(Bound { root: bound, .. }) = live.names.get(namespace)
            && *bound != root
        {
            return Err(Refusal::new(
                CloseReason::NotServed,
                LinkDetail::new(
                    code::NAMESPACE_COLLIDES,
                    format!(
                        "this relay serves {namespace} for the devices of another root key ({bound}) now, \
                         and yours is {root}: the names collide, and the relay cannot route both. Use a \
                         relay that does not serve the other {namespace}, or name your namespace apart"
                    ),
                )
                .with("namespace", namespace)
                .with("bound_root", bound)
                .with("root", root),
            ));
        }
        let root_links = live.roots.get(&root).map_or(0, |r| r.links);
        if let Some(q) = quotas {
            if root_links >= q.links_per_namespace {
                return Err(Refusal::new(
                    CloseReason::Busy,
                    LinkDetail::new(
                        code::QUOTA_NAMESPACE_LINKS,
                        format!(
                            "this relay serves at most {} links of a namespace at once, and {namespace} has \
                             {root_links} here now: close another of its devices' links to this relay, try \
                             again later, or use another relay",
                            q.links_per_namespace
                        ),
                    )
                    .with("max", q.links_per_namespace)
                    .with("namespace", namespace)
                    .with("links", root_links),
                ));
            }
            if live.total >= q.links_total {
                return Err(Refusal::new(
                    CloseReason::Busy,
                    LinkDetail::new(
                        code::QUOTA_LINKS,
                        format!(
                            "this relay serves at most {} links of other namespaces at once and has {} now: \
                             try again later, or use another relay",
                            q.links_total, live.total
                        ),
                    )
                    .with("max", q.links_total)
                    .with("links", live.total),
                ));
            }
        }
        live.total += 1;
        let entry = live.roots.entry(root).or_insert_with(|| RootLive {
            links: 0,
            stranger: None,
            granted: None,
            channel: None,
            guests: None,
        });
        entry.links += 1;
        let limits = quotas.map(|q| match serving {
            Serving::Stranger => Limits {
                serving,
                rate: q.interests_per_key,
                bandwidth: None,
                interests: None,
                answered: None,
                shared: Arc::clone(entry.stranger.get_or_insert_with(|| {
                    Arc::new(SharedRate::new(q.interests_per_namespace, None))
                })),
                channel: None,
            },
            Serving::Granted => Limits {
                serving,
                rate: GRANT_FRAMES,
                bandwidth: Some(GRANT_BYTES),
                interests: Some(GRANT_INTERESTS),
                answered: Some(GRANT_ANSWERED),
                shared: Arc::clone(entry.granted.get_or_insert_with(|| {
                    Arc::new(SharedRate::new(GRANTS_FRAMES, Some(GRANTS_BYTES)))
                })),
                channel: Some(entry.channel.get_or_insert_with(FairShare::default).clone()),
            },
            Serving::Guest => Limits {
                serving,
                rate: GRANT_FRAMES,
                bandwidth: Some(GRANT_BYTES),
                interests: Some(GRANT_INTERESTS),
                answered: Some(GRANT_ANSWERED),
                shared: Arc::clone(entry.guests.get_or_insert_with(|| {
                    Arc::new(SharedRate::new(GRANTS_FRAMES, Some(GRANTS_BYTES)))
                })),
                channel: None,
            },
        });
        let bound = live.names.entry(namespace.clone()).or_insert(Bound {
            root,
            held,
            links: 0,
        });
        bound.held |= held;
        bound.links += 1;
        Ok(QuotaSlot {
            live: Arc::clone(this),
            namespace: namespace.clone(),
            root,
            limits,
        })
    }
}

impl Judge<'_> {
    /// The [`Terms`] each identity of `admitted` would put the link under, in
    /// their order. Asked while the link's quota slots are still with it.
    pub(crate) fn terms(&self, admitted: &Admitted) -> Vec<Terms> {
        let expects = admitted
            .peer
            .and_then(|id| self.peers.get(id))
            .and_then(|p| p.device.clone());
        let slots = || admitted.quota.iter().chain(&admitted.quotas);
        let ids = admitted.identities.iter();
        ids.map(|id| {
            // An identity has a slot of its own, and a link one identity of a namespace.
            let limits = slots()
                .find(|slot| slot.namespace == id.namespace)
                .and_then(|slot| Some((slot.limits.as_ref()?.serving, slot.root)));
            Terms {
                limits,
                channel: limits.is_none() && id.role != Role::Guest,
                expected: expects.as_ref() == Some(&id.device),
            }
        })
        .collect()
    }

    /// The held namespaces this device holds a certificate in.
    pub(crate) fn own_namespaces(&self) -> Vec<Name> {
        self.trust
            .keyring()
            .contexts()
            .iter()
            .map(|c| c.namespace().clone())
            .filter(|ns| !ns.is_empty() && self.own_role_in(ns).is_some())
            .collect()
    }

    /// The namespaces this device follows: the held ones (non-empty) it
    /// holds no certificate in.
    pub(crate) fn followed_namespaces(&self) -> Vec<Name> {
        let own = self.own_namespaces();
        let mut followed: Vec<Name> = Vec::new();
        for ctx in self.trust.keyring().contexts() {
            let ns = ctx.namespace();
            if !ns.is_empty() && !own.contains(ns) && !followed.contains(ns) {
                followed.push(ns.clone());
            }
        }
        followed
    }

    /// Whether the serving policy serves `id`, a device linking unasked,
    /// and its quota slot when it is served for a namespace other than this
    /// device's own.
    pub(crate) fn serves(&self, id: &Identity) -> Result<Option<QuotaSlot>, Refusal> {
        let own = self.own_namespaces();
        let own_text = if own.is_empty() {
            "this relay holds no certificate, so it serves no namespace of its own".to_string()
        } else {
            format!(
                "this relay serves devices of its own namespaces ({})",
                list(&own)
            )
        };
        // `own`: the namespaces it serves as its own, absent when none.
        let with_own = |detail: LinkDetail| {
            if own.is_empty() {
                detail
            } else {
                detail.with("own", list(&own))
            }
        };
        let root = match id.served {
            Some(root) => root,
            None => {
                if own.contains(&id.namespace) {
                    // Own namespace: never limited, but for a guest ("a friend's
                    // device, short-lived"), which takes the grant link's rates and
                    // bounds (round 12, L2).
                    if id.role != Role::Guest {
                        return Ok(None);
                    }
                    return self
                        .quotas
                        .take(
                            &id.namespace,
                            RootOf::Held(&self.held_roots(&id.namespace)),
                            Some(&Quotas {
                                links_total: usize::MAX,
                                links_per_namespace: usize::MAX,
                                ..Quotas::default()
                            }),
                            Serving::Guest,
                        )
                        .transpose();
                }
                let anchors = self.held_roots(&id.namespace);
                if let ServePolicy::Listed { roots, quotas } = self.serve
                    && anchors.iter().any(|a| roots.contains(a))
                {
                    return self
                        .quotas
                        .take(
                            &id.namespace,
                            RootOf::Held(&anchors),
                            quotas.as_ref(),
                            Serving::Stranger,
                        )
                        .transpose();
                }
                // A device of a namespace this device holds, under an open
                // policy ("any namespace"): checked as any device of it.
                if let ServePolicy::Open { quotas } = self.serve
                    && !anchors.is_empty()
                {
                    return self
                        .quotas
                        .take(
                            &id.namespace,
                            RootOf::Held(&anchors),
                            Some(quotas),
                            Serving::Stranger,
                        )
                        .transpose();
                }
                let anchors = anchors
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join(", ");
                let listed = match self.serve {
                    ServePolicy::Listed { roots, .. } => Some(roots.len()),
                    _ => None,
                };
                let listed_text = listed
                    .map(|n| {
                        format!(
                            " and of {n} namespaces listed by root key fingerprint, which {}'s ({anchors}) is not",
                            id.namespace,
                        )
                    })
                    .unwrap_or_default();
                let mut detail = with_own(
                    LinkDetail::new(
                        code::NOT_SERVED_UNCERTIFIED,
                        format!(
                            "{own_text}{listed_text}; you are {} of {}, whose trust context it holds but which it \
                             holds no certificate in. Its operator can serve other namespaces by their root \
                             key fingerprint, grant your key a link by inviting you (an introduction grants \
                             the person it admits, ndn-link §8.7), or you can use a relay that serves yours",
                            id.device, id.namespace
                        ),
                    )
                    .with("device", &id.device)
                    .with("namespace", &id.namespace),
                );
                if let Some(n) = listed {
                    detail = detail.with("listed", n).with("roots", anchors);
                }
                return Err(Refusal::new(CloseReason::NotServed, detail));
            }
        };
        match self.serve {
            ServePolicy::Listed { roots, quotas } if roots.contains(&root) => {
                self.quotas
                    .take(
                        &id.namespace,
                        RootOf::Shown(root),
                        quotas.as_ref(),
                        Serving::Stranger,
                    )
                    .transpose()
            }
            ServePolicy::Open { quotas } => self
                .quotas
                .take(
                    &id.namespace,
                    RootOf::Shown(root),
                    Some(quotas),
                    Serving::Stranger,
                )
                .transpose(),
            ServePolicy::Listed { roots, .. } => Err(Refusal::new(
                CloseReason::NotServed,
                with_own(
                    LinkDetail::new(
                        code::NOT_SERVED_UNLISTED,
                        format!(
                            "{own_text} and of {} namespaces listed by root key fingerprint; you are {} of {}, \
                             whose root key {root} is not listed. Its operator can list it, grant your key \
                             a link by inviting you (an introduction grants the person it admits, \
                             ndn-link §8.7), or you can use a relay that serves yours",
                            roots.len(),
                            id.device,
                            id.namespace
                        ),
                    )
                    .with("listed", roots.len())
                    .with("device", &id.device)
                    .with("namespace", &id.namespace)
                    .with("root", root),
                ),
            )),
            ServePolicy::Own => Err(Refusal::new(
                CloseReason::NotServed,
                with_own(
                    LinkDetail::new(
                        code::NOT_SERVED_OWN,
                        format!(
                            "{own_text}; you are {} of {} (root key {root}). Its operator can serve other \
                             namespaces by their root key fingerprint, grant your key a link by inviting \
                             you (an introduction grants the person it admits, ndn-link §8.7), or you can \
                             use a relay that serves yours",
                            id.device, id.namespace
                        ),
                    )
                    .with("device", &id.device)
                    .with("namespace", &id.namespace)
                    .with("root", root),
                ),
            )),
        }
    }

    /// The fingerprints of the anchor keys of the held namespace `ns`.
    pub(crate) fn held_roots(&self, ns: &Name) -> Vec<KeyFingerprint> {
        self.trust
            .keyring()
            .contexts()
            .iter()
            .filter(|c| c.namespace() == ns)
            .flat_map(|c| {
                c.anchors()
                    .iter()
                    .map(|a| KeyFingerprint::of_ndn_key(&a.value().public_key))
                    .collect::<Vec<_>>()
            })
            .collect()
    }
}
