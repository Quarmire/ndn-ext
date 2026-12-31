//! Showing that one knows a person's trust context (`ndn-rs/docs/specs/ndn-link.md` §5.11).
//!
//! Whoever looks for a person at an old address finds the computer they recovered on, which knows
//! nobody any more. Its hello shows, for versions held of that person's context, a value only
//! somebody who has the version's packet can make or check, and only for this connection. So a
//! stranger who scans addresses gets nothing, and whoever else sits there can't tell who is sought.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Weak};
use std::time::{Duration, Instant};

use bytes::Bytes;
use hmac::{Hmac, KeyInit, Mac};
use ndn_face_quic::{ChannelBinding, LINE_PROOFS_MAX};
use ndn_packet::{Data, Name};
use ndn_security::{Certificate, SignedTrustContext};
use parking_lot::Mutex;
use sha2::{Digest, Sha256};

use crate::host::LinkTrust;
use crate::policy::{OLD_CERTIFICATE_PAUSE, OLD_CERTIFICATES_AT_ONCE};
use crate::slots::source_of;

/// Who makes a proof: else it could be given back to who made it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Side {
    Dials,
    Listens,
}

impl Side {
    fn label(self) -> &'static [u8] {
        match self {
            Self::Dials => b"ndn-link line proof, dialer\0",
            Self::Listens => b"ndn-link line proof, listener\0",
        }
    }
}

/// A version's packet as a key. Not its plain digest, which is its full name's last component.
fn key_of(packet: &[u8]) -> [u8; 32] {
    let of = Sha256::new().chain_update(b"ndn-link line key\0");
    of.chain_update(packet).finalize().into()
}

fn mac(key: &[u8; 32], side: Side, channel: &ChannelBinding) -> Hmac<Sha256> {
    let mac = <Hmac<Sha256> as KeyInit>::new_from_slice(key).expect("a key of any length");
    mac.chain_update(side.label()).chain_update(channel)
}

/// The versions held of one namespace.
struct Line {
    newest: u64,
    /// By version.
    keys: Vec<[u8; 32]>,
    /// Those of `keys` that are shown.
    shown: Vec<usize>,
    /// The versions themselves, for who shows an old certificate: read once one does, and dropped
    /// after [`OPENED_STAY`] without use, for they may be large.
    opened: Mutex<Option<Opened>>,
}

struct Opened {
    used: tokio::time::Instant,
    versions: Arc<Vec<(SignedTrustContext, Data)>>,
}

/// How long the versions stay opened that nobody shows an old certificate for.
const OPENED_STAY: Duration = Duration::from_secs(60);

/// The versions in `packets`, oldest first. Their signatures aren't checked.
fn open(packets: Vec<Bytes>) -> Vec<(SignedTrustContext, Data)> {
    let open = |packet: Bytes| {
        let data = Data::decode(packet).ok()?;
        let version = data.name.components().last()?.as_version()?;
        let ctx = SignedTrustContext::decode_content(data.content()?, version).ok()?;
        Some((ctx, data))
    };
    let mut held: Vec<_> = packets.into_iter().filter_map(open).collect();
    held.sort_by_key(|(ctx, _)| ctx.version());
    held
}

impl Line {
    fn new(packets: Vec<Bytes>) -> Option<Self> {
        let held = open(packets);
        let last = held.len().checked_sub(1)?;
        // Version 1, which everybody has whom the name proves the line to, and the oldest; the
        // newest; and the last before it with other roots, for who holds no first version.
        let mut shown = vec![0, last];
        let changed = |i: &usize| held[i - 1].0.changes_roots(&held[*i].0);
        shown.extend((1..last).rev().find(changed));
        shown.extend(held.iter().position(|(ctx, _)| ctx.version() == 1));
        shown.sort_unstable();
        shown.dedup();
        Some(Self {
            newest: held[last].0.version(),
            keys: held.iter().map(|(_, data)| key_of(data.raw())).collect(),
            shown,
            opened: Mutex::default(),
        })
    }

    fn opened(
        self: &Arc<Self>,
        read: impl FnOnce() -> Vec<Bytes>,
    ) -> Arc<Vec<(SignedTrustContext, Data)>> {
        let mut opened = self.opened.lock();
        let used = tokio::time::Instant::now();
        if let Some(opened) = opened.as_mut() {
            opened.used = used;
            return Arc::clone(&opened.versions);
        }
        let versions = Arc::new(open(read()));
        *opened = Some(Opened {
            used,
            versions: Arc::clone(&versions),
        });
        tokio::spawn(drop_unused(Arc::downgrade(self), used));
        versions
    }
}

async fn drop_unused(line: Weak<Line>, mut used: tokio::time::Instant) {
    loop {
        tokio::time::sleep_until(used + OPENED_STAY).await;
        let Some(line) = line.upgrade() else { return };
        let mut opened = line.opened.lock();
        match opened.as_ref() {
            Some(opened) if opened.used > used => used = opened.used,
            _ => {
                *opened = None;
                return;
            }
        }
    }
}

/// How long what was read of a namespace stands at least when it isn't what is held: the newest
/// version isn't written yet, or its file is damaged. Any stranger's hello asks for it.
const READ_AGAIN: Duration = Duration::from_secs(60);

/// What was read of a namespace's versions while `held` was the one held.
struct Read {
    held: u64,
    at: Instant,
    line: Option<Arc<Line>>,
}

impl Read {
    fn stands(&self, held: u64, now: Instant) -> bool {
        let complete = self.line.as_ref().is_some_and(|line| line.newest == held);
        self.held == held && (complete || now.duration_since(self.at) < READ_AGAIN)
    }
}

/// The lines of the namespaces a link was made about, read once for each version held.
#[derive(Default)]
pub(crate) struct Lines {
    read: Mutex<HashMap<Name, Read>>,
    /// From where an old certificate was looked at, and when.
    looked: Mutex<HashMap<IpAddr, Instant>>,
}

impl Lines {
    fn of(&self, trust: &dyn LinkTrust, namespace: &Name) -> Option<Arc<Line>> {
        let held = trust.keyring().held(namespace)?.version();
        let now = Instant::now();
        if let Some(read) = self.read.lock().get(namespace)
            && read.stands(held, now)
        {
            return read.line.clone();
        }
        let line = Line::new(trust.kept_versions(namespace)).map(Arc::new);
        let read = Read {
            held,
            at: now,
            line: line.clone(),
        };
        self.read.lock().insert(namespace.clone(), read);
        line
    }

    /// Whether an old certificate shown from `from` is looked at now: once in
    /// [`OLD_CERTIFICATE_PAUSE`] from one address, from [`OLD_CERTIFICATES_AT_ONCE`] in all.
    pub(crate) fn looks(&self, from: IpAddr, now: Instant) -> bool {
        let mut looked = self.looked.lock();
        looked.retain(|_, at| now.duration_since(*at) < OLD_CERTIFICATE_PAUSE);
        let from = source_of(from);
        let looks = looked.len() < OLD_CERTIFICATES_AT_ONCE && !looked.contains_key(&from);
        if looks {
            looked.insert(from, now);
        }
        looks
    }

    /// The one version of `namespace` kept here by which the certificate `leaf`, shown with its
    /// `issuers`, may hold: the newest that revokes none of them and has the key that signed the
    /// last of them as an anchor. Nothing is verified for that, neither them nor the version.
    pub(crate) fn may_hold_by(
        &self,
        trust: &dyn LinkTrust,
        namespace: &Name,
        leaf: &Certificate,
        issuers: &[Certificate],
    ) -> Option<Data> {
        let line = self.of(trust, namespace)?;
        let opened = line.opened(|| trust.kept_versions(namespace));
        let by = issuers.last().unwrap_or(leaf).issuer.as_deref()?;
        let certificates = || std::iter::once(leaf).chain(issuers);
        let holds = |(version, _): &&(SignedTrustContext, Data)| {
            version.is_anchor(by) && !certificates().any(|c| version.is_revoked(&c.name))
        };
        let (_, data) = opened.iter().rev().find(holds)?;
        Data::decode(data.raw().clone()).ok()
    }

    /// What shows on `channel` that this device, which `side` says it is there, knows the line of
    /// `namespace`. Empty if it keeps no version.
    pub(crate) fn proofs(
        &self,
        trust: &dyn LinkTrust,
        namespace: &Name,
        side: Side,
        channel: &ChannelBinding,
    ) -> Vec<[u8; 32]> {
        let Some(line) = self.of(trust, namespace) else {
            return Vec::new();
        };
        let keys = line.shown.iter().map(|i| &line.keys[*i]);
        let made = keys.map(|key| mac(key, side, channel).finalize().into_bytes().into());
        made.take(LINE_PROOFS_MAX).collect()
    }

    /// Whether one of `proofs`, which `side` made for `channel`, is of a version of `namespace`
    /// kept here.
    pub(crate) fn proves(
        &self,
        trust: &dyn LinkTrust,
        namespace: &Name,
        side: Side,
        channel: &ChannelBinding,
        proofs: &[[u8; 32]],
    ) -> bool {
        if proofs.is_empty() {
            return false;
        }
        let Some(line) = self.of(trust, namespace) else {
            return false;
        };
        line.keys.iter().any(|key| {
            let of = mac(key, side, channel);
            (proofs.iter()).any(|proof| of.clone().verify_slice(proof).is_ok())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use ndn_face_quic::KeyFingerprint;
    use ndn_security::{Certificate, Ed25519Signer, KeyRole, Keyring, Signer};

    /// Version 1, the oldest and the newest held, and the last before it with other roots are
    /// shown; a proof of any version kept is taken.
    #[tokio::test]
    async fn the_versions_everybody_may_have_are_shown() {
        let ns: Name = "/a".parse().unwrap();
        let signer = |i: u8| {
            let key = ns.clone().append("KEY").append([i]);
            Arc::new(Ed25519Signer::from_seed(&[i; 32], key))
        };
        let (old, new, kit) = (signer(1), signer(2), signer(3));
        let version = async |v: u64, root: &Arc<Ed25519Signer>| {
            let ctx = SignedTrustContext::hierarchical(ns.clone()).with_version(v);
            let ctx = ctx.with_key_role(KeyRole::RECOVERY_ANCHOR, kit.key_name().clone());
            for key in [root, &kit] {
                let key: Arc<dyn Signer> = key.clone();
                assert!(ctx.add_anchor(ndn_cert::recovery_anchor(key).await.unwrap()));
            }
            ctx.sign_into_data(root.as_ref()).unwrap().raw().clone()
        };
        let mut all = Vec::new();
        for v in 1..=8 {
            all.push(version(v, if v < 5 { &old } else { &new }).await);
        }
        for (from, shown) in [
            (0, &[0, 4, 7][..]),
            (2, &[0, 2, 5]),
            (6, &[0, 1]),
            (7, &[0]),
        ] {
            let mut kept = all[from..].to_vec();
            kept.reverse();
            let line = Line::new(kept).unwrap();
            assert_eq!((line.newest, &line.shown[..]), (8, shown), "from {from}");
        }
        assert!(Line::new(Vec::new()).is_none());
    }

    struct Counts(Arc<Keyring>, Vec<Bytes>, AtomicUsize);

    impl LinkTrust for Counts {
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
        fn kept_versions(&self, _: &Name) -> Vec<Bytes> {
            self.2.fetch_add(1, Ordering::Relaxed);
            self.1.clone()
        }
    }

    /// Strangers' hellos have the versions read once, also where the newest can't be, or none is
    /// kept; and once more when another is held.
    #[tokio::test]
    async fn many_hellos_read_the_versions_once() {
        let ns: Name = "/a".parse().unwrap();
        let root = Arc::new(Ed25519Signer::from_seed(
            &[1; 32],
            "/a/KEY/r".parse().unwrap(),
        ));
        let version = async |v: u64| {
            let ctx = SignedTrustContext::hierarchical(ns.clone()).with_version(v);
            let key: Arc<dyn Signer> = root.clone();
            assert!(ctx.add_anchor(ndn_cert::recovery_anchor(key).await.unwrap()));
            ctx.sign_into_data(root.as_ref()).unwrap()
        };
        let (first, second) = (version(1).await, version(2).await);
        let open =
            async |data: &Data| Arc::new(SignedTrustContext::open_signed(data).await.unwrap().0);
        let raw = |data: &Data| data.raw().clone();
        let damaged = raw(&second).slice(..40);
        for kept in [vec![raw(&first)], vec![raw(&first), damaged], Vec::new()] {
            let keyring = Arc::new(Keyring::new());
            keyring.adopt(open(&first).await).unwrap();
            let trust = Counts(keyring, kept, AtomicUsize::new(0));
            let lines = Lines::default();
            let hello = || lines.proves(&trust, &ns, Side::Dials, &[0; 32], &[[7; 32]]);
            for reads in [1, 2] {
                if reads == 2 {
                    trust.0.adopt_update(open(&second).await).unwrap();
                }
                for _ in 0..20 {
                    assert!(!hello());
                }
                assert_eq!(trust.2.load(Ordering::Relaxed), reads);
            }
        }
    }

    /// Five hundred versions are kept, and strangers show old certificates again and again: the
    /// versions are read once for that, and one is given to be checked, the newest that ended none
    /// of what was shown.
    #[tokio::test(start_paused = true)]
    async fn an_old_certificate_costs_one_version() {
        let ns: Name = "/a".parse().unwrap();
        let root = Arc::new(Ed25519Signer::from_seed(
            &[1; 32],
            "/a/KEY/r".parse().unwrap(),
        ));
        let key: Arc<dyn Signer> = root.clone();
        let anchor = ndn_cert::recovery_anchor(key).await.unwrap();
        let mut ctx = SignedTrustContext::hierarchical(ns.clone());
        assert!(ctx.add_anchor(anchor.clone()));
        let (mut kept, ca) = (Vec::new(), "/a/CA/KEY/ca".parse::<Name>().unwrap());
        for v in 1..=500 {
            if v == 300 {
                ctx = ctx.with_revocation(ca.clone());
            }
            ctx = ctx.with_version(v);
            kept.push(ctx.sign_into_data(root.as_ref()).unwrap().raw().clone());
        }
        let keyring = Arc::new(Keyring::new());
        keyring.adopt(Arc::new(ctx)).unwrap();
        let trust = Counts(keyring, kept, AtomicUsize::new(0));
        let named = |name: &str, issuer: &str| Certificate {
            name: Arc::new(name.parse().unwrap()),
            issuer: Some(Arc::new(issuer.parse().unwrap())),
            ..anchor.clone()
        };
        let leaf = named("/a/member/tablet/KEY/k/NA/v=1", "/a/CA/KEY/ca");
        let by_ca = named("/a/CA/KEY/ca/NA/v=1", "/a/KEY/r");
        let by_nobody = named("/a/CA/KEY/ca/NA/v=1", "/a/KEY/another");
        let lines = Lines::default();
        for _ in 0..50 {
            let given = |issuers: &[Certificate]| {
                let data = lines.may_hold_by(&trust, &ns, &leaf, issuers)?;
                data.name.components().last()?.as_version()
            };
            assert_eq!(given(std::slice::from_ref(&by_ca)), Some(299));
            assert_eq!(given(std::slice::from_ref(&by_nobody)), None);
        }
        // Once for the proofs, once for these.
        let reads = || trust.2.load(Ordering::Relaxed);
        assert_eq!(reads(), 2);
        // They stay as long as they are used, and not much longer.
        let line = lines.of(&trust, &ns).unwrap();
        for _ in 0..3 {
            tokio::time::sleep(OPENED_STAY * 2 / 3).await;
            assert!(lines.may_hold_by(&trust, &ns, &leaf, &[]).is_none());
        }
        assert_eq!(reads(), 2);
        tokio::time::sleep(OPENED_STAY + Duration::from_millis(1)).await;
        assert!(line.opened.lock().is_none());
    }

    /// One look in a while from one address, or one network of IPv6; and from so many in all.
    #[test]
    fn nobody_has_old_certificates_looked_at_again_and_again() {
        let (lines, start) = (Lines::default(), Instant::now());
        let from = |i: usize| IpAddr::from([10, 0, 0, i as u8]);
        assert!(lines.looks(from(0), start));
        assert!(!lines.looks(from(0), start));
        assert!(lines.looks("2001:db8::1".parse().unwrap(), start));
        assert!(!lines.looks("2001:db8::2".parse().unwrap(), start));
        for i in 2..OLD_CERTIFICATES_AT_ONCE {
            assert!(lines.looks(from(i), start), "{i}");
        }
        assert!(!lines.looks(from(200), start));
        let later = start + OLD_CERTIFICATE_PAUSE;
        assert!(lines.looks(from(200), later) && lines.looks(from(0), later));
    }
}
