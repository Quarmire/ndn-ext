//! Showing that one knows a person's trust context (`ndn-rs/docs/specs/ndn-link.md` §5.11).
//!
//! Whoever looks for a person at an old address finds the computer they recovered on, which knows
//! nobody any more. Its hello shows, for versions held of that person's context, a value only
//! somebody who has the version's packet can make or check, and only for this connection. So a
//! stranger who scans addresses gets nothing, and whoever else sits there can't tell who is sought.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use hmac::{Hmac, KeyInit, Mac};
use ndn_face_quic::{ChannelBinding, LINE_PROOFS_MAX};
use ndn_packet::{Data, Name};
use ndn_security::SignedTrustContext;
use parking_lot::Mutex;
use sha2::{Digest, Sha256};

use crate::host::LinkTrust;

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
}

impl Line {
    fn new(packets: Vec<Bytes>) -> Option<Self> {
        let open = |packet: Bytes| {
            let data = Data::decode(packet).ok()?;
            let version = data.name.components().last()?.as_version()?;
            let ctx = SignedTrustContext::decode_content(data.content()?, version).ok()?;
            Some((ctx, key_of(data.raw())))
        };
        let mut held: Vec<_> = packets.into_iter().filter_map(open).collect();
        held.sort_by_key(|(ctx, _)| ctx.version());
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
            keys: held.into_iter().map(|(_, key)| key).collect(),
            shown,
        })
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
pub(crate) struct Lines(Mutex<HashMap<Name, Read>>);

impl Lines {
    fn of(&self, trust: &dyn LinkTrust, namespace: &Name) -> Option<Arc<Line>> {
        let held = trust.keyring().held(namespace)?.version();
        let now = Instant::now();
        if let Some(read) = self.0.lock().get(namespace)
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
        self.0.lock().insert(namespace.clone(), read);
        line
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
}
