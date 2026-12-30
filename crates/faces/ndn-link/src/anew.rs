//! A device of another person that has a new key: the person recovered, and it
//! answers where it did (`ndn-rs/docs/specs/ndn-link.md` §13.3C).
//!
//! The link memory dials by the key it knows. Where another key answers, this
//! device asks who it is, and shows of itself its link key alone, by which
//! whoever knows that key can tell it. A device of the person is remembered
//! once its certificate holds here, in the place of the old one if that one's
//! holds no more. Until the recovery is known here it doesn't, and all that
//! passes is the trust context that says so.

use std::net::SocketAddr;
use std::sync::Arc;

use ndn_cert::roles::Role;
use ndn_face_quic::{CloseReason, KeyFingerprint, LinkHandle};
use ndn_mgmt_wire::{LinkDetail, link_code as code};
use ndn_packet::Name;
use ndn_security::Certificate;

use crate::admission::{Admitted, Enrollment, Identity};
use crate::introduce::Introductions as _;
use crate::links::Links;
use crate::memory::{DIAL_WITHIN, PeerRecord};
use crate::peer::{PeerId, PeerSpec};
use crate::policy::MAX_CHAIN;

/// Whom a dial asks for who doesn't have the key remembered.
pub(crate) struct Asked {
    person: Name,
    /// The device that answered, once it is known for one of the person's.
    device: Option<Name>,
}

/// Who answered.
pub(crate) enum Answered {
    /// This device of the person, whose certificate holds here.
    Device(Name),
    /// One whose certificate doesn't: a link for the person's trust context,
    /// and its peer entry.
    News(LinkHandle, PeerId),
    /// Nobody of the person's, or not now.
    Nobody,
}

/// Which of `identities` holds here as an admin's or member's device of `person`.
pub(crate) fn device_of<'a>(
    identities: impl IntoIterator<Item = &'a Identity>,
    person: &Name,
) -> Option<Name> {
    let mut of = identities.into_iter().filter(|i| {
        i.served.is_none() && i.namespace == *person && matches!(i.role, Role::Admin | Role::Member)
    });
    of.next().map(|i| i.device.clone())
}

impl Links {
    /// Whether the key of `record` counts no more for `person`'s by their context
    /// held now: a certificate it was identified by, or an issuer's, is revoked, or
    /// so are all known of it. `false` for a key of which none is known.
    pub(crate) fn has_ended(&self, record: &PeerRecord, person: &Name) -> bool {
        let Some(ctx) = self.trust.keyring().held(person) else {
            return false;
        };
        if record.certificates.iter().any(|c| ctx.is_revoked(c)) {
            return true;
        }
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
        let mut known = (self
            .trust
            .known_certificates_of_key(&record.key)
            .into_iter())
        .filter(|c| c.name.has_prefix(person))
        .peekable();
        known.peek().is_some() && known.all(ended)
    }

    /// The version held of the trust context of `device`'s person.
    pub(crate) fn version_for(&self, device: &Name) -> Option<u64> {
        Some(self.trust.keyring().held_for(device)?.version())
    }

    /// Ask who has `key`, which answered at `at` where the device of `record`
    /// was dialled, if that one's person shares a collection with this device's.
    pub(crate) async fn who_is_there(
        self: &Arc<Self>,
        record: &PeerRecord,
        key: KeyFingerprint,
        at: SocketAddr,
    ) -> Answered {
        let judge = self.judge();
        let person = (judge.person_of(&record.device))
            .filter(|p| judge.own_role_in(p).is_none())
            .filter(|p| !self.introductions.shared_with(p).is_empty());
        let Some(person) = person else {
            return Answered::Nobody;
        };
        // Linked by another dial, or one of theirs.
        if let Some(device) = self.table.device_of(&key, &person) {
            return Answered::Device(device);
        }
        let entry = PeerSpec {
            label: record.device.to_string(),
            key: Some(key),
            persistent: false,
            direct: false,
            remembered: true,
            linked_in: true,
            ..PeerSpec::default()
        };
        let id = {
            // Before anybody finds the entry, who else looks for one of this key's.
            let mut hinted = self.hinted.lock();
            let id = self.add_dialled(entry, vec![at]);
            hinted.insert(id);
            let device = None;
            self.asked.lock().insert(id, Asked { person, device });
            id
        };
        let dialled = self.dial_race(id, key, &[at], DIAL_WITHIN).await;
        let device = self.asked.lock().get(&id).and_then(|a| a.device.clone());
        match (device, dialled) {
            (Some(device), _) => {
                self.forget_asked(id);
                Answered::Device(device)
            }
            (None, Ok(news)) => Answered::News(news, id),
            (None, Err(why)) => {
                tracing::debug!(target: "face.quic", %key, "who is there: {}", why.text);
                self.forget_asked(id);
                Answered::Nobody
            }
        }
    }

    /// The link `news`, asked for as `id`, has given what it will.
    pub(crate) fn end_asked(&self, (news, id): (LinkHandle, PeerId)) {
        self.forget_asked(id);
        news.close(CloseReason::Idle, "this device looked for news here");
    }

    fn forget_asked(&self, id: PeerId) {
        self.forget_dialled(id);
        self.asked.lock().remove(&id);
    }

    /// What `admitted` says to the question of the dial `id`, if it was one:
    /// `None` for a link that is to be made, for the person's trust context
    /// alone, else why it ends. A device that is known is dialled again, by its
    /// key and with all this one says of itself.
    pub(crate) fn answers(&self, id: PeerId, admitted: &Admitted) -> Option<LinkDetail> {
        let mut asked = self.asked.lock();
        let asked = asked.get_mut(&id)?;
        if let Some(Enrollment::News(of, _)) = &admitted.enrollment
            && *of == asked.person
        {
            return None;
        }
        asked.device = device_of(&admitted.identities, &asked.person);
        let why = match &asked.device {
            Some(_) => "this device knows yours now; it dials again",
            None => "this device looks for another here",
        };
        Some(LinkDetail::new(code::NOT_EXPECTED_KEY, why))
    }
}
