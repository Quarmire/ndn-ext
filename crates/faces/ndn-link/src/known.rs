//! A dial to a device of another person where it says it is
//! (`ndn-rs/docs/specs/ndn-link.md` §13.3B): the owner of a shared collection
//! tells its members in it.
//!
//! What they say is a place to try and nothing more. The key must answer there,
//! the link is judged as if that device had dialled in, and nobody's place in
//! the link memory is given for it.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use ndn_face_quic::KeyFingerprint;
use ndn_mgmt_wire::{LinkDetail, link_code as code};
use ndn_packet::Name;

use crate::links::{Links, link_exists};
use crate::peer::PeerSpec;
use crate::policy::CANDIDATES_MAX;

/// Why [`Links::dial_known`] made no link.
#[derive(Clone, Debug)]
pub enum NotDialled {
    /// Nothing was sent: this device is offline, that device was turned off
    /// here, or its person owns nothing that this one is in, as far as is known
    /// now.
    NotNow(LinkDetail),
    /// Nobody with the key answered, or they don't link.
    Failed(LinkDetail),
}

impl Links {
    /// Dial `device`, whose key is `key`, at the addresses `at` it says it has
    /// (at most [`CANDIDATES_MAX`]), all at once, within `within`. `Ok` once it
    /// is linked, without a dial if it is already.
    ///
    /// Only a device of a person who owns a collection this device's person is
    /// in is dialled, so nobody else's word has this one send anything. It is
    /// admitted by what they share, as if it had dialled in, never by its key
    /// alone, and ends with that. The memory keeps it as such, if it has room
    /// for one more; one it knows keeps its place and what is known of it.
    pub async fn dial_known(
        self: &Arc<Self>,
        device: &Name,
        key: KeyFingerprint,
        mut at: Vec<SocketAddr>,
        within: Duration,
    ) -> Result<(), NotDialled> {
        let own = self.my_fingerprint() == Some(key);
        if own || at.is_empty() {
            let why = match own {
                true => format!("the key of {device} is this device's own"),
                false => format!("{device} says no address it has"),
            };
            return Err(NotDialled::Failed(LinkDetail::new(code::DIAL_FAILED, why)));
        }
        at.truncate(CANDIDATES_MAX);
        let linked = || self.table.is_up(&key) && !self.table.only_news(&key);
        if linked() {
            return Ok(());
        }
        if !self.is_online() {
            return Err(NotDialled::NotNow(crate::online::offline_detail()));
        }
        if let Some(off) = self.turned_off(Some(&key), &[device]) {
            return Err(NotDialled::NotNow(off));
        }
        let person = self.judge().person_of(device);
        if !person.is_some_and(|p| self.shares_their_own(&p)) {
            let why = format!(
                "{device} is no admin's or member's device of a person who shares a collection of \
                 theirs with this one's, so it is not dialled"
            );
            return Err(NotDialled::NotNow(LinkDetail::new(code::DIAL_FAILED, why)));
        }
        let entry = PeerSpec {
            label: device.to_string(),
            key: Some(key),
            device: Some(device.clone()),
            persistent: false,
            direct: false,
            remembered: true,
            linked_in: true,
            ..PeerSpec::default()
        };
        let id = {
            // Before anybody finds the entry, who else looks for one of this key's.
            let mut hinted = self.hinted.lock();
            let id = self.add_dialled(entry, at.clone());
            hinted.insert(id);
            id
        };
        // Whatever becomes of this call, the entry ends with the dial or its link.
        let links = Arc::clone(self);
        let dialling = tokio::spawn(async move {
            let dialled = links.dial_race(id, key, &at, within).await;
            let handle = dialled.as_ref().ok().cloned();
            let of_entry = handle.filter(|_| links.table.link_to(id).is_some());
            if let Some(handle) = of_entry {
                let weak = Arc::downgrade(&links);
                links.spawn(async move {
                    handle.closed().await;
                    if let Some(links) = weak.upgrade() {
                        links.forget_dialled(id);
                    }
                });
            } else {
                links.forget_dialled(id);
            }
            dialled.map(|_| ())
        });
        match dialling.await {
            Ok(Ok(())) => Ok(()),
            // Another dial of the same device came up first.
            Ok(Err(e)) if link_exists(&e) && linked() => Ok(()),
            Ok(Err(e)) => Err(NotDialled::Failed(e)),
            Err(e) => {
                let why = format!("the dial ended: {e}");
                Err(NotDialled::Failed(LinkDetail::new(code::DIAL_FAILED, why)))
            }
        }
    }
}
