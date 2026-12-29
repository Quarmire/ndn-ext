//! How many enrollment links a relay holds, and how many links for a
//! namespace's news a device, in total and from one address.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Weak};

use parking_lot::Mutex;

use ndn_face_quic::CloseReason;
use ndn_mgmt_wire::{LinkDetail, link_code as code};

use crate::admission::Refusal;
use crate::policy::{
    ENROLLMENT_LINKS_MAX, ENROLLMENT_LINKS_PER_SOURCE, NEWS_LINKS_MAX, NEWS_LINKS_PER_SOURCE,
};

#[derive(Default)]
struct Counts {
    total: usize,
    by_source: HashMap<IpAddr, usize>,
}

/// Links of one kind that this device holds.
pub(crate) struct EnrollmentSlots {
    counts: Arc<Mutex<Counts>>,
    max: usize,
    per_source: usize,
}

impl Default for EnrollmentSlots {
    fn default() -> Self {
        Self::of(ENROLLMENT_LINKS_MAX, ENROLLMENT_LINKS_PER_SOURCE)
    }
}

/// What counts as one address: of IPv6 the network, of which anybody in it has
/// as many as he likes.
fn source_of(address: IpAddr) -> IpAddr {
    match address.to_canonical() {
        IpAddr::V6(v6) => IpAddr::V6((v6.to_bits() >> 64 << 64).into()),
        v4 => v4,
    }
}

/// One enrollment link's place among [`EnrollmentSlots`], given back when
/// it is dropped (the link ended).
pub(crate) struct EnrollmentSlot {
    counts: Weak<Mutex<Counts>>,
    source: IpAddr,
}

impl EnrollmentSlots {
    fn of(max: usize, per_source: usize) -> Self {
        Self {
            counts: Arc::default(),
            max,
            per_source,
        }
    }

    /// For links that carry a namespace's news.
    pub(crate) fn of_news() -> Self {
        Self::of(NEWS_LINKS_MAX, NEWS_LINKS_PER_SOURCE)
    }

    /// Take a place for an enrollment link from `source`, or refuse it when
    /// this relay holds as many as it takes.
    pub(crate) fn reserve(&self, source: IpAddr) -> Result<EnrollmentSlot, Refusal> {
        let (max, per_source) = (self.max, self.per_source);
        let source = source_of(source);
        let mut slots = self.counts.lock();
        let from_source = slots.by_source.get(&source).copied().unwrap_or(0);
        if slots.total >= max || from_source >= per_source {
            return Err(Refusal::new(
                CloseReason::Busy,
                LinkDetail::new(
                    code::ENROLLMENT_LINKS_FULL,
                    format!(
                        "this relay holds {} enrollment links ({from_source} from your address; it \
                         takes {max}, {per_source} from one address); \
                         your device dials again by itself — or enroll it over another path",
                        slots.total
                    ),
                )
                .with("links", slots.total)
                .with("from_source", from_source)
                .with("max", max)
                .with("max_per_source", per_source),
            ));
        }
        slots.total += 1;
        *slots.by_source.entry(source).or_default() += 1;
        Ok(EnrollmentSlot {
            counts: Arc::downgrade(&self.counts),
            source,
        })
    }
}

impl Drop for EnrollmentSlot {
    fn drop(&mut self) {
        let Some(counts) = self.counts.upgrade() else {
            return;
        };
        let mut slots = counts.lock();
        slots.total = slots.total.saturating_sub(1);
        if let Some(n) = slots.by_source.get_mut(&self.source) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                slots.by_source.remove(&self.source);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// One IPv6 network has one place for news, however many addresses it asks from, and the next
    /// network still has one.
    #[test]
    fn an_ipv6_network_takes_one_place_for_news() {
        let slots = EnrollmentSlots::of_news();
        let at = |s: &str| slots.reserve(s.parse().unwrap());
        let held = at("2001:db8::1").ok().unwrap();
        assert_eq!(at("2001:db8::2").err().unwrap().reason, CloseReason::Busy);
        assert!(at("2001:db8:0:1::1").is_ok());
        drop(held);
        assert!(at("2001:db8::2").is_ok());
    }

    #[test]
    fn slots_are_bounded_in_total_and_per_source_and_given_back() {
        let slots = EnrollmentSlots::default();
        let a: IpAddr = "192.0.2.1".parse().unwrap();
        let held: Vec<_> = (0..ENROLLMENT_LINKS_PER_SOURCE)
            .map(|_| slots.reserve(a).ok().unwrap())
            .collect();
        assert_eq!(slots.reserve(a).err().unwrap().reason, CloseReason::Busy);
        drop(held);
        let mut held: Vec<_> = (0..ENROLLMENT_LINKS_MAX)
            .map(|i| {
                slots
                    .reserve(IpAddr::from([10, 0, (i / 250) as u8, (i % 250) as u8]))
                    .ok()
                    .unwrap()
            })
            .collect();
        assert_eq!(slots.reserve(a).err().unwrap().reason, CloseReason::Busy);
        held.pop();
        assert!(slots.reserve(a).is_ok());
    }
}
