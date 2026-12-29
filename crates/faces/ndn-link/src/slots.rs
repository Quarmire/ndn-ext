//! How many enrollment links a relay holds, and how many links for a
//! namespace's news a device, in total and from one address.

use std::net::IpAddr;
use std::sync::{Arc, Weak};
use std::time::{Duration, Instant};

use parking_lot::Mutex;
use tokio_util::sync::CancellationToken;

use ndn_face_quic::CloseReason;
use ndn_mgmt_wire::{LinkDetail, link_code as code};

use crate::admission::Refusal;
use crate::policy::{
    ENROLLMENT_LINKS_MAX, ENROLLMENT_LINKS_PER_SOURCE, NEWS_LINK_STAYS, NEWS_LINKS_MAX,
    NEWS_LINKS_PER_SOURCE,
};

/// A place taken, in the order they were.
struct Held {
    source: IpAddr,
    since: Instant,
    /// For another link, after a while.
    yields: bool,
    /// Cancelled when another link takes the place.
    lost: CancellationToken,
}

type Places = Mutex<Vec<Arc<Held>>>;

/// Links of one kind that this device holds.
pub(crate) struct EnrollmentSlots {
    held: Arc<Places>,
    max: usize,
    per_source: usize,
    /// How long a link has its place for certain; `None`: until it ends.
    stays: Option<Duration>,
}

impl Default for EnrollmentSlots {
    fn default() -> Self {
        Self {
            held: Arc::default(),
            max: ENROLLMENT_LINKS_MAX,
            per_source: ENROLLMENT_LINKS_PER_SOURCE,
            stays: None,
        }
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

/// One link's place among [`EnrollmentSlots`], given back when it is dropped
/// (the link ended).
pub(crate) struct EnrollmentSlot {
    places: Weak<Places>,
    held: Arc<Held>,
}

impl EnrollmentSlots {
    /// For links that carry a namespace's news: anybody may ask for one, so
    /// none keeps others out for longer than it needs.
    pub(crate) fn of_news() -> Self {
        Self {
            held: Arc::default(),
            max: NEWS_LINKS_MAX,
            per_source: NEWS_LINKS_PER_SOURCE,
            stays: Some(NEWS_LINK_STAYS),
        }
    }

    /// Take a place for a link from `source`: a free one, else that of the
    /// link up longest (of those from the same address, when it has all it
    /// may), if it has been up for as long as it stays for certain and
    /// `yields`. Refused otherwise.
    pub(crate) fn reserve(&self, source: IpAddr, yields: bool) -> Result<EnrollmentSlot, Refusal> {
        self.reserve_at(source, yields, Instant::now())
    }

    fn reserve_at(
        &self,
        source: IpAddr,
        yields: bool,
        now: Instant,
    ) -> Result<EnrollmentSlot, Refusal> {
        let (max, per_source) = (self.max, self.per_source);
        let source = source_of(source);
        let mut held = self.held.lock();
        let from_source = held.iter().filter(|h| h.source == source).count();
        let crowded = from_source >= per_source;
        if crowded || held.len() >= max {
            let oldest = (held.iter()).position(|h| h.yields && (!crowded || h.source == source));
            let gives_way = oldest.filter(|at| {
                let up = now.saturating_duration_since(held[*at].since);
                self.stays.is_some_and(|stays| up >= stays)
            });
            let Some(at) = gives_way else {
                return Err(Refusal::new(
                    CloseReason::Busy,
                    LinkDetail::new(
                        code::ENROLLMENT_LINKS_FULL,
                        format!(
                            "this relay holds {} enrollment links ({from_source} from your address; it \
                             takes {max}, {per_source} from one address); \
                             your device dials again by itself — or enroll it over another path",
                            held.len()
                        ),
                    )
                    .with("links", held.len())
                    .with("from_source", from_source)
                    .with("max", max)
                    .with("max_per_source", per_source),
                ));
            };
            held.remove(at).lost.cancel();
        }
        let place = Arc::new(Held {
            source,
            since: now,
            yields,
            lost: CancellationToken::new(),
        });
        held.push(Arc::clone(&place));
        Ok(EnrollmentSlot {
            places: Arc::downgrade(&self.held),
            held: place,
        })
    }
}

impl EnrollmentSlot {
    /// Cancelled once another link has this one's place: it is to be closed.
    pub(crate) fn lost(&self) -> CancellationToken {
        self.held.lost.clone()
    }
}

impl Drop for EnrollmentSlot {
    fn drop(&mut self) {
        if let Some(places) = self.places.upgrade() {
            places.lock().retain(|h| !Arc::ptr_eq(h, &self.held));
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
        let at = |s: &str| slots.reserve(s.parse().unwrap(), true);
        let held = at("2001:db8::1").ok().unwrap();
        assert_eq!(at("2001:db8::2").err().unwrap().reason, CloseReason::Busy);
        assert!(at("2001:db8:0:1::1").is_ok());
        drop(held);
        assert!(at("2001:db8::2").is_ok());
    }

    /// Strangers at eight addresses don't keep a person's own device from the news: once the
    /// oldest has had its time, the next takes its place, and no link before that.
    #[test]
    fn a_place_for_news_is_taken_over_once_its_link_had_its_time() {
        let slots = EnrollmentSlots::of_news();
        let start = Instant::now();
        let from = |i: u8| IpAddr::from([192, 0, 2, i]);
        let at = |i: usize| start + Duration::from_secs(i as u64);
        let held: Vec<_> = (0..NEWS_LINKS_MAX)
            .map(|i| slots.reserve_at(from(i as u8), true, at(i)).ok().unwrap())
            .collect();
        let early = start + NEWS_LINK_STAYS - Duration::from_millis(1);
        assert!(slots.reserve_at(from(100), true, early).is_err());
        assert!(held.iter().all(|h| !h.lost().is_cancelled()));
        let own = slots.reserve_at(from(100), true, start + NEWS_LINK_STAYS);
        assert!(own.is_ok());
        assert!(held[0].lost().is_cancelled() && !held[1].lost().is_cancelled());
        drop(held);
        // The link that lost its place gives none back.
        assert_eq!(slots.held.lock().len(), 1);
        // From one address the older gives way too: two devices behind one router.
        let later = start + 2 * NEWS_LINK_STAYS;
        assert!(slots.reserve_at(from(100), true, later).is_ok());
        assert!(own.ok().unwrap().lost().is_cancelled());
        // One that doesn't yield is a join under way, however long it takes.
        let join = slots.reserve_at(from(101), false, start).ok().unwrap();
        assert!(slots.reserve_at(from(101), true, later).is_err());
        assert!(!join.lost().is_cancelled());
    }

    #[test]
    fn slots_are_bounded_in_total_and_per_source_and_given_back() {
        let slots = EnrollmentSlots::default();
        let a: IpAddr = "192.0.2.1".parse().unwrap();
        let held: Vec<_> = (0..ENROLLMENT_LINKS_PER_SOURCE)
            .map(|_| slots.reserve(a, false).ok().unwrap())
            .collect();
        assert_eq!(
            slots.reserve(a, false).err().unwrap().reason,
            CloseReason::Busy
        );
        drop(held);
        let mut held: Vec<_> = (0..ENROLLMENT_LINKS_MAX)
            .map(|i| {
                slots
                    .reserve(
                        IpAddr::from([10, 0, (i / 250) as u8, (i % 250) as u8]),
                        false,
                    )
                    .ok()
                    .unwrap()
            })
            .collect();
        assert_eq!(
            slots.reserve(a, false).err().unwrap().reason,
            CloseReason::Busy
        );
        held.pop();
        assert!(slots.reserve(a, false).is_ok());
    }
}
