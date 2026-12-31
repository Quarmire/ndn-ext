use super::*;
use ndn_packet::encode::{DataBuilder, InterestBuilder};

fn scope(receives: Carries, sends: Carries) -> ScopeState {
    let allowed: Name = "/home/CA".parse().unwrap();
    ScopeState::new(LinkScope {
        receives,
        sends,
        names: Box::new(move |n: &Name| n.has_prefix(&allowed)),
        rate: RateLimit {
            burst: 4,
            per_sec: 1,
        },
        bandwidth: None,
        rated: Vec::new(),
        interests: None,
        answered: None,
        shared: None,
        explain: "test".into(),
        answers_in: None,
        interests_in: None,
        narrowing: None,
        counts: None,
    })
}

fn interest(name: &str) -> Bytes {
    InterestBuilder::new(name.parse::<Name>().unwrap()).build()
}

fn data(name: &str, len: usize) -> Bytes {
    DataBuilder::new(name.parse::<Name>().unwrap(), &vec![7u8; len]).build()
}

#[test]
fn each_direction_carries_its_kind_within_the_names_only() {
    let s = scope(Carries::Interests, Carries::Answers);
    let inside = ndn_packet::lp::encode_lp_packet(&interest("/home/CA/NEW"));
    assert_eq!(s.received(&inside), Judged::Pass);
    let outside = interest("/home/member/phone/album");
    assert_eq!(
        s.received(&ndn_packet::lp::encode_lp_packet(&outside)),
        Judged::Drop(Some((NackReason::NoRoute, outside))),
        "an Interest outside the scope is dropped, to be Nacked"
    );
    // Data from the peer: the wrong kind for what it may send.
    assert_eq!(
        s.received(&ndn_packet::lp::encode_lp_packet(&data("/home/CA/NEW", 10))),
        Judged::Drop(None)
    );
    // This side sends answers within the names, never Interests.
    assert_eq!(
        s.sending(&ndn_packet::lp::encode_lp_packet(&data("/home/CA/NEW", 10))),
        Judged::Pass
    );
    assert!(matches!(
        s.sending(&ndn_packet::lp::encode_lp_packet(&interest("/home/CA/x"))),
        Judged::Drop(Some(_))
    ));
    assert_eq!(
        s.sending(&ndn_packet::lp::encode_lp_packet(&data(
            "/home/member/x",
            10
        ))),
        Judged::Drop(None)
    );
}

/// A scope with `answers_in` carries the peer's Interests anywhere in the
/// names, but its answers only within it; what this side sends is judged
/// by the names alone.
#[test]
fn answers_the_peer_sends_are_judged_by_answers_in() {
    let own: Name = "/bob/member/phone".parse().unwrap();
    let s = ScopeState::new(LinkScope {
        receives: Carries::Everything,
        sends: Carries::Everything,
        names: Box::new(|_: &Name| true),
        rate: RateLimit {
            burst: 100,
            per_sec: 100,
        },
        bandwidth: None,
        rated: Vec::new(),
        interests: None,
        answered: None,
        shared: None,
        explain: "test".into(),
        answers_in: Some(AnswersIn {
            names: Box::new(move |n: &Name| n.has_prefix(&own)),
            asked: false,
        }),
        interests_in: None,
        narrowing: None,
        counts: None,
    });
    let lp = |p: &Bytes| ndn_packet::lp::encode_lp_packet(p);
    assert_eq!(
        s.received(&lp(&interest("/alice/32=sync/probe"))),
        Judged::Pass,
        "the peer's Interests go everywhere"
    );
    assert_eq!(
        s.received(&lp(&data("/bob/member/phone/seal/1", 10))),
        Judged::Pass,
        "an answer under the peer's own name passes"
    );
    assert_eq!(
        s.received(&lp(&data("/bob/32=sync/probe/1", 10))),
        Judged::Drop(None),
        "an answer under another name is dropped"
    );
    assert_eq!(
        s.sending(&lp(&data("/alice/32=sync/probe/1", 10))),
        Judged::Pass,
        "what this side sends is not held to answers_in"
    );
    assert_eq!(
        s.sending(&lp(&interest("/bob/32=sync/probe"))),
        Judged::Pass
    );
}

/// Where this side asks for what it takes only, an Interest whose answer would be dropped is
/// Nacked here, and nobody waits for it.
#[test]
fn an_interest_whose_answer_is_not_taken_is_nacked_at_once() {
    let pointer: Name = "/home/CA/newest".parse().unwrap();
    let mut s = scope(Carries::Everything, Carries::Everything);
    s.scope.answers_in = Some(AnswersIn {
        names: Box::new(move |n: &Name| !n.has_prefix(&pointer)),
        asked: true,
    });
    let lp = |p: &Bytes| ndn_packet::lp::encode_lp_packet(p);
    let asked = interest("/home/CA/newest");
    let nacked = Judged::Drop(Some((NackReason::NoRoute, asked.clone())));
    assert_eq!(s.sending(&lp(&asked)), nacked);
    assert_eq!(s.sending(&lp(&interest("/home/CA/9"))), Judged::Pass);
    assert_eq!(s.sending(&lp(&data("/home/CA/newest/1", 10))), Judged::Pass);
    assert_eq!(s.received(&lp(&asked)), Judged::Pass, "the peer may ask");
}

/// A scope with `interests_in` carries the peer's Interests only within
/// it, and still its answers within `answers_in`; what this side sends is
/// judged by the names alone. An Interest dropped is Nacked back to the
/// peer, never handed on.
#[test]
fn interests_the_peer_sends_are_judged_by_interests_in() {
    let own: Name = "/bob/member/phone".parse().unwrap();
    let asked: Name = "/alice/member/laptop/32=held".parse().unwrap();
    let (own_in, asked_in, asked_names) = (own.clone(), asked.clone(), asked.clone());
    let s = ScopeState::new(LinkScope {
        receives: Carries::Everything,
        sends: Carries::Everything,
        names: Box::new(move |n: &Name| n.has_prefix(&own) || n.has_prefix(&asked_names)),
        rate: RateLimit {
            burst: 100,
            per_sec: 100,
        },
        bandwidth: None,
        rated: Vec::new(),
        interests: None,
        answered: None,
        shared: None,
        explain: "test".into(),
        answers_in: Some(AnswersIn {
            names: Box::new(move |n: &Name| n.has_prefix(&asked_in)),
            asked: false,
        }),
        interests_in: Some(InterestsIn {
            names: Box::new(move |n: &Name| n.has_prefix(&own_in)),
            by_hint: false,
        }),
        narrowing: None,
        counts: None,
    });
    let lp = |p: &Bytes| ndn_packet::lp::encode_lp_packet(p);
    assert_eq!(
        s.received(&lp(&interest("/bob/member/phone/seal"))),
        Judged::Pass,
        "the peer may ask for the names under this side's own device"
    );
    let other = interest("/alice/member/laptop/32=held/x");
    assert_eq!(
        s.received(&lp(&other)),
        Judged::Drop(Some((NackReason::NoRoute, other))),
        "an Interest within the names but outside interests_in is dropped, to be Nacked"
    );
    let elsewhere = interest("/carol/private");
    assert_eq!(
        s.received(&lp(&elsewhere)),
        Judged::Drop(Some((NackReason::NoRoute, elsewhere))),
        "an Interest outside the names is dropped"
    );
    assert_eq!(
        s.received(&lp(&data("/alice/member/laptop/32=held/x", 10))),
        Judged::Pass,
        "an answer within answers_in passes: interests_in judges Interests only"
    );
    assert_eq!(
        s.sending(&lp(&interest("/alice/member/laptop/32=held/x"))),
        Judged::Pass,
        "what this side sends is not held to interests_in"
    );
}

/// An `interests_in` that admits by hint carries an Interest of a name
/// outside it when every ForwardingHint delegation is within it (and the
/// name within `names`); a hint naming anything else, or none, does not.
#[test]
fn interests_in_by_hint_carries_an_interest_steered_within_it() {
    let ca: Name = "/home/CA".parse().unwrap();
    let ca_in = ca.clone();
    let s = ScopeState::new(LinkScope {
        receives: Carries::Interests,
        sends: Carries::Answers,
        names: Box::new(|n: &Name| n.has_prefix(&"/home".parse::<Name>().unwrap())),
        rate: RateLimit {
            burst: 100,
            per_sec: 100,
        },
        bandwidth: None,
        rated: Vec::new(),
        interests: None,
        answered: None,
        shared: None,
        explain: "test".into(),
        answers_in: None,
        interests_in: Some(InterestsIn {
            names: Box::new(move |n: &Name| n.has_prefix(&ca_in)),
            by_hint: true,
        }),
        narrowing: None,
        counts: None,
    });
    let lp = |p: &Bytes| ndn_packet::lp::encode_lp_packet(p);
    let hinted = |hint: &str| {
        InterestBuilder::new("/home/member/phone/KEY/k/NA/v=1".parse::<Name>().unwrap())
            .forwarding_hint(vec![hint.parse::<Name>().unwrap()])
            .build()
    };
    assert_eq!(s.received(&lp(&interest("/home/CA/NEW"))), Judged::Pass);
    assert_eq!(
        s.received(&lp(&hinted("/home/CA"))),
        Judged::Pass,
        "a fetch hinted toward the CA endpoint is carried"
    );
    let elsewhere = hinted("/home/node/relay");
    assert_eq!(
        s.received(&lp(&elsewhere)),
        Judged::Drop(Some((NackReason::NoRoute, elsewhere))),
        "a hint naming another device is not"
    );
    let bare = interest("/home/member/phone/KEY/k/NA/v=1");
    assert_eq!(
        s.received(&lp(&bare)),
        Judged::Drop(Some((NackReason::NoRoute, bare))),
        "nor is the same name without a hint"
    );
}

/// A narrowing scope carries what it was admitted for until `when` holds,
/// then, with no reconnect, only Interests from the peer and answers to
/// it, within the same names; it widens again when `when` stops holding.
#[test]
fn a_narrowing_scope_narrows_in_place_and_widens_back() {
    let narrowed = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let flag = Arc::clone(&narrowed);
    let s = ScopeState::new(LinkScope {
        receives: Carries::Everything,
        sends: Carries::Everything,
        names: Box::new(|_: &Name| true),
        rate: RateLimit {
            burst: 100,
            per_sec: 100,
        },
        bandwidth: None,
        rated: Vec::new(),
        interests: None,
        answered: None,
        shared: None,
        explain: "test".into(),
        answers_in: None,
        interests_in: None,
        narrowing: Some(Narrowing {
            when: Box::new(move || flag.load(Ordering::SeqCst)),
            receives: Carries::Interests,
            sends: Carries::Answers,
        }),
        counts: None,
    });
    let lp = |p: &Bytes| ndn_packet::lp::encode_lp_packet(p);
    let pushed = lp(&data("/bob/x", 10));
    let asked = lp(&interest("/bob/x"));
    assert_eq!(s.received(&pushed), Judged::Pass, "a full link before");
    assert_eq!(s.sending(&asked), Judged::Pass);

    narrowed.store(true, Ordering::SeqCst);
    assert_eq!(
        s.received(&pushed),
        Judged::Drop(None),
        "no Data from the peer once narrowed"
    );
    assert_eq!(s.received(&asked), Judged::Pass, "its Interests still come");
    assert!(
        matches!(s.sending(&asked), Judged::Drop(Some(_))),
        "this side asks the peer nothing once narrowed"
    );
    assert_eq!(s.sending(&pushed), Judged::Pass, "it still answers");

    narrowed.store(false, Ordering::SeqCst);
    assert_eq!(s.received(&pushed), Judged::Pass, "widened again");
}

#[test]
fn fragments_follow_their_first_fragment() {
    let s = scope(Carries::Answers, Carries::Interests);
    for (name, carried) in [("/home/CA/big", true), ("/elsewhere/big", false)] {
        let frames = ndn_packet::fragment::fragment_packet(
            &data(name, 5000),
            1200,
            if carried { 100 } else { 200 },
        );
        assert!(frames.len() > 1);
        for frame in &frames {
            let judged = s.received(&frame.clone());
            assert_eq!(judged == Judged::Pass, carried, "{name}");
            // Keep the rate bucket out of the way.
            s.bucket
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .tokens = 4.0;
        }
    }
    // A later fragment whose first fragment was never seen is dropped.
    let frames = ndn_packet::fragment::fragment_packet(&data("/home/CA/big", 5000), 1200, 300);
    assert_eq!(s.received(&frames[1].clone()), Judged::Drop(None));
}

#[test]
fn acknowledgements_pass_without_using_the_rate_bucket() {
    let s = scope(Carries::Interests, Carries::Answers);
    let ack_only = Bytes::from_static(&[0x64, 0x05, 0xFD, 0x03, 0x44, 0x01, 0x05]);
    for _ in 0..100 {
        assert_eq!(s.received(&ack_only), Judged::Pass);
    }
    let inside = ndn_packet::lp::encode_lp_packet(&interest("/home/CA/STATUS"));
    let passed = (0..10)
        .filter(|_| s.received(&inside) == Judged::Pass)
        .count();
    assert_eq!(
        passed, 4,
        "the whole burst is still there for the peer's Interests"
    );
}

#[test]
fn received_packets_are_rate_limited() {
    let s = scope(Carries::Interests, Carries::Answers);
    let inside = ndn_packet::lp::encode_lp_packet(&interest("/home/CA/STATUS"));
    let passed = (0..10)
        .filter(|_| s.received(&inside) == Judged::Pass)
        .count();
    assert_eq!(
        passed, 4,
        "the burst, then nothing until the bucket refills"
    );
}

fn limited(
    rate: RateLimit,
    bandwidth: Option<RateLimit>,
    shared: Option<Arc<SharedRate>>,
    counts: Option<Arc<ScopeCounts>>,
) -> ScopeState {
    ScopeState::new(LinkScope {
        receives: Carries::Everything,
        sends: Carries::Everything,
        names: Box::new(|_: &Name| true),
        rate,
        bandwidth,
        rated: Vec::new(),
        interests: None,
        answered: None,
        shared,
        explain: "test".into(),
        answers_in: None,
        interests_in: None,
        narrowing: None,
        counts,
    })
}

/// An Interest the link's rate refuses is Nacked at once with Congestion
/// (dropped for rate: ask again soon, not "there is no route"), so its
/// asker retries instead of waiting for its timer.
#[test]
fn an_interest_over_the_rate_is_dropped_to_be_nacked_congestion() {
    let s = scope(Carries::Interests, Carries::Answers);
    let asked = interest("/home/CA/STATUS");
    let inside = ndn_packet::lp::encode_lp_packet(&asked);
    for _ in 0..4 {
        assert_eq!(s.received(&inside), Judged::Pass);
    }
    assert_eq!(
        s.received(&inside),
        Judged::Drop(Some((NackReason::Congestion, asked))),
        "an Interest over the rate must be dropped with a Congestion Nack"
    );
}

/// Only an Interest is Nacked: a Data or a fragment over the rate has
/// nobody to tell, and is dropped.
#[test]
fn data_over_the_rate_is_dropped_without_a_nack() {
    let s = limited(
        RateLimit {
            burst: 1,
            per_sec: 1,
        },
        None,
        None,
        None,
    );
    let wire = |p: &Bytes| ndn_packet::lp::encode_lp_packet(p);
    assert_eq!(s.received(&wire(&data("/any/a", 10))), Judged::Pass);
    assert_eq!(
        s.received(&wire(&data("/any/b", 10))),
        Judged::Drop(None),
        "a Data over the rate"
    );
}

/// A flood is not answered with a flood: a link sends Congestion Nacks
/// for the Interests it drops up to `CONGESTION_NACKS`, then drops
/// silently; every drop is counted, every Nack counted.
#[test]
fn the_nacks_of_a_flood_are_bounded_and_counted() {
    let counts = Arc::new(ScopeCounts::default());
    let s = limited(
        RateLimit {
            burst: 10,
            per_sec: 1,
        },
        None,
        None,
        Some(Arc::clone(&counts)),
    );
    let flood = u64::from(CONGESTION_NACKS.burst) + 200;
    let wire = ndn_packet::lp::encode_lp_packet(&interest("/any/x"));
    let mut nacked = 0;
    for _ in 0..(10 + flood) {
        if matches!(s.received(&wire), Judged::Drop(Some(_))) {
            nacked += 1;
        }
    }
    assert!(
        (u64::from(CONGESTION_NACKS.burst)..=u64::from(CONGESTION_NACKS.burst) + 2)
            .contains(&nacked),
        "{nacked} Nacks for a flood of {flood} dropped Interests: the bound is {}",
        CONGESTION_NACKS.burst
    );
    assert_eq!(counts.over_rate(), flood, "every drop is counted");
    assert_eq!(counts.congestion_nacks(), nacked, "every Nack is counted");
}

/// The Nack of a rate is the spec's vector (ndn-link.md §19, scope Nack,
/// Congestion): the NoRoute one of the same Interest with reason 50.
#[test]
fn the_congestion_nack_is_the_specs_vector() {
    let hex = |s: &str| -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    };
    let interest = hex("051707 0f0804686f6d650802434108034e45570a0401020304"
        .replace(' ', "")
        .as_str());
    assert_eq!(
        nack_for(NackReason::Congestion, &interest).as_ref(),
        hex("6424fd032005fd0321013250190517070f0804686f6d650802434108034e45570a0401020304")
    );
    assert_eq!(
        nack_for(NackReason::NoRoute, &interest).as_ref(),
        hex("6424fd032005fd0321019650190517070f0804686f6d650802434108034e45570a0401020304")
    );
}

/// A link bounded by bandwidth counts bytes: frames of a size that fit
/// the burst pass, the next is over the bandwidth, and what is over it
/// is dropped (an Interest with a Congestion Nack, a Data without).
#[test]
fn a_bandwidth_bound_counts_bytes() {
    let piece = ndn_packet::lp::encode_lp_packet(&data("/any/piece", 1000));
    let len = u32::try_from(piece.len()).unwrap();
    let counts = Arc::new(ScopeCounts::default());
    let s = limited(
        RateLimit {
            burst: 1000,
            per_sec: 1000,
        },
        Some(RateLimit {
            burst: 2 * len + len / 2,
            per_sec: 1,
        }),
        None,
        Some(Arc::clone(&counts)),
    );
    assert_eq!(s.received(&piece), Judged::Pass);
    assert_eq!(s.received(&piece), Judged::Pass);
    assert_eq!(
        s.received(&piece),
        Judged::Drop(None),
        "a third piece is over the bandwidth: {} bytes left of {}",
        len / 2,
        2 * len + len / 2
    );
    let asked = interest("/any/ask");
    let ask = ndn_packet::lp::encode_lp_packet(&asked);
    assert!(u32::try_from(ask.len()).unwrap() < len / 2);
    assert_eq!(
        s.received(&ask),
        Judged::Pass,
        "an Interest is a few bytes and still fits"
    );
    // Acknowledgements take no byte of it.
    let ack_only = Bytes::from_static(&[0x64, 0x05, 0xFD, 0x03, 0x44, 0x01, 0x05]);
    for _ in 0..100 {
        assert_eq!(s.received(&ack_only), Judged::Pass);
    }
    assert_eq!(counts.over_rate(), 1);
}

/// The links of a namespace share a bound on bytes too.
#[test]
fn links_sharing_a_bandwidth_take_no_more_than_it_together() {
    let piece = ndn_packet::lp::encode_lp_packet(&data("/any/piece", 1000));
    let len = u32::try_from(piece.len()).unwrap();
    let shared = Arc::new(SharedRate::new(
        RateLimit {
            burst: 1000,
            per_sec: 1000,
        },
        Some(RateLimit {
            burst: 3 * len + len / 2,
            per_sec: 1,
        }),
    ));
    let link = || {
        limited(
            RateLimit {
                burst: 1000,
                per_sec: 1000,
            },
            None,
            Some(Arc::clone(&shared)),
            None,
        )
    };
    let (a, b) = (link(), link());
    let passed = (0..4)
        .filter(|_| a.received(&piece) == Judged::Pass)
        .count()
        + (0..4)
            .filter(|_| b.received(&piece) == Judged::Pass)
            .count();
    assert_eq!(
        passed, 3,
        "three pieces in all pass the namespace's burst of bytes"
    );
}

/// The Interests of the names a scope rates apart take a bucket of their
/// own, are dropped without a Nack when it is empty, and leave the link's
/// other names and the shared bucket as they were.
#[test]
fn rated_interests_take_a_bucket_of_their_own() {
    let started = std::time::Instant::now();
    let shared = Arc::new(SharedRate::new(
        RateLimit {
            burst: 1000,
            per_sec: 1000,
        },
        None,
    ));
    let s = ScopeState::new(LinkScope {
        receives: Carries::Everything,
        sends: Carries::Everything,
        names: Box::new(|_: &Name| true),
        rate: RateLimit {
            burst: 1000,
            per_sec: 1000,
        },
        bandwidth: None,
        rated: vec![RatedInterests {
            names: Box::new(|n: &Name| n.has_prefix(&"/rated".parse::<Name>().unwrap())),
            rate: RateLimit {
                burst: 3,
                per_sec: 1,
            },
        }],
        interests: None,
        answered: None,
        shared: Some(Arc::clone(&shared)),
        explain: "test".into(),
        answers_in: None,
        interests_in: None,
        narrowing: None,
        counts: None,
    });
    let wire = |p: Bytes| ndn_packet::lp::encode_lp_packet(&p);
    let rated = wire(interest("/rated/x"));
    let plain = wire(interest("/plain/x"));
    let passed = (0..10)
        .filter(|_| s.received(&rated) == Judged::Pass)
        .count();
    assert_eq!(passed, 3, "the rated names' burst, then nothing");
    assert_eq!(
        s.received(&rated),
        Judged::Drop(None),
        "an Interest over the rate is dropped without a Nack"
    );
    // Other names, Data of the rated name, are not held to it.
    assert_eq!(s.received(&plain), Judged::Pass);
    assert_eq!(s.received(&wire(data("/rated/x", 10))), Judged::Pass);
    // The refused Interests took nothing of the shared bucket: 3 + 1 + 1 taken, and what
    // the bucket refilled (1,000 a second) while this ran, whatever the machine's speed.
    let left = shared.buckets.lock().unwrap().0.tokens;
    let most = (995.0 + 1000.0 * started.elapsed().as_secs_f64()).min(1000.0);
    assert!(
        left >= 995.0 - 1e-6 && left <= most + 1e-6,
        "{left} tokens left of the shared bucket, at most {most} after 5 taken"
    );
}

#[test]
fn links_sharing_a_rate_take_no_more_than_it_together() {
    let shared = Arc::new(SharedRate::new(
        RateLimit {
            burst: 6,
            per_sec: 1,
        },
        None,
    ));
    let link = || {
        ScopeState::new(LinkScope {
            receives: Carries::Everything,
            sends: Carries::Everything,
            names: Box::new(|_: &Name| true),
            rate: RateLimit {
                burst: 4,
                per_sec: 1,
            },
            bandwidth: None,
            rated: Vec::new(),
            interests: None,
            answered: None,
            shared: Some(Arc::clone(&shared)),
            explain: "test".into(),
            answers_in: None,
            interests_in: None,
            narrowing: None,
            counts: None,
        })
    };
    let (a, b) = (link(), link());
    let wire = |p: Bytes| ndn_packet::lp::encode_lp_packet(&p);
    // Both kinds pass both ways on a link that carries everything.
    assert_eq!(a.received(&wire(data("/any/x", 10))), Judged::Pass);
    assert_eq!(a.sending(&wire(interest("/any/y"))), Judged::Pass);
    assert_eq!(a.sending(&wire(data("/any/y", 10))), Judged::Pass);
    let inside = wire(interest("/any/z"));
    let passed = (0..10)
        .filter(|_| a.received(&inside) == Judged::Pass)
        .count()
        + (0..10)
            .filter(|_| b.received(&inside) == Judged::Pass)
            .count();
    assert_eq!(
        passed, 5,
        "each link within its own burst, both within the shared one"
    );
}

/// A scope of everything, with the buckets round 12 added.
fn bounded(
    interests: Option<RateLimit>,
    answered: Option<RateLimit>,
    rated: Vec<RatedInterests>,
) -> ScopeState {
    ScopeState::new(LinkScope {
        receives: Carries::Everything,
        sends: Carries::Everything,
        names: Box::new(|_: &Name| true),
        rate: RateLimit {
            burst: 100_000,
            per_sec: 100_000,
        },
        bandwidth: None,
        rated,
        interests,
        answered,
        shared: None,
        explain: "test".into(),
        answers_in: None,
        interests_in: None,
        narrowing: None,
        counts: None,
    })
}

/// R12 M2(a): the Interests a peer sends have a bucket below the frames', and what is
/// over it is Nacked Congestion like any Interest over a rate; Data and fragments take
/// none of it.
#[test]
fn interests_take_a_bucket_of_their_own_below_the_frames() {
    let s = bounded(
        Some(RateLimit {
            burst: 3,
            per_sec: 1,
        }),
        None,
        Vec::new(),
    );
    let wire = |p: &Bytes| ndn_packet::lp::encode_lp_packet(p);
    let asked = interest("/any/x");
    let passed = (0..10)
        .filter(|_| s.received(&wire(&asked)) == Judged::Pass)
        .count();
    assert_eq!(passed, 3, "the Interests' burst, then nothing");
    assert_eq!(
        s.received(&wire(&asked)),
        Judged::Drop(Some((NackReason::Congestion, asked))),
        "an Interest over its bucket is Nacked Congestion"
    );
    for _ in 0..1000 {
        assert_eq!(
            s.received(&wire(&data("/any/x", 10))),
            Judged::Pass,
            "Data takes no token of the Interests' bucket"
        );
    }
}

/// R12 M2(b): the bytes of answers this side sends are bounded; Interests this side
/// sends and the answers within the burst are not, and a later fragment is counted.
#[test]
fn the_bytes_of_answers_sent_are_bounded() {
    let piece = ndn_packet::lp::encode_lp_packet(&data("/any/piece", 1000));
    let len = u32::try_from(piece.len()).unwrap();
    let s = bounded(
        None,
        Some(RateLimit {
            burst: 2 * len + len / 2,
            per_sec: 1,
        }),
        Vec::new(),
    );
    assert_eq!(s.sending(&piece), Judged::Pass);
    assert_eq!(s.sending(&piece), Judged::Pass);
    assert_eq!(
        s.sending(&piece),
        Judged::Drop(None),
        "a third piece is over the budget"
    );
    let ask = ndn_packet::lp::encode_lp_packet(&interest("/any/ask"));
    for _ in 0..100 {
        assert_eq!(
            s.sending(&ask),
            Judged::Pass,
            "an Interest this side sends is no answer"
        );
    }
    // What the peer sends is not counted by it.
    assert_eq!(s.received(&piece), Judged::Pass);
    assert_eq!(s.received(&piece), Judged::Pass);
    assert_eq!(s.received(&piece), Judged::Pass);

    // Fragments are counted: a Data of 5000 bytes in 1200-byte frames is over a budget
    // of two frames' worth after its first two fragments.
    let frames = ndn_packet::fragment::fragment_packet(&data("/any/big", 5000), 1200, 7);
    assert!(frames.len() > 3);
    let flen = u32::try_from(frames[0].len()).unwrap();
    let s = bounded(
        None,
        Some(RateLimit {
            burst: 2 * flen + 10,
            per_sec: 1,
        }),
        Vec::new(),
    );
    let passed = frames
        .iter()
        .filter(|f| s.sending(&(*f).clone()) == Judged::Pass)
        .count();
    assert_eq!(passed, 2, "the budget holds two fragments");
}

/// Round 12, the ladder: an Interest came while the budget of answers was spent, was
/// admitted, and its Data was dropped silently, so its asker sat out a timer of 250 ms
/// (1 MiB put->watch p95 of the new layer). An Interest that comes when what this side
/// may still answer is under a 32nd of the burst is Nacked Congestion at once, as every
/// Interest dropped for a rate is: the answers of the Interests already admitted still
/// find their bytes in that 32nd, and the bound on what is sent is the same.
#[test]
fn an_interest_is_told_at_once_when_the_budget_of_answers_is_nearly_spent() {
    let piece = ndn_packet::lp::encode_lp_packet(&data("/any/piece", 1000));
    let len = u32::try_from(piece.len()).unwrap();
    let counts = Arc::new(ScopeCounts::default());
    let scope = LinkScope {
        receives: Carries::Everything,
        sends: Carries::Everything,
        names: Box::new(|_: &Name| true),
        rate: RateLimit {
            burst: 100_000,
            per_sec: 100_000,
        },
        bandwidth: None,
        rated: Vec::new(),
        interests: None,
        answered: Some(RateLimit {
            burst: 64 * len,
            per_sec: 1,
        }),
        shared: None,
        explain: "test".into(),
        answers_in: None,
        interests_in: None,
        narrowing: None,
        counts: Some(Arc::clone(&counts)),
    };
    let s = ScopeState::new(scope);
    let asked = interest("/any/piece");
    let ask = ndn_packet::lp::encode_lp_packet(&asked);
    // 62 answers leave two pieces' worth, a 32nd of the burst: Interests are admitted.
    for _ in 0..62 {
        assert_eq!(s.received(&ask), Judged::Pass);
        assert_eq!(s.sending(&piece), Judged::Pass);
    }
    assert_eq!(
        s.received(&ask),
        Judged::Pass,
        "a 32nd of the burst is left"
    );
    assert_eq!(s.sending(&piece), Judged::Pass);
    // One more leaves under a 32nd: the next Interest is Nacked, not admitted.
    assert_eq!(
        s.received(&ask),
        Judged::Drop(Some((NackReason::Congestion, asked))),
        "an Interest whose answer would not fit was admitted, and its Data would be dropped silently"
    );
    assert_eq!(counts.congestion_nacks(), 1);
    // The answers of the Interests admitted before still find their bytes, up to the
    // budget itself, which is the bound and is not moved.
    assert_eq!(s.sending(&piece), Judged::Pass);
    assert_eq!(
        s.sending(&piece),
        Judged::Drop(None),
        "the budget is the bound on what is sent"
    );
}

/// R12 H1: each class of rated names has its own bucket; Interests of no class take
/// none, and a class's flood does not use up another's.
#[test]
fn each_class_of_rated_names_has_a_bucket_of_its_own() {
    let class = |prefix: &'static str, burst| RatedInterests {
        names: Box::new(move |n: &Name| n.has_prefix(&prefix.parse::<Name>().unwrap())),
        rate: RateLimit { burst, per_sec: 1 },
    };
    let s = bounded(None, None, vec![class("/a", 2), class("/b", 5)]);
    let wire = |name: &str| ndn_packet::lp::encode_lp_packet(&interest(name));
    let count = |name: &str| {
        (0..20)
            .filter(|_| s.received(&wire(name)) == Judged::Pass)
            .count()
    };
    assert_eq!(count("/a/x"), 2);
    assert_eq!(count("/b/x"), 5, "the other class's bucket is its own");
    assert_eq!(count("/c/x"), 20, "names of no class are not rated");
}

/// An acknowledgement-only frame, with `acks` acks (and a TxSequence when `stamped`).
fn link_only(acks: usize, stamped: Option<u8>) -> Bytes {
    // Headers ascend by type: the acks (0x0344), then the TxSequence (0x0348). A frame
    // with a TxSequence and no ack at all is no LpPacket (it has neither fragment nor
    // acks) and is dropped before any bucket.
    let mut inner = Vec::new();
    for i in 0..acks {
        inner.extend_from_slice(&[0xFD, 0x03, 0x44, 0x01, u8::try_from(i % 200).unwrap()]);
    }
    if let Some(seq) = stamped {
        inner.extend_from_slice(&[0xFD, 0x03, 0x48, 0x01, seq]);
    }
    let mut frame = vec![0x64, u8::try_from(inner.len()).unwrap()];
    frame.extend_from_slice(&inner);
    Bytes::from(frame)
}

/// R12 L1: a frame with no packet in it takes a token of a bucket of its own, never
/// of the link's frames, and one carrying a TxSequence (no honest peer sends one) of a
/// small one; the buckets stay clear of what an honest peer sends.
#[test]
fn frames_with_no_packet_are_rated_and_the_peers_packets_are_not_held_back() {
    let s = scope(Carries::Interests, Carries::Answers);
    // An honest peer's idle-Ack pump: 200 frames a second, many acks each, for a while.
    let acks = link_only(40, None);
    for _ in 0..u64::from(LINK_ONLY_FRAMES.burst) {
        assert_eq!(s.received(&acks), Judged::Pass);
    }
    let flooded = (0..100_000)
        .filter(|_| s.received(&acks) == Judged::Pass)
        .count();
    // Whatever time passes in the loop refills 1,024 a second.
    assert!(
        flooded < 20_000,
        "{flooded} of 100,000 ack-only frames past the burst passed"
    );
    // The link's own frames took none of it.
    let inside = ndn_packet::lp::encode_lp_packet(&interest("/home/CA/STATUS"));
    assert_eq!(
        (0..10)
            .filter(|_| s.received(&inside) == Judged::Pass)
            .count(),
        4,
        "the whole burst of the link's frames is still there"
    );

    let s = scope(Carries::Interests, Carries::Answers);
    let stamped = link_only(1, Some(9));
    let passed = (0..1000)
        .filter(|_| s.received(&stamped) == Judged::Pass)
        .count();
    assert!(
        passed <= STAMPED_LINK_ONLY_FRAMES.burst as usize + 2,
        "{passed} of 1000 frames with a TxSequence and no fragment passed: no honest peer \
         sends one, the bucket holds {}",
        STAMPED_LINK_ONLY_FRAMES.burst
    );
    assert!(passed >= STAMPED_LINK_ONLY_FRAMES.burst as usize);
}

/// Bytes `member` can take at `now` in `step`-byte frames before it is told to wait.
fn drain(member: &FairMember, flow: Flow, step: usize, now: Instant) -> usize {
    let mut taken = 0;
    while member.admit_at(flow, step, now).is_ok() {
        taken += step;
        assert!(taken <= 1 << 20, "a bucket that never empties");
    }
    taken
}

/// A lone member is not held to the pool: it passes many times `capacity` octets in one
/// interval, in either direction, and every frame is admitted.
#[test]
fn a_lone_member_is_not_capped_by_the_pool() {
    let t0 = Instant::now();
    let at = |ms: u64| t0 + Duration::from_millis(ms);
    let share = FairShare::new(1000, 10, Duration::from_secs(1));
    let a = share.join_at(at(0));
    for flow in [Flow::Tx, Flow::Rx] {
        let mut passed = 0;
        for i in 0..500 {
            let now = at(i * 2);
            assert!(
                a.admit_at(flow, 100, now).is_ok(),
                "a lone member was refused after {passed} octets of {flow:?} in {} ms, \
                 the pool being 1000 a second",
                i * 2
            );
            passed += 100;
        }
        assert_eq!(passed, 50 * 1000, "fifty times the pool in under a second");
    }
}

/// Changed from the fixed-pool test of the same name: a member alone used to drain a
/// bucket of the pool's 1000 and now is admitted without one; the share of two and the
/// return to lone after a quiet spell are as before.
#[test]
fn a_lone_member_takes_no_bucket_and_two_get_half() {
    let t0 = Instant::now();
    let at = |ms: u64| t0 + Duration::from_millis(ms);
    let share = FairShare::new(1000, 10, Duration::from_secs(1));
    let a = share.join_at(at(0));

    // One member active: three times the pool at once, in each direction.
    for flow in [Flow::Tx, Flow::Rx] {
        assert!(a.admit_at(flow, 3000, at(0)).is_ok());
        assert!(a.would_admit_at(flow, 3000, at(0)));
    }
    assert_eq!(share.active_at(at(0)), 1);

    // A second link joins: both pass frames within the window.
    let b = share.join_at(at(500));
    assert!(b.admit_at(Flow::Tx, 1, at(500)).is_ok());
    assert!(a.admit_at(Flow::Tx, 1, at(600)).is_ok());
    assert_eq!(share.active_at(at(900)), 2);
    // Both count (the joiner from the moment it came): half each.
    assert!(b.admit_at(Flow::Tx, 1, at(1100)).is_ok());
    assert_eq!(share.rate(Flow::Tx), 500);
    assert!(a.admit_at(Flow::Tx, 1, at(1100)).is_ok());
    assert_eq!(drain(&a, Flow::Tx, 10, at(1100)), 490);
    assert_eq!(drain(&b, Flow::Tx, 10, at(1100)), 490);

    // A member that goes quiet costs the other nothing: past the window
    // the lone one takes no bucket again.
    assert!(a.admit_at(Flow::Tx, 1, at(5000)).is_ok());
    assert_eq!(share.active_at(at(5000)), 1);
    assert_eq!(share.rate(Flow::Tx), 1000);
    assert!(a.admit_at(Flow::Tx, 5000, at(5000)).is_ok());
}

/// A member that was alone is moved onto its bucket when a second member becomes active:
/// it keeps no burst beyond its share, whatever it carried alone.
#[test]
fn a_member_that_was_alone_gets_no_free_burst_when_a_second_becomes_active() {
    let t0 = Instant::now();
    let at = |ms: u64| t0 + Duration::from_millis(ms);
    let share = FairShare::new(1000, 10, Duration::from_secs(1));
    let a = share.join_at(at(0));
    for ms in (0..2000).step_by(100) {
        assert!(a.admit_at(Flow::Tx, 5000, at(ms)).is_ok());
    }
    // 50,000 octets a second carried alone: the pool the two will divide.
    let carried = share.carried(Flow::Tx);
    assert!((45_000..=50_000).contains(&carried), "carried {carried}");
    // A second member becomes active (it joined long ago and was idle).
    let b = share.join_at(at(0));
    assert!(b.admit_at(Flow::Tx, 1, at(2000)).is_ok());
    assert_eq!(share.active_at(at(2000)), 2);
    let rate = share.rate(Flow::Tx) as usize;
    assert!(
        rate >= 22_000,
        "half of the carried pool, not of 1000: {rate}"
    );
    let burst = drain(&a, Flow::Tx, 100, at(2000));
    assert!(
        burst <= rate,
        "a member that was alone took {burst} at once, over its share {rate}"
    );
    assert!(burst >= rate - 100, "and still has its share: {burst}");
}

/// Members that contend divide what the pool carried alone, not the fixed capacity, and
/// split it about equally; the pool does not leak away while they use it.
#[test]
fn contenders_split_what_the_lone_member_carried_about_equally() {
    let t0 = Instant::now();
    let at = |ms: u64| t0 + Duration::from_millis(ms);
    let share = FairShare::new(1000, 10, Duration::from_secs(1));
    let a = share.join_at(at(0));
    // Alone: 10,000 octets a second, ten times `capacity`.
    for ms in (0..3000).step_by(100) {
        assert!(a.admit_at(Flow::Tx, 1000, at(ms)).is_ok());
    }
    let alone = share.carried(Flow::Tx);
    assert!((9_000..=10_000).contains(&alone), "carried {alone}");

    // A second link comes; both flood for eight seconds (100 octets every 10 ms each,
    // 10,000 a second each, twice what a half is).
    let b = share.join_at(at(3050));
    let (mut taken_a, mut taken_b) = (0usize, 0usize);
    for ms in (3050..11_050).step_by(10) {
        let counted = ms >= 6000;
        if a.admit_at(Flow::Tx, 100, at(ms)).is_ok() && counted {
            taken_a += 100;
        }
        if b.admit_at(Flow::Tx, 100, at(ms)).is_ok() && counted {
            taken_b += 100;
        }
    }
    // Five seconds counted.
    let (sum, half) = (taken_a + taken_b, 5 * 10_000 / 2);
    for taken in [taken_a, taken_b] {
        assert!(
            taken.abs_diff(half) * 10 <= half,
            "a member took {taken} of about {half} (a: {taken_a}, b: {taken_b})"
        );
    }
    assert!(
        sum.abs_diff(50_000) * 10 <= 50_000,
        "together {sum}: what the lone member carried, not 5 x 1000 of the capacity"
    );
    assert!(
        taken_a.abs_diff(taken_b) * 10 <= half,
        "{taken_a} and {taken_b}"
    );
}

/// However many contend and flood, their bytes are bounded by the pool (here the
/// capacity, nothing having been carried alone): `capacity` a second plus one burst
/// each. The mark of what was carried does not rise on bursts.
#[test]
fn many_contenders_together_never_pass_more_than_the_pool_and_a_burst_each() {
    let t0 = Instant::now();
    let at = |ms: u64| t0 + Duration::from_millis(ms);
    let share = FairShare::new(1000, 10, Duration::from_secs(1));
    let members: Vec<FairMember> = (0..5).map(|_| share.join_at(at(0))).collect();
    let mut taken = 0usize;
    for ms in (0..10_000).step_by(10) {
        for m in &members {
            if m.admit_at(Flow::Rx, 100, at(ms)).is_ok() {
                taken += 100;
            }
        }
    }
    // Ten seconds of 1000 a second, and a burst of one share (200) for each member.
    assert!(taken <= 10_000 + 5 * 200, "{taken} passed");
    assert!(taken >= 9_000, "{taken} passed: the pool is used");
    assert!(
        share.carried(Flow::Rx) <= 1000,
        "{}",
        share.carried(Flow::Rx)
    );
    assert_eq!(share.carried(Flow::Tx), 0);
}

/// What a link carried is forgotten as it decays: a pool whose members went quiet
/// divides the capacity again.
#[test]
fn the_carried_mark_decays_when_the_pool_carries_less() {
    let t0 = Instant::now();
    let at = |ms: u64| t0 + Duration::from_millis(ms);
    let share = FairShare::new(1000, 10, Duration::from_secs(1));
    let a = share.join_at(at(0));
    for ms in (0..3000).step_by(100) {
        assert!(a.admit_at(Flow::Tx, 1000, at(ms)).is_ok());
    }
    assert!(share.carried(Flow::Tx) >= 9_000);
    assert!(a.admit_at(Flow::Tx, 1, at(103_000)).is_ok());
    assert!(
        share.carried(Flow::Tx) < 1000,
        "{}",
        share.carried(Flow::Tx)
    );
    assert_eq!(share.rate(Flow::Tx), 1000);
}

/// `would_admit` reads the bucket and takes nothing: it spends no tokens, marks no
/// activity, and is true for a member alone whatever the length.
#[test]
fn would_admit_reads_without_taking_or_marking_activity() {
    let t0 = Instant::now();
    let at = |ms: u64| t0 + Duration::from_millis(ms);
    let share = FairShare::new(1000, 10, Duration::from_secs(1));
    let a = share.join_at(at(0));
    let b = share.join_at(at(0));
    let idle = share.join_at(at(0));
    // Three active at the start: a third of the pool each.
    assert!(a.admit_at(Flow::Tx, 1, at(0)).is_ok());
    assert!(b.admit_at(Flow::Tx, 1, at(0)).is_ok());
    let rate = share.rate(Flow::Tx) as usize;
    assert_eq!(rate, 333);
    // Reading spends nothing: the bucket still gives its share, once.
    for _ in 0..5 {
        assert!(b.would_admit_at(Flow::Tx, 300, at(0)));
    }
    assert!(b.admit_at(Flow::Tx, 300, at(0)).is_ok());
    // Now it would not, and says so as often as asked, until the bucket refills.
    for _ in 0..3 {
        assert!(!b.would_admit_at(Flow::Tx, 300, at(0)));
    }
    assert!(b.admit_at(Flow::Tx, 300, at(0)).is_err());
    assert!(!b.would_admit_at(Flow::Tx, 300, at(500)));
    assert!(b.would_admit_at(Flow::Tx, 300, at(900)));
    // The other direction has its own bucket.
    assert!(b.would_admit_at(Flow::Rx, 300, at(0)));
    // Asking marked nothing: a member that only asks is no more active than before.
    let _ = idle.would_admit_at(Flow::Tx, 1, at(5000));
    assert_eq!(share.active_at(at(5000)), 0);
    // A member alone is never told to wait, whatever the length.
    assert!(a.admit_at(Flow::Tx, 1, at(5000)).is_ok());
    assert_eq!(share.active_at(at(5000)), 1);
    assert!(a.would_admit_at(Flow::Tx, 1 << 30, at(5000)));
}

/// A pool in the state where `admit_at` of the member `a` at `at(2000)` rolls the window
/// first: `a` was alone and carried 50,000 B/s (so `carried` is 50,001), `b` joined, both
/// are active, and `a` has 1,000 tokens (plus the refill of the 50 ms since it last took
/// some) left in its bucket at the last recomputation's rate of 25,000. The roll decays
/// `carried` to 45,000 and with it the rate to 22,500.
fn pool_about_to_roll() -> (FairShare, FairMember, FairMember, impl Fn(u64) -> Instant) {
    let t0 = Instant::now();
    let at = move |ms: u64| t0 + Duration::from_millis(ms);
    let share = FairShare::new(1000, 10, Duration::from_secs(1));
    let a = share.join_at(at(0));
    assert!(a.admit_at(Flow::Tx, 50_000, at(100)).is_ok());
    assert!(a.admit_at(Flow::Tx, 1, at(1000)).is_ok());
    let b = share.join_at(at(1100));
    assert!(a.admit_at(Flow::Tx, 1, at(1200)).is_ok());
    assert!(b.admit_at(Flow::Tx, 1, at(1900)).is_ok());
    assert!(a.admit_at(Flow::Tx, 24_000, at(1950)).is_ok());
    (share, a, b, at)
}

/// `would_admit_at` answers what `admit_at` would at the same instant, including when
/// `admit_at` rolls the window first and the roll lowers the rate (`carried` decays) or
/// changes who is counted: a frame it said room for was refused at a window boundary, lost
/// at the first hop and counted `dropped_over_quota`. Review F7.
#[test]
fn would_admit_answers_as_admit_does_at_the_window_boundary() {
    for len in [500, 1_000, 2_000, 2_125, 2_126, 2_200, 2_250, 2_300, 3_000] {
        let (_share, a, _b, at) = pool_about_to_roll();
        let said = a.would_admit_at(Flow::Tx, len, at(2000));
        let got = a.admit_at(Flow::Tx, len, at(2000)).is_ok();
        assert_eq!(
            said, got,
            "a frame of {len}: would_admit said {said}, admit_at answered {got}"
        );
    }
}

/// Documents a residual (ndn-link.md §9 item 9, review F7): a member counts as active when
/// it tries a frame in an interval, however small, because a member that is refused must
/// still count (or each attempt after an idle spell would be a free burst, a member alone
/// taking no bucket). So a second link that tries one octet an interval makes a lone member
/// a contender: its rate is the pool over two, and the pool, `carried`, decays to the
/// `capacity` floor, so the member drifts down to half of it though the other link takes
/// nothing. The cost to the other link is a link and a frame an interval; the bound it
/// gives is the old fixed `capacity` cap shared by two. A fix is max-min fairness on each
/// member's measured demand, not a different count of active members.
#[test]
fn an_idle_second_link_that_tries_a_frame_an_interval_halves_a_lone_member() {
    let t0 = Instant::now();
    let at = |ms: u64| t0 + Duration::from_millis(ms);
    let share = FairShare::new(1000, 10, Duration::from_secs(1));
    let a = share.join_at(at(0));
    let b = share.join_at(at(0));
    // Alone for three seconds (b passes nothing and counts for the first interval only):
    // the pool is what `a` carried.
    for s in 1..=3u64 {
        assert!(a.admit_at(Flow::Tx, 100_000, at(s * 1000 + 10)).is_ok());
    }
    assert!(share.carried(Flow::Tx) >= 90_000);
    assert_eq!(share.active_at(at(3_500)), 1);
    // Then `b` tries one octet an interval, and `a` takes what it is allowed.
    let mut b_took = 0;
    for s in 4..=60u64 {
        b_took += usize::from(b.admit_at(Flow::Tx, 1, at(s * 1000 + 5)).is_ok());
        let _ = a.admit_at(Flow::Tx, 100_000, at(s * 1000 + 10));
    }
    assert_eq!(share.active_at(at(60_500)), 2, "b counts as a contender");
    assert_eq!(
        share.rate(Flow::Tx),
        500,
        "a lone member is down to the capacity over two"
    );
    assert!(b_took <= 57, "b took one octet an interval at most");
}

#[test]
fn a_fair_share_never_gives_an_active_member_less_than_its_floor() {
    let t0 = Instant::now();
    let at = |ms: u64| t0 + Duration::from_millis(ms);
    let share = FairShare::new(1000, 300, Duration::from_secs(1));
    let members: Vec<FairMember> = (0..10).map(|_| share.join()).collect();
    for ms in [0, 600, 1100] {
        for m in &members {
            assert!(m.admit_at(Flow::Tx, 1, at(ms)).is_ok());
        }
    }
    assert_eq!(
        share.rate(Flow::Tx),
        300,
        "ten members, 100 each, lifted to the floor"
    );
    // A member that leaves is no longer counted.
    drop(members);
    assert_eq!(share.active_at(at(1100)), 0);
}

/// Links that join a pool together share one second's worth of it between them, not one
/// each: a new link's first burst is its fair share counting itself and the links that
/// joined in the same interval, never the rate left over from when the pool was idle.
#[test]
fn links_that_join_at_once_share_a_burst_of_the_pool_instead_of_one_each() {
    let t0 = Instant::now();
    let at = |ms: u64| t0 + Duration::from_millis(ms);
    let share = FairShare::new(1000, 10, Duration::from_secs(1));
    // The pool was busy with one link, then idle for much longer than an interval: the
    // rate it holds is the whole pool's.
    let old = share.join_at(at(0));
    assert!(old.admit_at(Flow::Tx, 1000, at(0)).is_ok());
    assert_eq!(share.rate(Flow::Tx), 1000);
    // Three links join at the same moment, long after.
    let joined: Vec<FairMember> = (0..3).map(|_| share.join_at(at(60_000))).collect();
    let burst: usize = joined
        .iter()
        .map(|m| drain(m, Flow::Tx, 10, at(60_000)))
        .sum();
    assert!(
        burst <= 1000,
        "three new links together took a burst of {burst} octets from a pool of 1000 a second"
    );
    // Each of them has a share, not nothing.
    assert!(burst >= 900, "the three took only {burst}");
    // And a link that joins a busy pool starts at the rate that includes it, not the rate
    // the pool had before it came: 4 active members, the fifth joins.
    let busy: Vec<FairMember> = (0..4).map(|_| share.join_at(at(70_000))).collect();
    for ms in [70_000, 70_500, 71_100] {
        for m in busy.iter().chain(joined.iter()) {
            let _ = m.admit_at(Flow::Rx, 1, at(ms));
        }
    }
    let rate = share.rate(Flow::Tx);
    let fifth = share.join_at(at(71_200));
    let burst = drain(&fifth, Flow::Tx, 1, at(71_200));
    assert!(
        (burst as u64) < rate,
        "a link joining a pool whose members get {rate} a second started with a burst of {burst}, \
         the rate before it came"
    );
}

/// Changed to hold a second active member: the debt rule is a bucket's, and a member
/// alone takes no bucket. Two members of a 2000 pool have 1000 each.
#[test]
fn a_frame_over_the_burst_waits_for_a_full_bucket_and_is_then_charged_whole() {
    let t0 = Instant::now();
    let at = |ms: u64| t0 + Duration::from_millis(ms);
    let share = FairShare::new(2000, 10, Duration::from_secs(1));
    let (m, other) = (share.join_at(at(0)), share.join_at(at(0)));
    // 2500 bytes in a 1000-byte bucket: admitted from a full bucket and
    // charged whole, so the bucket is 1500 in debt.
    assert!(m.admit_at(Flow::Rx, 2500, at(0)).is_ok());
    let wait = m.admit_at(Flow::Rx, 1, at(0)).unwrap_err();
    assert!(wait >= Duration::from_millis(1500), "{wait:?}");
    // The other member keeps trying, so the pool stays contended.
    assert!(other.admit_at(Flow::Rx, 1, at(1400)).is_ok());
    assert!(m.admit_at(Flow::Rx, 1, at(1400)).is_err());
    assert!(other.admit_at(Flow::Rx, 1, at(1600)).is_ok());
    assert!(m.admit_at(Flow::Rx, 1, at(1600)).is_ok());
}
