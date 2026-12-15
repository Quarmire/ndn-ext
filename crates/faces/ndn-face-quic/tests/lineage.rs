//! A lineage at its bounds rides a QUIC link (ndn-invite spec §16.4): the largest
//! introduction ask, sealed as an asker seals it, crosses in datagrams within the link's
//! datagram size (fragmented by the face's link service when over it) and arrives whole.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use ndn_face_quic::{Admission, Link, LinkEndpoint, LinkHello, LinkKey, LinkTransportConfig};
use ndn_invite::wire::{AskBody, IntroAsk, NONCE_LEN, offer_name};
use ndn_packet::Name;
use ndn_packet::encode::{DataBuilder, InterestBuilder};
use ndn_packet::fragment::ReassemblyBuffer;
use ndn_packet::lp::LpPacket;
use ndn_pair_code::intro_prefix;
use ndn_security::Ed25519Signer;
use ndn_security::confidentiality::{ContentKey, RecipientKey, Sealed, wrap_ck_to};
use ndn_security::self_certifying::{LINEAGE_OCTETS_MAX, LINEAGE_VERSIONS_MAX};
use ndn_transport::{Face, FaceId, LpLinkService, Transport};

const T: Duration = Duration::from_secs(10);

fn n(s: &str) -> Name {
    s.parse().unwrap()
}

fn endpoint(seed: u8, listen: bool) -> LinkEndpoint {
    let key = LinkKey::from_signer(Arc::new(Ed25519Signer::from_seed(
        &[seed; 32],
        format!("/ns/member/d{seed}/KEY/k").parse().unwrap(),
    )))
    .unwrap();
    LinkEndpoint::bind(
        "127.0.0.1:0".parse::<SocketAddr>().unwrap(),
        Arc::new(key),
        &LinkTransportConfig::default(),
        listen,
    )
    .unwrap()
}

fn hello(tag: u8) -> LinkHello {
    LinkHello {
        certificates: vec![Bytes::from(vec![0x06, 0x01, tag])],
        ..LinkHello::default()
    }
}

async fn link() -> (Link, Link, [LinkEndpoint; 2]) {
    let (dialer, listener) = (endpoint(1, false), endpoint(2, true));
    let target = listener.local_addr().unwrap();
    let accept = async {
        let mut hs = listener.accept().await.unwrap().handshake().await.unwrap();
        hs.exchange_hello(&hello(2), T).await.unwrap();
        hs.admit(FaceId(2), T, Admission::default()).await.unwrap()
    };
    let dial = async {
        let mut hs = dialer.connect(target, None).await.unwrap();
        hs.exchange_hello(&hello(1), T).await.unwrap();
        hs.admit(FaceId(1), T, Admission::default()).await.unwrap()
    };
    let (a, b) = tokio::join!(dial, accept);
    (a, b, [dialer, listener])
}

/// A Data packet of exactly `octets` octets (a TLV length's width can skip a size, so
/// the name takes up the slack; no TLV is 255 or 256 octets whole).
fn data_of(tag: u8, octets: usize) -> Bytes {
    for content in (0..octets).rev() {
        for pad in 0..4 {
            let name = n("/alice/v").append(vec![tag; 1 + pad]);
            let wire = DataBuilder::new(name, &vec![tag; content]).sign_digest_sha256();
            if wire.len() == octets {
                return wire;
            }
        }
    }
    panic!("no Data of exactly {octets} octets")
}

/// The largest lineage an ask carries: the most versions, the most octets in all.
fn maximal_lineage() -> Vec<Bytes> {
    let small = 200;
    let mut lineage: Vec<Bytes> = (0..LINEAGE_VERSIONS_MAX as u8 - 1)
        .map(|tag| data_of(tag, small))
        .collect();
    lineage.push(data_of(
        0xFF,
        LINEAGE_OCTETS_MAX - small * (LINEAGE_VERSIONS_MAX - 1),
    ));
    lineage
}

#[tokio::test]
async fn a_maximal_lineage_ask_crosses_a_quic_link_whole() {
    let inviter = n("/alice/laptop");
    let seal = RecipientKey::generate();
    let lineage = maximal_lineage();
    assert_eq!(
        lineage.iter().map(Bytes::len).sum::<usize>(),
        LINEAGE_OCTETS_MAX
    );
    let body = AskBody {
        offer: offer_name(&inviter, &[0x81; 16]),
        nonce: [6; NONCE_LEN],
        proof: [7; 32],
        credentials: vec![data_of(0xC1, 600), data_of(0xC2, 600)],
        lineage,
        asker: data_of(0xA5, 300),
    };
    // Sealed as an asker seals it: a fresh content key wrapped to the seal key, the
    // body sealed under it, both bound to the Interest's prefix.
    let aad = intro_prefix(&inviter).encode_to_tlv();
    let ck = ContentKey::generate();
    let (ephemeral, key) = wrap_ck_to(&seal.public(), &ck, &aad).unwrap();
    let params = IntroAsk {
        ephemeral,
        key: key.to_bytes(),
        sealed: ck.seal(&body.encode(), &aad).to_bytes(),
    }
    .encode();
    let interest = InterestBuilder::new(intro_prefix(&inviter))
        .lifetime(Duration::from_secs(4))
        .app_parameters(params.to_vec())
        .build();

    let (a, b, _endpoints) = link().await;
    let sender = Face::from_parts(
        Arc::new(a.face) as Arc<dyn ndn_transport::ErasedTransport>,
        Arc::new(LpLinkService::new()),
    );
    sender.send_bytes(interest.clone()).await.unwrap();
    // The datagram size only grows as path MTU discovery finds room: the ask goes as one
    // datagram or as fragments, whichever the size is when it is sent.
    let mtu = sender.transport.send_mtu().unwrap();

    let mut reassembly = ReassemblyBuffer::new(T);
    let whole = loop {
        let frame = tokio::time::timeout(T, b.face.recv_bytes())
            .await
            .expect("every fragment of the ask arrives")
            .unwrap();
        assert!(
            frame.len() <= mtu,
            "a {} B datagram over the {mtu} B size",
            frame.len()
        );
        let lp = LpPacket::decode(frame).unwrap();
        let Some(count) = lp.frag_count.filter(|&c| c > 1) else {
            break lp.fragment.unwrap();
        };
        let (seq, index) = (lp.sequence.unwrap(), lp.frag_index.unwrap());
        if let Some(whole) = reassembly.process(0, seq - index, index, count, lp.fragment.unwrap())
        {
            break whole;
        }
    };
    assert_eq!(whole, interest);
    let got = ndn_packet::Interest::decode(whole).unwrap();
    let ask = IntroAsk::decode(got.app_parameters().unwrap().clone()).unwrap();
    let ck = seal
        .unwrap_ck(&ask.ephemeral, &Sealed::from_bytes(&ask.key).unwrap(), &aad)
        .unwrap();
    let plain = ck
        .open(&Sealed::from_bytes(&ask.sealed).unwrap(), &aad)
        .unwrap();
    assert_eq!(AskBody::decode(Bytes::from(plain)).unwrap(), body);
}
