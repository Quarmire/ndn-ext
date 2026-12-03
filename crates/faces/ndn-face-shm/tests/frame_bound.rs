//! The shared-memory plane carries every packet the app's unix socket carries: a face made as the
//! forwarder makes one for an app (`create_anon_channel`, no `mtu`) moves a packet of
//! `tlv_codec::MAX_FRAME_SIZE` octets whole in both directions, and refuses one past it with
//! `PacketTooLarge`, never a silent drop.

#![cfg(all(unix, not(any(target_os = "android", target_os = "ios"))))]

use std::time::Duration;

use bytes::Bytes;
use ndn_face_shm::ShmError;
use ndn_face_shm::spsc::{SpscFace, SpscHandle};
use ndn_transport::tlv_codec::MAX_FRAME_SIZE;
use ndn_transport::{FaceId, Transport};

fn packet(len: usize, fill: u8) -> Bytes {
    Bytes::from(vec![fill; len])
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_packet_the_unix_socket_carries_crosses_the_app_face_both_ways() {
    let (face, fds) = SpscFace::create_anon_channel(FaceId(7)).unwrap();
    let app = SpscHandle::from_channel_fds(fds).unwrap();

    let up = packet(MAX_FRAME_SIZE, 0xA5);
    app.send_bytes(up.clone())
        .await
        .expect("the app sends a packet of the unix socket's bound over the ring");
    let got = tokio::time::timeout(Duration::from_secs(5), face.recv_bytes())
        .await
        .expect("the forwarder reads it")
        .unwrap();
    assert_eq!(got, up);

    let down = packet(MAX_FRAME_SIZE, 0x5A);
    face.send_bytes(down.clone())
        .await
        .expect("the forwarder sends a packet of the unix socket's bound over the ring");
    let got = tokio::time::timeout(Duration::from_secs(5), app.recv_bytes())
        .await
        .expect("the app reads it")
        .unwrap();
    assert_eq!(got, down);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_packet_past_the_unix_socket_bound_is_refused_with_its_reason() {
    let (_face, fds) = SpscFace::create_anon_channel(FaceId(8)).unwrap();
    let app = SpscHandle::from_channel_fds(fds).unwrap();
    let refused = app.send_bytes(packet(MAX_FRAME_SIZE + 1, 1)).await;
    assert!(
        matches!(refused, Err(ShmError::PacketTooLarge)),
        "{refused:?}"
    );
}
