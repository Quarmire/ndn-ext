//! Runs the shared `ndn_transport::contract` suite over real `SpscFace`
//! shared-memory channel pairs through `Face::from_transport`.

#![cfg(unix)]

use std::sync::Arc;

use ndn_face_shm::spsc::{SpscFace, SpscHandle};
use ndn_transport::contract::{
    ContractPair, assert_send_batch_order, assert_side_backpressure_and_peer_death,
    assert_side_refusal_contract,
};
use ndn_transport::{Face, FaceId, SideClass};
use tokio::sync::Mutex;

fn shm_contract_pair(id: FaceId) -> ContractPair {
    let (spsc, fds) = SpscFace::create_anon_channel(id).expect("create_anon_channel");
    let handle = SpscHandle::from_channel_fds(fds).expect("from_channel_fds");
    handle.open_channel();
    let face = Arc::new(Face::from_transport(spsc));
    let handle = Arc::new(Mutex::new(Some(handle)));
    let h_ndn = Arc::clone(&handle);
    let h_side = Arc::clone(&handle);
    let h_close = Arc::clone(&handle);
    ContractPair {
        face,
        recv_peer: Box::new(move || {
            let h = Arc::clone(&h_ndn);
            Box::pin(async move {
                let guard = h.lock().await;
                guard.as_ref()?.recv_bytes().await
            })
        }),
        recv_side_peer: Some(Box::new(move |class| {
            let h = Arc::clone(&h_side);
            Box::pin(async move {
                let guard = h.lock().await;
                let handle = guard.as_ref()?;
                match class {
                    SideClass::Datagram => handle.recv_datagram().await.map(|(_, f)| f),
                    SideClass::Stream => handle.recv_stream().await.map(|(_, f)| f),
                }
            })
        })),
        close_peer: Box::new(move || {
            if let Ok(mut guard) = h_close.try_lock() {
                guard.take();
            }
        }),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn spsc_face_satisfies_shared_transport_contract_stream() {
    let mut pair = shm_contract_pair(FaceId(1));
    assert_send_batch_order(&mut pair, 32).await;
    assert_side_refusal_contract(&mut pair).await;
    assert_side_backpressure_and_peer_death(pair, SideClass::Stream, 16 * 1024, 512).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn spsc_face_satisfies_shared_transport_contract_datagram() {
    let pair = shm_contract_pair(FaceId(2));
    assert_side_backpressure_and_peer_death(pair, SideClass::Datagram, 1024, 1024).await;
}
