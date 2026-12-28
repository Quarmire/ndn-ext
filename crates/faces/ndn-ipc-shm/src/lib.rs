//! SHM data plane for [`ndn-ipc`](ndn_ipc)'s `ForwarderClient`.
//!
//! Extension crate (non-standard): keeps the shared-memory ring face out of the
//! spec `ndn-ipc` crate so the two can live in independent repos. `ndn-ipc`
//! exposes the [`DataPlane`]/[`DataPlaneFactory`] seam and ships only the
//! Unix-socket data plane; this crate plugs the fast SHM ring in behind it.
//!
//! Call [`install`] once at process start. Thereafter the standard
//! `ForwarderClient::connect`/`connect_with_mtu`/`connect_with_name` paths
//! attach an SHM ring when the router can create one, falling back to the Unix
//! socket otherwise. With `install` never called, every client stays Unix-only.
//!
//! **One plane for packets and channel frames.** The ring carries NDN packets on its two rings
//! as ever, and a channel frame (channel.md §14.9) on lanes of its own beside them, one per
//! class: a datagram frame toward the forwarder rides the NDN ring, where the forwarder's
//! reader peels it by its marker and never waits; a stream frame rides the stream lane, which
//! the forwarder reads apart and holds while a sink has no room, so the sender waits and
//! nothing is dropped. Toward the client, each class has a lane (a datagram lane that drops
//! visibly when full, and the stream lane, which a client that does not read holds). An NDN
//! packet never waits behind a channel frame nor a channel frame behind one. The client says
//! it reads channel frames ([`DataPlane::open_side`]) before the forwarder sends it any; a
//! forwarder that predates the lanes hands none, and the client then carries no frame.
//!
//! **The forwarder's half** is `ShmFaces` (feature `forwarder`): what makes the faces the clients
//! ask for.
//!
//! The platform constraint lives here: SHM is only attempted on Unix, non-mobile
//! targets. On other targets [`install`] still registers, but `SpscHandle::connect`
//! fails and the client falls back to Unix — so callers need no `cfg`.

#[cfg(all(unix, feature = "forwarder"))]
mod provision;
#[cfg(all(unix, feature = "forwarder"))]
pub use provision::{Judge, ShmFaces};

use async_trait::async_trait;
use bytes::Bytes;
use tokio_util::sync::CancellationToken;

use ndn_transport::{FaceId, SideClass, SideRefused};

use ndn_face_shm::spsc::SpscHandle;
use ndn_ipc::forwarder_client::{
    DataPlane, DataPlaneFactory, ForwarderError, register_data_plane_factory,
};
use ndn_ipc::mgmt_client::MgmtClient;

/// Install the SHM data-plane factory process-wide. Idempotent: the first call
/// wins and returns `true`; later calls return `false` and are ignored.
pub fn install() -> bool {
    register_data_plane_factory(Box::new(ShmFactory))
}

/// Creates the router-side `shm://` face and connects an [`SpscHandle`] to it.
struct ShmFactory;

#[async_trait]
impl DataPlaneFactory for ShmFactory {
    async fn connect(
        &self,
        mgmt: &MgmtClient,
        name: &str,
        mtu: Option<usize>,
        cancel: CancellationToken,
    ) -> Result<Box<dyn DataPlane>, ForwarderError> {
        // Option-A capability bootstrap: mint a one-time token, send it in the
        // (signed) face_create command; the router gates the fd handoff on it.
        let token = ndn_face_shm::mint_token()
            .map_err(|e| ForwarderError::DataPlane(format!("shm mint token: {e}")))?;
        let resp = mgmt
            .face_create_shm(
                &format!("shm://{name}"),
                mtu.map(|m| m as u64),
                bytes::Bytes::copy_from_slice(&token),
            )
            .await?;
        let face_id = resp.face_id.ok_or(ForwarderError::MalformedResponse)?;

        // Receive the region + wakeup fds over the token-derived control socket
        // (blocking SCM_RIGHTS exchange → a blocking task).
        let path = ndn_face_shm::control_socket_path(&token);
        let mut handle =
            tokio::task::spawn_blocking(move || ndn_face_shm::connect_fd_handoff(&path, &token))
                .await
                .map_err(|e| ForwarderError::DataPlane(format!("shm handoff join: {e}")))?
                .map_err(|e| ForwarderError::DataPlane(e.to_string()))?;
        handle.set_cancel(cancel);

        Ok(Box::new(ShmDataPlane { handle, face_id }))
    }
}

/// The SHM ring as a [`DataPlane`]. No NDNLP framing — the engine frames on the
/// far side of the ring.
struct ShmDataPlane {
    handle: SpscHandle,
    face_id: u64,
}

#[async_trait]
impl DataPlane for ShmDataPlane {
    async fn send(&self, pkt: Bytes) -> Result<(), ForwarderError> {
        self.handle
            .send_bytes(pkt)
            .await
            .map_err(|e| ForwarderError::DataPlane(e.to_string()))
    }

    async fn send_batch(&self, pkts: &[Bytes]) -> Result<(), ForwarderError> {
        // Single atomic tail advance + one wakeup for the whole batch.
        self.handle
            .send_batch(pkts)
            .await
            .map_err(|e| ForwarderError::DataPlane(e.to_string()))
    }

    async fn recv(&self) -> Option<Bytes> {
        self.handle.recv_bytes().await
    }

    fn face_id(&self) -> u64 {
        self.face_id
    }

    /// The stream lane's frame limit, `0` when the forwarder handed no lanes: a datagram frame
    /// has a smaller limit of its own, which `try_send_side` refuses over (`TooLarge`).
    fn side_frame_max(&self) -> usize {
        if self.handle.has_channel_lanes() {
            self.handle.stream_frame_max()
        } else {
            0
        }
    }

    /// One word of the face's region, written before anything this client sends after the
    /// call: the forwarder sees it before the Interest that makes this client a sink.
    fn open_side(&self) {
        self.handle.open_channel();
    }

    fn side_open(&self) -> bool {
        self.handle.channel_open()
    }

    /// A datagram frame waits for a free slot of the NDN ring (the forwarder's reader takes
    /// one as soon as it runs), a stream frame for a free slot of the stream lane for as long as
    /// the forwarder's lane holds, which is back pressure and never a drop.
    async fn send_side(&self, frame: Bytes, class: SideClass) -> Result<(), SideRefused> {
        match class {
            SideClass::Stream => self.handle.send_stream(&frame).await,
            SideClass::Datagram => loop {
                match self.handle.try_send_datagram(&frame) {
                    Err(SideRefused::Full) => self.handle.datagram_ready().await?,
                    other => return other,
                }
            },
        }
    }

    fn try_send_side(&self, frame: Bytes, class: SideClass) -> Result<(), SideRefused> {
        match class {
            SideClass::Stream => self.handle.try_send_stream(&frame),
            SideClass::Datagram => self.handle.try_send_datagram(&frame),
        }
    }

    /// Completes on room, or when the forwarder is gone; a send after that is refused `Closed`.
    async fn side_ready(&self) {
        let _ = self.handle.datagram_ready().await;
    }

    /// The next frame of either lane. The client reads both lanes itself, with no queue of its
    /// own beside them: **a client that does not read holds the stream lane** (the ring fills,
    /// the forwarder's sinks lack room for this face, and the forwarder holds the stream
    /// frames of a lane that feeds it, channel.md §14.4), and the datagram lane fills, after
    /// which the forwarder drops datagram frames for this face and counts them (`sink_full`).
    async fn recv_side(&self) -> Option<(Bytes, FaceId)> {
        let (ingress, frame) = tokio::select! {
            Some(s) = self.handle.recv_stream() => s,
            Some(d) = self.handle.recv_datagram() => d,
            else => return None,
        };
        Some((frame, ingress))
    }

    /// Records the forwarder wrote that were no channel frame, dropped.
    fn side_dropped(&self) -> u64 {
        self.handle.malformed_records()
    }
}
