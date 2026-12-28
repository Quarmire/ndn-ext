//! The forwarder's half (feature `forwarder`): the `shm://` faces it makes for the programs that
//! ask over their socket.
//!
//! A program sends `faces/create` with a one-time token. It is made an anonymous face with channel
//! lanes, whose descriptors are handed over once, on a socket only the token names, to who proves
//! the token. The face has no more trust and no more rights than the one the program asked over, and
//! goes with it.

use std::collections::HashMap;
use std::io::ErrorKind;
use std::os::fd::OwnedFd;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use ndn_engine::ForwarderEngine;
use ndn_face_shm::{ShmError, ShmFace, ShmToken};
use ndn_mgmt::{FaceProvisioner, ProvisionError, ProvisionRequest, ProvisionedFace};
use ndn_transport::{FaceId, FaceKind, FacePersistency};
use tokio::net::UnixListener;
use tokio_util::sync::CancellationToken;

/// How long a face waits for its program to fetch it.
const FETCHED_WITHIN: Duration = Duration::from_secs(10);

/// Says whether a face is made for the socket face that asks, and if not, why.
pub type Judge = Arc<dyn Fn(FaceId) -> Result<(), String> + Send + Sync>;

/// Makes `shm://` faces for the programs that ask: one for each connection, and at most so many on
/// the forwarder. One that nobody fetches within 10 s is removed.
pub struct ShmFaces {
    faces_max: usize,
    judge: Option<Judge>,
    /// By the socket face it was made for, the token of the shared-memory face: cancelled once that
    /// is gone.
    made: Mutex<HashMap<FaceId, CancellationToken>>,
}

impl ShmFaces {
    /// At most `faces_max` on the forwarder.
    pub fn new(faces_max: usize) -> Arc<Self> {
        Self::over(faces_max, None)
    }

    /// As [`new`](Self::new), and `judge` is asked before each: what it refuses is answered 429 with
    /// its words.
    pub fn with_judge(faces_max: usize, judge: Judge) -> Arc<Self> {
        Self::over(faces_max, Some(judge))
    }

    fn over(faces_max: usize, judge: Option<Judge>) -> Arc<Self> {
        Arc::new(ShmFaces {
            faces_max,
            judge,
            made: Mutex::default(),
        })
    }

    /// The socket faces that have a shared-memory face now.
    pub fn holders(&self) -> Vec<FaceId> {
        let mut made = self.made.lock().unwrap();
        made.retain(|_, face| !face.is_cancelled());
        made.keys().copied().collect()
    }

    /// Whether `req` may have a face, but for its token.
    fn may(&self, req: &ProvisionRequest<'_>) -> Result<(), ProvisionError> {
        if let Some(from) = req.source_face {
            if self.holders().contains(&from) {
                return Err(ProvisionError::Taken(
                    "this connection has its shared memory already: use that, or connect again"
                        .into(),
                ));
            }
            if let Some(judge) = &self.judge {
                judge(from).map_err(ProvisionError::Full)?;
            }
        }
        let all = req.engine.faces().face_entries();
        let now = all.iter().filter(|(_, k)| *k == FaceKind::Shm).count();
        if now >= self.faces_max {
            return Err(ProvisionError::Full(format!(
                "this forwarder has its {} shared-memory connections: close a program that uses \
                 it, then try again",
                self.faces_max
            )));
        }
        Ok(())
    }
}

#[async_trait]
impl FaceProvisioner for ShmFaces {
    fn handles(&self, uri: &str) -> bool {
        uri.starts_with("shm://")
    }

    async fn provision(
        &self,
        req: ProvisionRequest<'_>,
    ) -> Result<ProvisionedFace, ProvisionError> {
        let token = req.params.shm_control_token.as_deref();
        let token: ShmToken = token.and_then(|t| t.try_into().ok()).ok_or_else(|| {
            ProvisionError::BadParams(
                "shared memory is opened by a one-time token of 32 octets, and there is none: \
                 ndn_ipc_shm::install() and ForwarderClient make it"
                    .into(),
            )
        })?;
        self.may(&req)?;

        let engine = req.engine;
        let face_id = engine.faces().alloc_id();
        let (face, fds) = match req.params.mtu {
            Some(mtu) => ShmFace::create_anon_channel_for_mtu(
                face_id,
                usize::try_from(mtu).unwrap_or(usize::MAX),
            ),
            None => ShmFace::create_anon_channel(face_id),
        }
        .map_err(|e| no_memory(e, req.params.mtu))?;
        let path = ndn_face_shm::control_socket_path(&token);
        // A path that is there is another request's with the same token: it is not taken from it.
        let listener = UnixListener::bind(&path).map_err(|e| match e.kind() {
            ErrorKind::AddrInUse => {
                ProvisionError::Taken("this token is in use already: make a new token".into())
            }
            _ => ProvisionError::Server(format!(
                "the socket {} that hands the shared memory over cannot be made: {e}; see that \
                 /tmp can be written, then try again",
                path.display()
            )),
        })?;

        let persistency = FacePersistency::OnDemand;
        match req.source_face {
            Some(from) => {
                // It goes with the face it was asked over.
                engine.add_face_inheriting(face, ends_with(engine, from), persistency, from);
            }
            // An internal command has no face to take trust from.
            None => engine.add_face(face, CancellationToken::new()),
        }
        let gone = ends_with(engine, face_id);
        if let Some(from) = req.source_face {
            self.made.lock().unwrap().insert(from, gone.clone());
        }
        let handover = Handover {
            listener,
            path: Socket(path),
            token,
            fds: fds.into(),
        };
        tokio::spawn(handover.run(engine.clone(), face_id, gone));
        Ok(ProvisionedFace {
            face_id,
            remote_uri: req.uri.to_owned(),
            local_uri: None,
            persistency,
        })
    }
}

/// Cancelled once `face` is gone: at once, if it is already.
fn ends_with(engine: &ForwarderEngine, face: FaceId) -> CancellationToken {
    engine.face_token(face).unwrap_or_else(|| {
        let gone = CancellationToken::new();
        gone.cancel();
        gone
    })
}

fn no_memory(e: ShmError, mtu: Option<u64>) -> ProvisionError {
    match (e, mtu) {
        (ShmError::InvalidGeometry, Some(mtu)) => ProvisionError::BadParams(format!(
            "shared memory carries no packets of {mtu} octets: ask for a smaller mtu, or none"
        )),
        (e, _) => ProvisionError::Server(format!(
            "no shared memory can be made: {e}; close a program that uses this forwarder, or raise \
             its limit of open files, then try again"
        )),
    }
}

/// A socket's path, removed when this is dropped.
struct Socket(PathBuf);

impl Drop for Socket {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// A face that waits to be fetched.
struct Handover {
    listener: UnixListener,
    path: Socket,
    token: ShmToken,
    fds: Vec<OwnedFd>,
}

impl Handover {
    /// Hand the descriptors to the first who proves the token, and remove `face` if nobody does.
    async fn run(self, engine: ForwarderEngine, face: FaceId, gone: CancellationToken) {
        let Handover {
            listener,
            path: _path,
            token,
            fds,
        } = self;
        let serve = ndn_face_shm::serve_fd_handoff(listener, token, fds);
        let served = gone.run_until_cancelled(tokio::time::timeout(FETCHED_WITHIN, serve));
        let why = match served.await {
            None | Some(Ok(Ok(()))) => return,
            Some(Ok(Err(e))) => e.to_string(),
            Some(Err(_)) => format!("nobody fetched it within {} s", FETCHED_WITHIN.as_secs()),
        };
        tracing::warn!(target: "shm", %face, "a shared-memory face is removed: {why}");
        engine.remove_face(face);
    }
}
