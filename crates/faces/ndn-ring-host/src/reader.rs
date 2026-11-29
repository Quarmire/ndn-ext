//! The reader of a ring a node attached to: both lanes of a [`RingFace`] as the heap's
//! [`RingReader`].

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, PoisonError};

use bytes::Bytes;
use ndn_face_shm::ring_carrier::RING_SLOTS;
use ndn_face_shm::{RingFace, StreamItem};
use ndn_heap::{CarrierFuture, RingItem, RingReader};
use ndn_transport::Transport;

/// A receive-only reader of a ring pair. **Dropping it leaves the ring** (the face's end of the
/// liveness link closes, and the writer frees the place).
///
/// * The datagram lane is lossy: a reader that falls more than the lane's slots behind is lapped,
///   and the lap is told as [`RingItem::Gap`] before the next frame (the frame that was read
///   when the lap was found is given after it, not lost).
/// * The stream lane is reliable and **taking the next frame is the back pressure**: a node that
///   calls [`recv_stream`](RingReader::recv_stream) again only once its pipeline accepted the
///   last frame holds the cursor while its pipeline waits, and the writer waits for it. A reader
///   the writer demoted for holding it too long is told, once, how many frames it lost and how
///   long it stays demoted.
/// * The writer's end of stream (or the writer dying) is [`RingItem::End`] on both lanes, and a
///   lane that ended keeps answering it. `clean` says the writer wrote its end-of-stream frame: the
///   datagram lane reads that frame; the stream lane carries no such frame, so what it says is the
///   datagram lane's knowledge so far, and a stream lane that ends first says `false` ("not known
///   to be clean"). The node acts on the first end it sees and does not read `clean`.
pub(crate) struct HostReader {
    face: RingFace,
    /// How many frames the face had counted lapped when the last datagram was given.
    lapped_told: AtomicU64,
    /// The datagram read when its lap was found, given after the gap.
    held: Mutex<Option<Bytes>>,
}

impl HostReader {
    pub(crate) fn new(face: RingFace) -> HostReader {
        HostReader {
            face,
            lapped_told: AtomicU64::new(0),
            held: Mutex::new(None),
        }
    }

    fn end(&self) -> RingItem {
        RingItem::End {
            clean: self.face.ended_cleanly() == Some(true),
        }
    }
}

impl RingReader for HostReader {
    fn recv_datagram(&self) -> CarrierFuture<'_, RingItem> {
        Box::pin(async move {
            if let Some(frame) = self
                .held
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .take()
            {
                return RingItem::Frame(frame);
            }
            let Ok(frame) = self.face.recv_bytes().await else {
                return self.end();
            };
            let lapped = self.face.stats().lapped;
            let told = self.lapped_told.swap(lapped, Ordering::Relaxed);
            if lapped > told {
                *self.held.lock().unwrap_or_else(PoisonError::into_inner) = Some(frame);
                return RingItem::Gap {
                    missed: lapped - told,
                    why: format!(
                        "lapped: this reader fell more than {RING_SLOTS} frames behind the writer \
                         on the datagram lane, which is lossy; the next frame is the oldest the \
                         lane still held"
                    ),
                };
            }
            RingItem::Frame(frame)
        })
    }

    fn recv_stream(&self) -> CarrierFuture<'_, RingItem> {
        Box::pin(async move {
            match self.face.recv_stream().await {
                Ok(StreamItem::Frame(frame)) => RingItem::Frame(Bytes::from(frame)),
                Ok(StreamItem::Gap(gap)) => RingItem::Gap {
                    missed: gap.missed,
                    why: match gap.demoted_for {
                        Some(left) => format!(
                            "demoted: this reader did not take the stream lane's frames in time \
                             and the writer went on without it; it stays out of the writer's way \
                             for {left:.0?} more and is read from where it caught up"
                        ),
                        None => "lapped: the stream lane went on without this reader".to_owned(),
                    },
                },
                Err(_) => self.end(),
            }
        })
    }
}
