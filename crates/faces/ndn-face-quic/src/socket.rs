//! The UDP socket under an endpoint, held in one place so that it can be let
//! go of at a known moment. quinn keeps its socket until its last handle is
//! dropped and its own task has run once more, and each connection's
//! [`UdpPoller`] holds the socket too, so without this an endpoint that was
//! closed keeps its address bound for as long as anyone holds a handle.

use std::fmt;
use std::io::{self, IoSliceMut};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, RwLock, RwLockReadGuard, Weak};
use std::task::{Context, Poll, Waker};

use quinn::udp::{RecvMeta, Transmit};
use quinn::{AsyncUdpSocket, UdpPoller};

/// quinn's socket until [`release`](Self::release), which closes it. After
/// that it is a socket nothing arrives at and whose datagrams go nowhere:
/// what is left of quinn's connections ends by its own timers, with no
/// socket error to report.
pub(crate) struct LinkSocket {
    inner: RwLock<Option<Arc<dyn AsyncUdpSocket>>>,
    /// The pollers made so far: each holds the socket inside, so `release`
    /// empties them.
    pollers: Mutex<Vec<Weak<Mutex<Writable>>>>,
    /// The most segments one GSO transmit may hold (see
    /// `LinkEndpoint::from_socket`). The system's own limit is asked each
    /// time: quinn's socket lowers it to one when a batch is refused.
    max_segments: usize,
    max_receive_segments: usize,
    may_fragment: bool,
}

impl fmt::Debug for LinkSocket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LinkSocket")
            .field("inner", &*self.open())
            .finish_non_exhaustive()
    }
}

fn released() -> io::Error {
    io::Error::new(io::ErrorKind::NotConnected, "the link endpoint is closed")
}

impl LinkSocket {
    pub(crate) fn new(inner: Arc<dyn AsyncUdpSocket>, max_segments: usize) -> Self {
        Self {
            max_segments,
            max_receive_segments: inner.max_receive_segments(),
            may_fragment: inner.may_fragment(),
            inner: RwLock::new(Some(inner)),
            pollers: Mutex::new(Vec::new()),
        }
    }

    fn open(&self) -> RwLockReadGuard<'_, Option<Arc<dyn AsyncUdpSocket>>> {
        self.inner.read().unwrap_or_else(PoisonError::into_inner)
    }

    /// Close the socket: on return its address can be bound again. It waits
    /// for no peer and no task, only for a system call under way (none of
    /// which blocks), and a second call does nothing. A descriptor the host
    /// duplicated before it gave the socket is the host's to close.
    pub(crate) fn release(&self) {
        let socket = self
            .inner
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        // A poller is made and listed under the read lock, so none is missed.
        let pollers = std::mem::take(&mut *lock(&self.pollers));
        for poller in pollers.iter().filter_map(Weak::upgrade) {
            let mut writable = lock(&poller);
            writable.poller = None;
            if let Some(waker) = writable.waiting.take() {
                waker.wake();
            }
        }
        if let Some(socket) = socket
            && Arc::strong_count(&socket) > 1
        {
            tracing::warn!(
                target: "face.quic",
                "a closed link socket is still held elsewhere: its address stays bound until that ends"
            );
        }
    }

    /// Send `transmit`, or fail once the socket is released.
    pub(crate) fn send(&self, transmit: &Transmit) -> io::Result<()> {
        match &*self.open() {
            Some(socket) => socket.try_send(transmit),
            None => Err(released()),
        }
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

impl AsyncUdpSocket for LinkSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        let open = self.open();
        let writable = Arc::new(Mutex::new(Writable {
            poller: open.as_ref().map(|s| Arc::clone(s).create_io_poller()),
            waiting: None,
        }));
        let mut pollers = lock(&self.pollers);
        pollers.retain(|p| p.strong_count() > 0);
        pollers.push(Arc::downgrade(&writable));
        Box::pin(LinkPoller(writable))
    }

    fn try_send(&self, transmit: &Transmit) -> io::Result<()> {
        match &*self.open() {
            Some(socket) => socket.try_send(transmit),
            None => Ok(()),
        }
    }

    fn poll_recv(
        &self,
        cx: &mut Context,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        match &*self.open() {
            Some(socket) => socket.poll_recv(cx, bufs, meta),
            None => Poll::Pending,
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.open().as_ref().ok_or_else(released)?.local_addr()
    }

    fn max_transmit_segments(&self) -> usize {
        self.open()
            .as_ref()
            .map_or(1, |socket| socket.max_transmit_segments())
            .min(self.max_segments)
    }

    fn max_receive_segments(&self) -> usize {
        self.max_receive_segments
    }

    fn may_fragment(&self) -> bool {
        self.may_fragment
    }
}

/// One waiter for room to send, emptied when the socket is released.
#[derive(Debug)]
struct Writable {
    poller: Option<Pin<Box<dyn UdpPoller>>>,
    /// Whom to wake at the release: the poller that would have is gone then.
    waiting: Option<Waker>,
}

#[derive(Debug)]
struct LinkPoller(Arc<Mutex<Writable>>);

impl UdpPoller for LinkPoller {
    fn poll_writable(self: Pin<&mut Self>, cx: &mut Context) -> Poll<io::Result<()>> {
        let mut writable = lock(&self.0);
        let Some(poller) = &mut writable.poller else {
            return Poll::Ready(Ok(()));
        };
        let ready = poller.as_mut().poll_writable(cx);
        writable.waiting = ready.is_pending().then(|| cx.waker().clone());
        ready
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;

    /// A socket that never has room to send; its pollers hold it, as quinn's do.
    #[derive(Debug)]
    struct Full {
        /// The segments the system takes in one GSO transmit now.
        segments: AtomicUsize,
    }

    impl Full {
        fn taking(segments: usize) -> Arc<Full> {
            Arc::new(Full {
                segments: AtomicUsize::new(segments),
            })
        }
    }

    #[derive(Debug)]
    struct NeverWritable(#[allow(dead_code)] Arc<Full>);

    impl UdpPoller for NeverWritable {
        fn poll_writable(self: Pin<&mut Self>, _: &mut Context) -> Poll<io::Result<()>> {
            Poll::Pending
        }
    }

    impl AsyncUdpSocket for Full {
        fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
            Box::pin(NeverWritable(self))
        }
        fn try_send(&self, _: &Transmit) -> io::Result<()> {
            Err(io::ErrorKind::WouldBlock.into())
        }
        fn poll_recv(
            &self,
            _: &mut Context,
            _: &mut [IoSliceMut<'_>],
            _: &mut [RecvMeta],
        ) -> Poll<io::Result<usize>> {
            Poll::Pending
        }
        fn local_addr(&self) -> io::Result<SocketAddr> {
            Ok(SocketAddr::from(([127, 0, 0, 1], 1)))
        }
        fn max_transmit_segments(&self) -> usize {
            self.segments.load(Ordering::Relaxed)
        }
    }

    /// quinn's socket stops batching (one segment a transmit) when the kernel
    /// or the network card refuses a batch, and QUIC must see that at its next
    /// transmit: a batch sent after it is lost whole.
    #[test]
    fn the_batch_limit_is_the_systems_now_and_at_most_the_links() {
        let system = Full::taking(64);
        let socket = LinkSocket::new(Arc::clone(&system) as Arc<dyn AsyncUdpSocket>, 10);
        assert_eq!(socket.max_transmit_segments(), 10, "the link's own bound");
        system.segments.store(1, Ordering::Relaxed);
        assert_eq!(
            socket.max_transmit_segments(),
            1,
            "the system refused a batch"
        );
    }

    /// A sender waiting for room neither keeps the socket open nor waits for
    /// ever: the release takes the socket from it and wakes it.
    #[tokio::test]
    async fn a_release_takes_the_socket_from_a_waiting_sender_and_wakes_it() {
        let full = Full::taking(1);
        let gone = Arc::downgrade(&full);
        let socket = Arc::new(LinkSocket::new(full, 1));
        let mut poller = Arc::clone(&socket).create_io_poller();
        let waiting = tokio::spawn(async move {
            std::future::poll_fn(|cx| poller.as_mut().poll_writable(cx)).await
        });
        tokio::task::yield_now().await;
        assert!(!waiting.is_finished(), "there is no room to send");

        socket.release();
        assert!(gone.upgrade().is_none(), "the waiting sender held it");
        tokio::time::timeout(std::time::Duration::from_secs(5), waiting)
            .await
            .expect("the sender was not woken")
            .unwrap()
            .unwrap();
    }
}
