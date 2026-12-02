//! Every task the links run: tracked by the holder's tracker and by the
//! links' own, and ended at the links' cancel token. A holder that cancelled
//! and waited for its tracker knows no task of the links still runs.

use tokio::runtime::Handle;
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;

/// Where the links spawn: the runtime they were started on, the two trackers
/// and the token every task ends at.
#[derive(Clone)]
pub(crate) struct Tasks {
    own: TaskTracker,
    holder: TaskTracker,
    runtime: Handle,
    cancel: CancellationToken,
}

impl Tasks {
    /// Tasks on the current runtime, tracked by `holder` and a tracker of
    /// their own, ended at `cancel`.
    pub(crate) fn new(cancel: CancellationToken, holder: &TaskTracker) -> Self {
        Self {
            own: TaskTracker::new(),
            holder: holder.clone(),
            runtime: Handle::current(),
            cancel,
        }
    }

    /// The same trackers, ended at a child of this token too.
    pub(crate) fn child(&self) -> Self {
        Self {
            cancel: self.cancel.child_token(),
            ..self.clone()
        }
    }

    pub(crate) fn cancel_token(&self) -> &CancellationToken {
        &self.cancel
    }

    /// Run `fut` on the links' runtime, from any thread: tracked by both
    /// trackers, dropped at the token if it has not ended by then.
    pub(crate) fn spawn<F>(&self, fut: F)
    where
        F: Future<Output = ()> + Send + 'static,
    {
        let cancel = self.cancel.clone();
        self.spawn_ending_itself(async move {
            tokio::select! {
                biased;
                () = cancel.cancelled() => {}
                () = fut => {}
            }
        });
    }

    /// Run `fut`, which watches the token itself and ends at it after a last
    /// bounded step (the memory's writer writes what is pending), tracked by
    /// both trackers. Every other task goes through [`spawn`](Self::spawn).
    pub(crate) fn spawn_ending_itself<F>(&self, fut: F)
    where
        F: Future<Output = ()> + Send + 'static,
    {
        drop(
            self.runtime
                .spawn(self.holder.track_future(self.own.track_future(fut))),
        );
    }

    /// `fut` tracked by both trackers and ended at the token (`None`), for a
    /// task spawned into a `JoinSet` (whose owner may be no task of the
    /// links: a host awaiting a dial).
    pub(crate) fn track<F: Future>(
        &self,
        fut: F,
    ) -> impl Future<Output = Option<F::Output>> + use<F> {
        let cancel = self.cancel.clone();
        self.holder.track_future(self.own.track_future(async move {
            tokio::select! {
                biased;
                () = cancel.cancelled() => None,
                out = fut => Some(out),
            }
        }))
    }

    /// Cancel and wait until no task of these links runs. Never called from
    /// a task of the links: it would wait for itself.
    pub(crate) async fn stop(&self) {
        self.cancel.cancel();
        self.own.close();
        self.own.wait().await;
    }
}
