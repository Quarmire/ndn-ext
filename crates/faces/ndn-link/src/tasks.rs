//! Every task the links run: tracked by the holder's tracker and by the
//! links' own, ended at the links' cancel token, and marked as theirs. A
//! holder that cancelled and waited for its tracker knows no task of the
//! links still runs.

use std::sync::atomic::{AtomicU64, Ordering};

use tokio::runtime::Handle;
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;

tokio::task_local! {
    /// The [`Tasks::id`] of the links whose task this is.
    static LINKS_TASK: u64;
}

/// Where the links spawn: the runtime they were started on, the two trackers,
/// the token every task ends at and the mark each task carries.
#[derive(Clone)]
pub(crate) struct Tasks {
    own: TaskTracker,
    holder: TaskTracker,
    runtime: Handle,
    cancel: CancellationToken,
    /// Which links these are: what their tasks are marked with.
    id: u64,
}

impl Tasks {
    /// Tasks on the current runtime, tracked by `holder` and a tracker of
    /// their own, ended at `cancel`.
    pub(crate) fn new(cancel: CancellationToken, holder: &TaskTracker) -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        Self {
            own: TaskTracker::new(),
            holder: holder.clone(),
            runtime: Handle::current(),
            cancel,
            id: NEXT.fetch_add(1, Ordering::Relaxed),
        }
    }

    /// Whether the caller runs in a task of these links.
    pub(crate) fn in_own_task(&self) -> bool {
        LINKS_TASK.try_with(|id| *id == self.id).unwrap_or(false)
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
    /// both trackers and marked as a task of these links. Every other task
    /// goes through [`spawn`](Self::spawn).
    pub(crate) fn spawn_ending_itself<F>(&self, fut: F)
    where
        F: Future<Output = ()> + Send + 'static,
    {
        let fut = LINKS_TASK.scope(self.id, fut);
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
        let fut = LINKS_TASK.scope(self.id, fut);
        self.holder.track_future(self.own.track_future(async move {
            tokio::select! {
                biased;
                () = cancel.cancelled() => None,
                out = fut => Some(out),
            }
        }))
    }

    /// Cancel and wait until no task of these links runs. The caller is no
    /// task of the links ([`in_own_task`](Self::in_own_task)): it would wait
    /// for itself.
    pub(crate) async fn stop(&self) {
        self.cancel.cancel();
        self.own.close();
        self.own.wait().await;
    }
}
