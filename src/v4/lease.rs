//! Optional lease heartbeats use a separate session for the same client ID.
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

pub(crate) fn finish_cleanup(
    outcome: crate::Result<()>,
    context: &'static str,
    cleanup: crate::Result<()>,
) -> crate::Result<()> {
    match outcome {
        Ok(()) => cleanup,
        Err(error) => Err(super::client::cleanup_error(error, context, cleanup)),
    }
}

#[derive(Debug, Default)]
pub(crate) struct LeaseHealth(AtomicBool);

impl LeaseHealth {
    pub(crate) fn fail(&self) {
        self.0.store(true, Ordering::Release);
    }
    pub(crate) fn failed(&self) -> bool {
        self.0.load(Ordering::Acquire)
    }
}

#[cfg(feature = "blocking")]
#[derive(Debug)]
pub(crate) struct BlockingLease {
    health: Arc<LeaseHealth>,
    stop: Arc<(std::sync::Mutex<bool>, std::sync::Condvar)>,
    thread: Option<std::thread::JoinHandle<crate::Result<()>>>,
    session_id: super::proto::SessionId,
}

#[cfg(feature = "blocking")]
impl BlockingLease {
    pub(crate) fn start<T: Send + 'static>(
        interval: std::time::Duration,
        session_id: super::proto::SessionId,
        mut connection: T,
        mut renew: impl FnMut(&mut T) -> bool + Send + 'static,
        shutdown: impl FnOnce(&mut T) -> crate::Result<()> + Send + 'static,
    ) -> crate::Result<Self> {
        let health = Arc::new(LeaseHealth::default());
        let stop = Arc::new((std::sync::Mutex::new(false), std::sync::Condvar::new()));
        let worker_health = health.clone();
        let worker_stop = stop.clone();
        let thread = std::thread::Builder::new()
            .name("nfs-lease".into())
            .spawn(move || {
                loop {
                    let (mutex, changed) = &*worker_stop;
                    let stopped = mutex.lock().unwrap();
                    let (stopped, _) = changed
                        .wait_timeout_while(stopped, interval, |value| !*value)
                        .unwrap();
                    if *stopped {
                        break;
                    }
                    drop(stopped);
                    if !renew(&mut connection) {
                        worker_health.fail();
                        break;
                    }
                }
                shutdown(&mut connection)
            })?;
        Ok(Self {
            health,
            stop,
            thread: Some(thread),
            session_id,
        })
    }

    pub(crate) fn failed(&self) -> bool {
        self.health.failed()
            || self
                .thread
                .as_ref()
                .is_some_and(|thread| thread.is_finished())
    }

    pub(crate) fn stop(mut self) -> (super::proto::SessionId, crate::Result<()>) {
        *self.stop.0.lock().unwrap() = true;
        self.stop.1.notify_all();
        let result = self.thread.take().map_or(Ok(()), |thread| {
            thread
                .join()
                .unwrap_or_else(|_| Err(crate::Error::Protocol("lease worker panicked".into())))
        });
        (self.session_id, result)
    }
}

#[cfg(feature = "blocking")]
impl Drop for BlockingLease {
    fn drop(&mut self) {
        *self.stop.0.lock().unwrap() = true;
        self.stop.1.notify_all();
    }
}

#[cfg(feature = "tokio")]
#[derive(Debug)]
pub(crate) struct TokioLease {
    pub(crate) health: Arc<LeaseHealth>,
    pub(crate) task: ::tokio::task::JoinHandle<crate::Result<()>>,
    pub(crate) stop: Option<::tokio::sync::oneshot::Sender<()>>,
    pub(crate) session_id: super::proto::SessionId,
}

#[cfg(feature = "tokio")]
impl TokioLease {
    pub(crate) fn failed(&self) -> bool {
        self.health.failed() || self.task.is_finished()
    }

    pub(crate) async fn stop(mut self) -> (super::proto::SessionId, crate::Result<()>) {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
        let result = (&mut self.task).await.unwrap_or_else(|error| {
            Err(crate::Error::Protocol(format!(
                "lease worker failed: {error}"
            )))
        });
        (self.session_id, result)
    }
}

#[cfg(feature = "tokio")]
impl Drop for TokioLease {
    fn drop(&mut self) {
        // Let the worker finish its bounded RPC and destroy its GSS context.
        // Aborting the task would discard that independent server-side context.
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
    }
}
