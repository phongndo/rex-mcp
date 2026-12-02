//! One shared terminal data connection per block, fanned out to every waiter.
//!
//! Rex allows a client a single data connection per block ("client already holds a data
//! connection for this block"), so concurrent waits on one terminal must share it.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Weak};
use std::time::Duration;

use tokio::sync::{Mutex, broadcast, mpsc};
use tokio::task::AbortHandle;

use crate::RexError;
use crate::data::TerminalActivity;

const FANOUT_CAPACITY: usize = 512;
/// How long a stream stays open after its last waiter leaves, so back-to-back waits (a follow
/// loop) reuse one connection instead of reopening it.
const LINGER: Duration = Duration::from_secs(3);
/// Rex releases a closed data connection asynchronously; reopening too soon is rejected with
/// "client already holds a data connection for this block" (REJECT 0x02).
const REOPEN_ATTEMPTS: u32 = 30;
const REOPEN_BACKOFF: Duration = Duration::from_millis(100);
const REJECT_ALREADY_CONNECTED: u8 = 0x02;

#[derive(Clone, Debug)]
enum Item {
    Activity(TerminalActivity),
    Failed(String),
    End,
}

struct Shared {
    tx: broadcast::Sender<Item>,
    alive: Arc<AtomicBool>,
    pump: AbortHandle,
}

impl Drop for Shared {
    fn drop(&mut self) {
        // The last waiter is gone: close the data connection.
        self.pump.abort();
    }
}

/// A subscription to a block's shared activity stream. The first item is always `Ready`.
pub(crate) struct ActivityRx {
    _shared: Arc<Shared>,
    rx: broadcast::Receiver<Item>,
    phase: RxPhase,
}

/// Where a subscription is in its stream.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RxPhase {
    /// Its own `Ready` is still to be handed out.
    Ready,
    /// Passing on the shared stream's items.
    Live,
    /// The stream ended, or failed: nothing more comes.
    Ended,
}

impl Drop for ActivityRx {
    fn drop(&mut self) {
        if self.phase == RxPhase::Ended || !self._shared.alive.load(Ordering::Acquire) {
            return;
        }
        if let Ok(runtime) = tokio::runtime::Handle::try_current() {
            let shared = self._shared.clone();
            runtime.spawn(async move {
                tokio::time::sleep(LINGER).await;
                drop(shared);
            });
        }
    }
}

impl ActivityRx {
    fn map(&mut self, item: Item) -> Option<Result<TerminalActivity, RexError>> {
        match item {
            Item::Activity(TerminalActivity::Ready) => {
                Some(Ok(TerminalActivity::Output { bytes: 0 }))
            }
            Item::Activity(activity) => Some(Ok(activity)),
            Item::Failed(message) => {
                self.phase = RxPhase::Ended;
                Some(Err(RexError::ConnectionLost(message)))
            }
            Item::End => {
                self.phase = RxPhase::Ended;
                None
            }
        }
    }

    /// Next activity, or `None` once the stream ended.
    pub(crate) async fn recv(&mut self) -> Option<Result<TerminalActivity, RexError>> {
        match self.phase {
            RxPhase::Ready => {
                self.phase = RxPhase::Live;
                return Some(Ok(TerminalActivity::Ready));
            }
            RxPhase::Ended => return None,
            RxPhase::Live => {}
        }
        match self.rx.recv().await {
            Ok(item) => self.map(item),
            // Missed items only mean "output happened"; the caller rereads the terminal anyway.
            Err(broadcast::error::RecvError::Lagged(_)) => {
                Some(Ok(TerminalActivity::Output { bytes: 0 }))
            }
            Err(broadcast::error::RecvError::Closed) => {
                self.phase = RxPhase::Ended;
                None
            }
        }
    }

    /// Non-blocking variant of [`Self::recv`]; `Err(())` means nothing is queued right now.
    #[allow(clippy::result_unit_err)]
    pub(crate) fn try_recv(&mut self) -> Result<Result<TerminalActivity, RexError>, ()> {
        match self.phase {
            RxPhase::Ready => {
                self.phase = RxPhase::Live;
                return Ok(Ok(TerminalActivity::Ready));
            }
            RxPhase::Ended => return Err(()),
            RxPhase::Live => {}
        }
        match self.rx.try_recv() {
            Ok(item) => self.map(item).ok_or(()),
            Err(broadcast::error::TryRecvError::Lagged(_)) => {
                Ok(Ok(TerminalActivity::Output { bytes: 0 }))
            }
            Err(_) => Err(()),
        }
    }
}

/// Registry of live per-block activity streams.
type BlockKey = (String, String);

#[derive(Clone, Default)]
pub(crate) struct ActivityHub {
    streams: Arc<Mutex<HashMap<BlockKey, Weak<Shared>>>>,
}

impl ActivityHub {
    /// Subscribes to `(session, block)`, opening the data connection with `open` when no live
    /// stream exists. The registry lock is held while opening so two waiters never race to open.
    pub(crate) async fn subscribe<F, Fut>(
        &self,
        session_id: &str,
        block_id: &str,
        mut open: F,
    ) -> Result<ActivityRx, RexError>
    where
        F: FnMut() -> Fut,
        Fut: std::future::Future<
                Output = Result<mpsc::Receiver<Result<TerminalActivity, RexError>>, RexError>,
            >,
    {
        let key = (session_id.to_owned(), block_id.to_owned());
        let mut streams = self.streams.lock().await;
        streams.retain(|_, weak| weak.strong_count() > 0);
        if let Some(shared) = streams.get(&key).and_then(Weak::upgrade)
            && shared.alive.load(Ordering::Acquire)
        {
            let rx = shared.tx.subscribe();
            return Ok(ActivityRx {
                _shared: shared,
                rx,
                phase: RxPhase::Ready,
            });
        }
        let mut source = None;
        for attempt in 0..REOPEN_ATTEMPTS {
            match open().await {
                Ok(rx) => {
                    source = Some(rx);
                    break;
                }
                Err(RexError::DataRejected { reason, .. })
                    if reason == REJECT_ALREADY_CONNECTED && attempt + 1 < REOPEN_ATTEMPTS =>
                {
                    tokio::time::sleep(REOPEN_BACKOFF).await;
                }
                Err(e) => return Err(e),
            }
        }
        let mut source = source.expect("loop returns or opens");
        let (tx, rx) = broadcast::channel(FANOUT_CAPACITY);
        let alive = Arc::new(AtomicBool::new(true));
        let pump = {
            let tx = tx.clone();
            let alive = alive.clone();
            tokio::spawn(async move {
                while let Some(item) = source.recv().await {
                    let item = match item {
                        // Each subscriber synthesizes its own Ready.
                        Ok(TerminalActivity::Ready) => continue,
                        Ok(activity) => Item::Activity(activity),
                        Err(e) => Item::Failed(e.to_string()),
                    };
                    let closed = matches!(
                        item,
                        Item::Failed(_) | Item::Activity(TerminalActivity::Closed)
                    );
                    let _ = tx.send(item);
                    if closed {
                        break;
                    }
                }
                alive.store(false, Ordering::Release);
                let _ = tx.send(Item::End);
            })
            .abort_handle()
        };
        let shared = Arc::new(Shared { tx, alive, pump });
        streams.insert(key, Arc::downgrade(&shared));
        Ok(ActivityRx {
            _shared: shared,
            rx,
            phase: RxPhase::Ready,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;

    #[tokio::test]
    async fn concurrent_waiters_share_one_connection_and_all_see_output() {
        let hub = ActivityHub::default();
        let opens = Arc::new(AtomicUsize::new(0));
        let (feed_tx, feed_rx) = mpsc::channel(16);
        let mut feed_rx = Some(feed_rx);
        let opens_a = opens.clone();
        let mut first = hub
            .subscribe("s", "b", || {
                opens_a.fetch_add(1, Ordering::SeqCst);
                let rx = feed_rx.take().unwrap();
                async move { Ok(rx) }
            })
            .await
            .unwrap();
        let mut second = hub
            .subscribe("s", "b", || async { panic!("must reuse the live stream") })
            .await
            .unwrap();
        assert_eq!(opens.load(Ordering::SeqCst), 1);
        assert_eq!(
            first.recv().await.unwrap().unwrap(),
            TerminalActivity::Ready
        );
        assert_eq!(
            second.recv().await.unwrap().unwrap(),
            TerminalActivity::Ready
        );
        feed_tx.send(Ok(TerminalActivity::Ready)).await.unwrap();
        feed_tx
            .send(Ok(TerminalActivity::Output { bytes: 3 }))
            .await
            .unwrap();
        feed_tx
            .send(Ok(TerminalActivity::Exited { exit_code: 2 }))
            .await
            .unwrap();
        for rx in [&mut first, &mut second] {
            assert_eq!(
                rx.recv().await.unwrap().unwrap(),
                TerminalActivity::Output { bytes: 3 }
            );
            assert_eq!(
                rx.recv().await.unwrap().unwrap(),
                TerminalActivity::Exited { exit_code: 2 }
            );
        }
        drop(feed_tx);
        assert!(first.recv().await.is_none());
        assert!(second.recv().await.is_none());
        // A dead stream is replaced on the next subscription.
        let (_again_tx, again_rx) = mpsc::channel(1);
        let mut again_rx = Some(again_rx);
        let mut third = hub
            .subscribe("s", "b", || {
                let rx = again_rx.take().unwrap();
                async move { Ok(rx) }
            })
            .await
            .unwrap();
        assert_eq!(
            third.recv().await.unwrap().unwrap(),
            TerminalActivity::Ready
        );
    }
}
