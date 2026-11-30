//! A bounded record of the events a host's control connection receives, so a wait can resume
//! from a cursor without losing events that arrived between two calls.
//!
//! Positions count every recorded event from 0 and never repeat within one rex-mcp process, so
//! they survive reconnects to Rex (whose own `seq` restarts with each connection). A cursor is
//! `<epoch>:<position>`; the epoch changes when rex-mcp restarts, which makes old cursors stale.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

use tokio::sync::{Notify, broadcast};

use crate::control::{RexControl, RexEventMessage};

/// Events kept for cursors. An older cursor reports a gap.
const CAPACITY: usize = 4096;
/// How often an idle recorder checks that its host client still exists.
const LIVENESS_CHECK: Duration = Duration::from_secs(30);

#[derive(Default)]
struct State {
    /// Position of `entries[0]`.
    first: u64,
    entries: VecDeque<RexEventMessage>,
    /// Positions before which events may have been lost: the connection dropped or the
    /// recorder fell behind.
    gaps: VecDeque<u64>,
}

impl State {
    fn next(&self) -> u64 {
        self.first + self.entries.len() as u64
    }
}

pub(crate) struct EventLog {
    epoch: String,
    state: Mutex<State>,
    changed: Notify,
}

/// What a scan of the log found.
pub(crate) struct Scan {
    /// The first matching event and its position.
    pub hit: Option<(u64, RexEventMessage)>,
    /// Where the next scan starts when nothing matched.
    pub next: u64,
    /// Events between the start and the hit (or `next`) may be missing.
    pub gap: bool,
}

impl EventLog {
    pub(crate) fn new() -> Self {
        Self {
            epoch: uuid::Uuid::new_v4().simple().to_string()[..8].to_owned(),
            state: Mutex::default(),
            changed: Notify::new(),
        }
    }

    pub(crate) fn cursor(&self, position: u64) -> String {
        format!("{}:{position}", self.epoch)
    }

    /// The position a cursor names. A cursor from another rex-mcp process, or one that isn't a
    /// cursor at all, is `None`: the caller starts from the oldest event and reports a gap.
    pub(crate) fn parse_cursor(&self, cursor: &str) -> Option<u64> {
        let (epoch, position) = cursor.split_once(':')?;
        (epoch == self.epoch).then(|| position.parse().ok())?
    }

    pub(crate) fn next(&self) -> u64 {
        self.state.lock().unwrap().next()
    }

    pub(crate) fn first(&self) -> u64 {
        self.state.lock().unwrap().first
    }

    pub(crate) fn changed(&self) -> &Notify {
        &self.changed
    }

    fn record(&self, event: RexEventMessage) {
        let mut state = self.state.lock().unwrap();
        state.entries.push_back(event);
        if state.entries.len() > CAPACITY {
            state.entries.pop_front();
            state.first += 1;
        }
        let first = state.first;
        while state.gaps.front().is_some_and(|g| *g < first) {
            state.gaps.pop_front();
        }
        drop(state);
        self.changed.notify_waiters();
    }

    fn mark_gap(&self) {
        let mut state = self.state.lock().unwrap();
        let next = state.next();
        if state.gaps.back() != Some(&next) {
            state.gaps.push_back(next);
        }
        if state.gaps.len() > CAPACITY {
            state.gaps.pop_front();
        }
    }

    /// The first event at or after `from` that `matches`.
    pub(crate) fn scan(&self, from: u64, matches: impl Fn(&RexEventMessage) -> bool) -> Scan {
        let state = self.state.lock().unwrap();
        let start = from.max(state.first);
        let dropped = from < state.first;
        let skip = (start - state.first) as usize;
        let hit = state
            .entries
            .iter()
            .enumerate()
            .skip(skip)
            .find(|(_, ev)| matches(ev))
            .map(|(i, ev)| (state.first + i as u64, ev.clone()));
        let end = hit.as_ref().map_or(state.next(), |(pos, _)| *pos);
        // A gap at `g` means events may be missing just before position `g`: a caller who has
        // seen everything before `from` missed them when `from <= g`.
        let gap = dropped || state.gaps.iter().any(|g| *g >= from && *g <= end);
        Scan {
            hit,
            next: state.next(),
            gap,
        }
    }
}

/// Starts recording `control`'s events into `log`. The task ends once the log is dropped.
/// `events` is subscribed before this returns, so nothing after the call is missed.
pub(crate) fn spawn_recorder(control: RexControl, log: &Arc<EventLog>) {
    let events = control.subscribe_events();
    let log = Arc::downgrade(log);
    tokio::spawn(record(control, log, events));
}

async fn record(
    control: RexControl,
    log: Weak<EventLog>,
    mut events: broadcast::Receiver<RexEventMessage>,
) {
    let mut backoff = Duration::from_millis(250);
    loop {
        // Watch the connection, so a reconnect (whose attachments start afresh) marks a gap.
        let disconnected = match control.connect_watch().await {
            Ok(watch) => {
                backoff = Duration::from_millis(250);
                watch.wait()
            }
            Err(_) => {
                let Some(log) = log.upgrade() else { return };
                log.mark_gap();
                drop(log);
                tokio::time::sleep(backoff).await;
                backoff = (backoff * 2).min(Duration::from_secs(30));
                continue;
            }
        };
        tokio::pin!(disconnected);
        loop {
            tokio::select! {
                received = events.recv() => {
                    let Some(log) = log.upgrade() else { return };
                    match received {
                        Ok(event) => log.record(event),
                        Err(broadcast::error::RecvError::Lagged(_)) => log.mark_gap(),
                        Err(broadcast::error::RecvError::Closed) => return,
                    }
                }
                () = &mut disconnected => {
                    let Some(log) = log.upgrade() else { return };
                    log.mark_gap();
                    break;
                }
                () = tokio::time::sleep(LIVENESS_CHECK) => {
                    if log.strong_count() == 0 {
                        return;
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn event(seq: u64) -> RexEventMessage {
        RexEventMessage {
            seq,
            payload: json!({ "n": seq }),
        }
    }

    #[test]
    fn scans_from_a_position_and_reports_gaps() {
        let log = EventLog::new();
        for n in 0..3 {
            log.record(event(n));
        }
        let scan = log.scan(1, |ev| ev.seq == 2);
        assert_eq!(scan.hit.unwrap().0, 2);
        assert!(!scan.gap);

        log.mark_gap();
        log.record(event(10));
        let scan = log.scan(3, |_| true);
        assert_eq!(scan.hit.map(|h| h.0), Some(3));
        assert!(scan.gap, "the gap at 3 lies between the cursor and the hit");
        assert!(
            !log.scan(4, |_| true).gap,
            "a cursor after the gap saw everything"
        );

        let none = log.scan(0, |ev| ev.seq == 99);
        assert!(none.hit.is_none());
        assert_eq!(none.next, 4);
    }

    #[test]
    fn dropped_events_are_a_gap() {
        let log = EventLog::new();
        for n in 0..(CAPACITY as u64 + 5) {
            log.record(event(n));
        }
        assert_eq!(log.first(), 5);
        let scan = log.scan(0, |_| true);
        assert_eq!(scan.hit.unwrap().0, 5);
        assert!(scan.gap);
    }

    #[test]
    fn cursors_belong_to_their_process() {
        let log = EventLog::new();
        assert_eq!(log.parse_cursor(&log.cursor(42)), Some(42));
        assert_eq!(EventLog::new().parse_cursor(&log.cursor(42)), None);
        assert_eq!(log.parse_cursor("garbage"), None);
    }
}
