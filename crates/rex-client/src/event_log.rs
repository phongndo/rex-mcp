//! A bounded record of the events a host's control connection receives, so a wait can resume
//! from a cursor without losing events that arrived between two calls.
//!
//! Positions count every entry from 0 and never repeat within one rex-mcp process, so they
//! survive reconnects to Rex (whose own `seq` restarts with each connection). Besides events,
//! the log holds gap entries where events may have been lost: a connection ended (recorded in
//! order, after its last event) or the recorder fell behind. A cursor is `<epoch>:<position>`;
//! the epoch changes when rex-mcp restarts, which makes old cursors stale.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

use tokio::sync::{Notify, broadcast};

use crate::control::{RexControl, RexEventMessage};

/// Entries kept for cursors. An older cursor reports a gap.
const CAPACITY: usize = 4096;
/// Bytes of event payload kept, so large events can't hold much memory per host.
const MAX_BYTES: usize = 16 * 1024 * 1024;
/// How often an idle recorder checks that its host client still exists.
const LIVENESS_CHECK: Duration = Duration::from_secs(30);

struct Entry {
    /// `None` marks a gap: events may have been lost here.
    event: Option<RexEventMessage>,
    /// When rex-mcp received it, in the control connection's numbering.
    received: u64,
    bytes: usize,
}

#[derive(Default)]
struct State {
    /// Position of `entries[0]`.
    first: u64,
    entries: VecDeque<Entry>,
    bytes: usize,
    /// The `received` number after the last recorded one.
    received_next: u64,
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
    /// cursor at all, is `None`: the caller starts from the oldest entry and reports a gap.
    pub(crate) fn parse_cursor(&self, cursor: &str) -> Option<u64> {
        let (epoch, position) = cursor.split_once(':')?;
        (epoch == self.epoch).then(|| position.parse().ok())?
    }

    pub(crate) fn first(&self) -> u64 {
        self.state.lock().unwrap().first
    }

    /// The position of the first entry received at or after `received`, so a wait that starts
    /// now skips everything that arrived before it, even what the recorder hasn't stored yet.
    pub(crate) fn position_of(&self, received: u64) -> u64 {
        let state = self.state.lock().unwrap();
        let before = state.entries.partition_point(|e| e.received < received);
        state.first + before as u64
    }

    pub(crate) fn changed(&self) -> &Notify {
        &self.changed
    }

    fn push(&self, entry: Entry) {
        let mut state = self.state.lock().unwrap();
        state.received_next = state.received_next.max(entry.received + 1);
        state.bytes += entry.bytes;
        state.entries.push_back(entry);
        while state.entries.len() > CAPACITY || state.bytes > MAX_BYTES {
            let Some(old) = state.entries.pop_front() else {
                break;
            };
            state.bytes -= old.bytes;
            state.first += 1;
        }
        drop(state);
        self.changed.notify_waiters();
    }

    fn record(&self, event: RexEventMessage) {
        let received = event.received;
        if event.connection_ended {
            self.push(Entry {
                event: None,
                received,
                bytes: 0,
            });
            return;
        }
        let bytes = serde_json::to_vec(&event.payload).map_or(0, |b| b.len());
        self.push(Entry {
            event: Some(event),
            received,
            bytes,
        });
    }

    /// The recorder fell behind and lost events, at the earliest after the last one it kept.
    fn mark_lost(&self) {
        let received = self.state.lock().unwrap().received_next;
        self.push(Entry {
            event: None,
            received,
            bytes: 0,
        });
    }

    /// The first event at or after `from` that `matches`. Gap entries passed on the way, or
    /// entries already evicted, set `gap`.
    pub(crate) fn scan(&self, from: u64, matches: impl Fn(&RexEventMessage) -> bool) -> Scan {
        let state = self.state.lock().unwrap();
        let mut gap = from < state.first;
        let skip = from.saturating_sub(state.first) as usize;
        for (i, entry) in state.entries.iter().enumerate().skip(skip) {
            match &entry.event {
                None => gap = true,
                Some(event) if matches(event) => {
                    return Scan {
                        hit: Some((state.first + i as u64, event.clone())),
                        next: state.next(),
                        gap,
                    };
                }
                Some(_) => {}
            }
        }
        Scan {
            hit: None,
            next: state.next().max(from),
            gap,
        }
    }
}

/// Starts recording `control`'s events into `log`. The task ends once the log is dropped.
/// `events` is subscribed before this returns, so nothing after the call is missed.
pub(crate) fn spawn_recorder(control: &RexControl, log: &Arc<EventLog>) {
    let events = control.subscribe_events();
    let log = Arc::downgrade(log);
    tokio::spawn(record(log, events));
}

/// The recorder never dials Rex: the event channel outlives connections, and each connection
/// marks its own end in order, so it only has to copy what arrives.
async fn record(log: Weak<EventLog>, mut events: broadcast::Receiver<RexEventMessage>) {
    loop {
        tokio::select! {
            received = events.recv() => {
                let Some(log) = log.upgrade() else { return };
                match received {
                    Ok(event) => log.record(event),
                    Err(broadcast::error::RecvError::Lagged(_)) => log.mark_lost(),
                    Err(broadcast::error::RecvError::Closed) => return,
                }
            }
            () = tokio::time::sleep(LIVENESS_CHECK) => {
                if log.strong_count() == 0 {
                    return;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn event(received: u64) -> RexEventMessage {
        RexEventMessage {
            seq: received,
            payload: json!({ "n": received }),
            received,
            connection_ended: false,
        }
    }

    fn ended(received: u64) -> RexEventMessage {
        RexEventMessage {
            received,
            connection_ended: true,
            ..RexEventMessage::default()
        }
    }

    #[test]
    fn scans_from_a_position_and_reports_each_gap_once() {
        let log = EventLog::new();
        for n in 0..3 {
            log.record(event(n));
        }
        let scan = log.scan(1, |ev| ev.seq == 2);
        assert_eq!(scan.hit.unwrap().0, 2);
        assert!(!scan.gap);

        // The connection ends at position 3, and nothing follows yet.
        log.record(ended(3));
        let timed_out = log.scan(3, |_| true);
        assert!(timed_out.hit.is_none());
        assert!(timed_out.gap, "the end of the connection is a gap");
        assert_eq!(timed_out.next, 4, "the cursor moves past the gap");
        assert!(!log.scan(timed_out.next, |_| true).gap, "reported once");

        log.record(event(4));
        let scan = log.scan(3, |_| true);
        assert_eq!(scan.hit.map(|h| h.0), Some(4));
        assert!(
            scan.gap,
            "a cursor before the gap learns of it with the next event"
        );
    }

    #[test]
    fn a_wait_from_now_skips_what_was_received_before_it() {
        let log = EventLog::new();
        log.record(event(0));
        log.record(ended(1));
        log.record(event(2));
        // A wait that started when the next received number was 2 begins at position 2.
        let from = log.position_of(2);
        assert_eq!(from, 2);
        let scan = log.scan(from, |_| true);
        assert_eq!(scan.hit.unwrap().1.received, 2);
        assert!(!scan.gap, "the earlier gap predates the wait");
        // Received but not yet recorded: the wait starts at the end and finds it later.
        assert_eq!(log.position_of(9), 3);
    }

    #[test]
    fn evicted_and_lost_events_are_gaps() {
        let log = EventLog::new();
        for n in 0..(CAPACITY as u64 + 5) {
            log.record(event(n));
        }
        assert_eq!(log.first(), 5);
        let scan = log.scan(0, |_| true);
        assert_eq!(scan.hit.unwrap().0, 5);
        assert!(scan.gap);

        let from = log.scan(0, |_| false).next;
        log.mark_lost();
        log.record(event(CAPACITY as u64 + 9));
        assert!(log.scan(from, |_| true).gap);
    }

    #[test]
    fn large_events_are_evicted_by_size() {
        let log = EventLog::new();
        let big = "x".repeat(MAX_BYTES / 3);
        for n in 0..4 {
            log.record(RexEventMessage {
                payload: json!(big),
                received: n,
                ..RexEventMessage::default()
            });
        }
        assert!(
            log.first() >= 2,
            "only what fits in the byte budget is kept"
        );
    }

    #[test]
    fn cursors_belong_to_their_process() {
        let log = EventLog::new();
        assert_eq!(log.parse_cursor(&log.cursor(42)), Some(42));
        assert_eq!(EventLog::new().parse_cursor(&log.cursor(42)), None);
        assert_eq!(log.parse_cursor("garbage"), None);
    }
}
