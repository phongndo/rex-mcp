//! Incremental terminal reads: return only the complete lines printed since a cursor.
//!
//! The cursor is self-contained (no server-side registry): it records the byte offset where the
//! next unread line starts and fingerprints of the last few lines read, so a later snapshot can be
//! aligned by offset (verified against the fingerprints) or by relocating the fingerprints when
//! the terminal scrolled or reflowed. The final line of a live terminal is reported separately as
//! `partial` because the program may still be writing it (a prompt, a progress bar).

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::{Deserialize, Serialize};

use crate::RexError;
use crate::text::{RexTerminalText, TerminalLine};

const ANCHORS: usize = 4;

/// Where a follow read resumes. Opaque to callers; encode with [`FollowCursor::encode`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FollowCursor {
    /// Byte offset at which the first unread line starts.
    #[serde(rename = "e")]
    pub end: usize,
    /// FNV-1a fingerprints of the last (up to four) lines already read, oldest first.
    #[serde(rename = "a")]
    pub anchors: Vec<u64>,
}

#[derive(Serialize, Deserialize)]
struct Envelope {
    v: u8,
    s: String,
    b: String,
    #[serde(flatten)]
    cursor: FollowCursor,
}

impl FollowCursor {
    pub fn encode(&self, session_id: &str, block_id: &str) -> String {
        let envelope = Envelope {
            v: 1,
            s: session_id.to_owned(),
            b: block_id.to_owned(),
            cursor: self.clone(),
        };
        URL_SAFE_NO_PAD.encode(serde_json::to_vec(&envelope).expect("cursor serializes"))
    }

    pub fn decode(raw: &str, session_id: &str, block_id: &str) -> Result<Self, RexError> {
        let invalid = || RexError::InvalidInput("invalid follow cursor".into());
        let bytes = URL_SAFE_NO_PAD.decode(raw).map_err(|_| invalid())?;
        let envelope: Envelope = serde_json::from_slice(&bytes).map_err(|_| invalid())?;
        if envelope.v != 1 || envelope.cursor.anchors.len() > ANCHORS {
            return Err(invalid());
        }
        if envelope.s != session_id || envelope.b != block_id {
            return Err(RexError::InvalidInput(format!(
                "follow cursor belongs to block {}",
                envelope.b
            )));
        }
        Ok(envelope.cursor)
    }
}

/// How the cursor was located in the new snapshot.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum FollowAlignment {
    /// No cursor was given: the newest lines are returned as a starting point.
    Start,
    /// The cursor's byte offset matched and its fingerprints agreed.
    Offset,
    /// The fingerprints were found at a different position (scrolling or reflow).
    Anchor,
    /// The cursor's position is gone (cleared, reset, or scrolled out of the read window).
    /// Every line in the window is returned; callers should treat this as a reset.
    Unaligned,
}

/// One follow step over a snapshot.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FollowStep {
    pub lines: Vec<String>,
    /// The final, possibly unfinished line of a live terminal.
    pub partial: Option<String>,
    pub alignment: FollowAlignment,
    /// New lines dropped because more than `max_lines` arrived.
    pub skipped: usize,
    pub next: FollowCursor,
}

/// Stable 64-bit FNV-1a fingerprint of a line's text.
pub fn fingerprint(text: &str) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in text.as_bytes() {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    hash
}

fn anchors_end_at(lines: &[TerminalLine], index: usize, anchors: &[u64]) -> bool {
    // True when the `anchors.len()` lines just before `index` match the fingerprints.
    index >= anchors.len()
        && lines[index - anchors.len()..index]
            .iter()
            .zip(anchors)
            .all(|(line, anchor)| fingerprint(&line.text) == *anchor)
}

/// Finds where reading resumes when the offset can't be trusted (the terminal was reset, its
/// scrollback trimmed, or its text rewritten in place) by locating the latest occurrence of the
/// anchors. When the window lost its oldest lines, a shorter suffix of the anchors (at least two
/// lines, or the only one) is accepted. Of several copies the latest wins: an older one would
/// return lines already read.
fn relocate(lines: &[TerminalLine], anchors: &[u64]) -> Option<usize> {
    let shortest = anchors.len().clamp(1, 2);
    (shortest..=anchors.len()).rev().find_map(|k| {
        let suffix = &anchors[anchors.len() - k..];
        (k..=lines.len())
            .rev()
            .find(|&i| anchors_end_at(lines, i, suffix))
    })
}

/// Computes what is new in `text` since `cursor`.
///
/// `finished` means the terminal's program exited, so its last line is complete too.
pub fn follow_step(
    text: &RexTerminalText,
    cursor: Option<&FollowCursor>,
    finished: bool,
    max_lines: usize,
) -> FollowStep {
    let (complete, partial) = match text.lines.split_last() {
        Some((last, rest)) if !finished => (rest, Some(last)),
        _ => (&text.lines[..], None),
    };
    // Byte offset where the line after `complete[i]` starts.
    let next_start = |i: usize| -> usize {
        complete
            .get(i + 1)
            .or(partial)
            .map(|l| l.start_byte)
            .unwrap_or(text.total_bytes)
    };

    let (start, alignment) = match cursor {
        None => (
            complete.len().saturating_sub(max_lines),
            FollowAlignment::Start,
        ),
        Some(cursor) => {
            let by_offset = complete
                .iter()
                .position(|l| l.start_byte >= cursor.end)
                .unwrap_or(complete.len());
            let offset_ok = text.total_bytes >= cursor.end
                && complete
                    .first()
                    .is_none_or(|first| first.start_byte <= cursor.end)
                && (cursor.anchors.is_empty()
                    || anchors_end_at(complete, by_offset, &cursor.anchors));
            // The text only grows, or loses its oldest lines when scrollback is trimmed, unless
            // the terminal was reset. So while it hasn't shrunk below the cursor, a window that
            // starts after the cursor holds only lines printed since: some were missed, but
            // looking for the anchors would only find a later copy, such as the next prompt.
            let scrolled_out = text.total_bytes >= cursor.end
                && complete
                    .first()
                    .is_some_and(|first| first.start_byte > cursor.end);
            if offset_ok {
                (by_offset, FollowAlignment::Offset)
            } else if scrolled_out {
                (0, FollowAlignment::Unaligned)
            } else if let Some(found) = relocate(complete, &cursor.anchors) {
                (found, FollowAlignment::Anchor)
            } else {
                (0, FollowAlignment::Unaligned)
            }
        }
    };

    let fresh = &complete[start..];
    let skipped = fresh.len().saturating_sub(max_lines);
    let returned = &fresh[skipped..];
    let next = if fresh.is_empty() {
        match (cursor, alignment) {
            // Nothing new: keep the old position so a later line is not missed.
            (Some(c), FollowAlignment::Offset | FollowAlignment::Anchor) => c.clone(),
            _ => FollowCursor {
                end: partial.map(|l| l.start_byte).unwrap_or(text.total_bytes),
                anchors: complete[complete.len().saturating_sub(ANCHORS)..]
                    .iter()
                    .map(|l| fingerprint(&l.text))
                    .collect(),
            },
        }
    } else {
        let last = start + fresh.len() - 1;
        FollowCursor {
            end: next_start(last),
            anchors: complete[(last + 1).saturating_sub(ANCHORS)..=last]
                .iter()
                .map(|l| fingerprint(&l.text))
                .collect(),
        }
    };
    FollowStep {
        lines: returned.iter().map(|l| l.text.clone()).collect(),
        partial: partial.map(|l| l.text.clone()),
        alignment,
        skipped,
        next,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn snap(content: &str) -> RexTerminalText {
        RexTerminalText::from_tail(content, content.len(), false)
    }

    #[test]
    fn returns_only_completed_lines_and_holds_back_the_growing_last_line() {
        let first = follow_step(&snap("$ make\ncompiling a"), None, false, 100);
        assert_eq!(first.lines, ["$ make"]);
        assert_eq!(first.partial.as_deref(), Some("compiling a"));
        // The partial line grows and then completes.
        let grown = follow_step(
            &snap("$ make\ncompiling a.c"),
            Some(&first.next),
            false,
            100,
        );
        assert!(grown.lines.is_empty());
        assert_eq!(grown.alignment, FollowAlignment::Offset);
        assert_eq!(grown.next, first.next);
        let done = follow_step(
            &snap("$ make\ncompiling a.c\nlinking\n$ "),
            Some(&grown.next),
            false,
            100,
        );
        assert_eq!(done.lines, ["compiling a.c", "linking"]);
        assert_eq!(done.partial.as_deref(), Some("$ "));
        let quiet = follow_step(
            &snap("$ make\ncompiling a.c\nlinking\n$ "),
            Some(&done.next),
            false,
            100,
        );
        assert!(quiet.lines.is_empty());
    }

    #[test]
    fn repeated_identical_lines_are_not_mistaken_for_old_output() {
        let a = follow_step(&snap("ok\nok\n> "), None, false, 100);
        let b = follow_step(&snap("ok\nok\nok\nok\n> "), Some(&a.next), false, 100);
        assert_eq!(b.alignment, FollowAlignment::Offset);
        assert_eq!(b.lines, ["ok", "ok"]);
    }

    #[test]
    fn a_cleared_terminal_is_reported_as_unaligned() {
        let a = follow_step(&snap("one\ntwo\nthree\n$ "), None, false, 100);
        let cleared = follow_step(&snap("fresh\n$ "), Some(&a.next), false, 100);
        assert_eq!(cleared.alignment, FollowAlignment::Unaligned);
        assert_eq!(cleared.lines, ["fresh"]);
    }

    #[test]
    fn scrolled_windows_realign_by_fingerprint_and_cap_lines() {
        let first = "l1\nl2\nl3\nl4\n$ ";
        let a = follow_step(
            &RexTerminalText::from_tail(first, 2000, true),
            None,
            false,
            100,
        );
        // Scrollback was trimmed, so offsets moved down, but the anchors are still visible.
        let later = "l3\nl4\nn1\nn2\nn3\n$ ";
        let text = RexTerminalText::from_tail(later, 1990, true);
        let b = follow_step(&text, Some(&a.next), false, 2);
        assert_eq!(b.alignment, FollowAlignment::Anchor);
        assert_eq!(b.lines, ["n2", "n3"]);
        assert_eq!(b.skipped, 1);
    }

    #[test]
    fn output_past_the_window_is_not_mistaken_for_the_next_prompt() {
        let a = follow_step(&snap("$ build\n\n/tmp\n$ "), None, false, 100);
        // More than a window of output, then the same prompt again.
        let later = "29999\n30000\nDONE\n\n/tmp\n$ ";
        let text = RexTerminalText::from_tail(later, 200_000, true);
        let b = follow_step(&text, Some(&a.next), false, 100);
        assert_eq!(b.alignment, FollowAlignment::Unaligned);
        assert_eq!(b.lines, ["29999", "30000", "DONE", "", "/tmp"]);
    }

    #[test]
    fn text_rewritten_in_place_realigns_by_fingerprint() {
        let a = follow_step(&snap("x\ny\nlast read\n$ "), None, false, 100);
        // The window still covers the cursor's offset, but the first line was rewritten away.
        let text = snap("y\nlast read\nnew line\n$ ");
        let b = follow_step(&text, Some(&a.next), false, 100);
        assert_eq!(b.alignment, FollowAlignment::Anchor);
        assert_eq!(b.lines, ["new line"]);
    }

    #[test]
    fn a_finished_program_completes_its_last_line() {
        let a = follow_step(&snap("$ run\nbye"), None, true, 100);
        assert_eq!(a.lines, ["$ run", "bye"]);
        assert!(a.partial.is_none());
    }

    #[test]
    fn cursors_round_trip_and_stay_bound_to_their_block() {
        let cursor = FollowCursor {
            end: 42,
            anchors: vec![1, 2],
        };
        let raw = cursor.encode("session:a", "block:b");
        assert_eq!(
            FollowCursor::decode(&raw, "session:a", "block:b").unwrap(),
            cursor
        );
        assert!(FollowCursor::decode(&raw, "session:a", "block:other").is_err());
        assert!(FollowCursor::decode("garbage!", "session:a", "block:b").is_err());
    }
}
