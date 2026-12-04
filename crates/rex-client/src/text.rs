use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

use regex::RegexBuilder;
use serde::{Deserialize, Serialize};

use crate::RexError;

const MAX_MARKS: usize = 256;
const ANCHOR_LINES: usize = 4;

/// A line in a terminal snapshot together with its starting byte offset in the full formatted text.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TerminalLine {
    pub text: String,
    pub start_byte: usize,
}

/// Snapshot of a terminal's tail lines, preserving total byte length for exact mark alignment.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RexTerminalText {
    pub lines: Vec<TerminalLine>,
    pub total_bytes: usize,
    pub truncated: bool,
}

impl RexTerminalText {
    pub fn from_tail(content: &str, total_bytes: usize, truncated: bool) -> Self {
        let base_offset = total_bytes.saturating_sub(content.len());
        let mut lines = Vec::new();
        let mut offset = 0usize;
        for segment in content.split('\n') {
            let trimmed = segment.strip_suffix('\r').unwrap_or(segment);
            lines.push(TerminalLine {
                text: trimmed.to_owned(),
                start_byte: base_offset + offset,
            });
            offset += segment.len() + 1;
        }
        // Drop a single trailing empty entry produced by a terminating newline.
        if content.ends_with('\n') && lines.last().is_some_and(|l| l.text.is_empty()) {
            lines.pop();
        }
        Self {
            lines,
            total_bytes,
            truncated,
        }
    }

    pub fn line_strings(&self) -> Vec<String> {
        self.lines.iter().map(|l| l.text.clone()).collect()
    }
}

/// Position marker recorded before typing a command so later matches skip older output.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RexTerminalMark {
    pub total_bytes: usize,
    pub anchor_lines: Vec<String>,
    /// Line count at mark time when small enough to stay in window.
    pub line_count: usize,
}

impl RexTerminalMark {
    pub fn from_text(text: &RexTerminalText) -> Self {
        let start = text.lines.len().saturating_sub(ANCHOR_LINES);
        let anchor_lines = text.lines[start..].iter().map(|l| l.text.clone()).collect();
        Self {
            total_bytes: text.total_bytes,
            anchor_lines,
            line_count: text.lines.len(),
        }
    }
}

/// How `since` located the mark inside a later terminal snapshot.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum MarkAlignment {
    /// Exact match using the snapshot's byte offset.
    Offset,
    /// Exact match by relocating the trailing anchor lines in the window.
    Anchor,
    /// The terminal was cleared, or the mark scrolled out of the read window; every line in the
    /// window is counted. When it scrolled out, all of them came after the mark.
    Unaligned,
}

/// Returns the lines printed after `mark` and how confident alignment is.
pub fn lines_since_mark<'a>(
    text: &'a RexTerminalText,
    mark: &RexTerminalMark,
) -> (&'a [TerminalLine], MarkAlignment) {
    // The byte counter only grows unless the terminal was reset, so while it hasn't gone back,
    // offsets place the mark exactly.
    if text.total_bytes >= mark.total_bytes {
        let window_start = text
            .lines
            .first()
            .map(|l| l.start_byte)
            .unwrap_or(text.total_bytes);
        if mark.total_bytes >= window_start {
            // 1. The mark is inside the window: skip every line starting at or before it, which
            // includes the prompt line the command is typed on.
            let idx = text
                .lines
                .iter()
                .position(|l| l.start_byte > mark.total_bytes)
                .unwrap_or(text.lines.len());
            return (&text.lines[idx..], MarkAlignment::Offset);
        }
        // 2. The mark scrolled out of the window: every line in it came after the mark. Looking
        // for the mark's anchor lines here would only find a later copy of them, such as the
        // next identical prompt, and skip everything printed before it.
        return (&text.lines[..], MarkAlignment::Unaligned);
    }

    // 3. The text shrank since the mark: the terminal was reset, or its scrollback trimmed, which
    // moves every line to a lower offset. Find the mark's trailing lines again. The last of them
    // is the line the command was then typed onto, so it only has to start the same way. Of
    // several copies, take the last: an older copy would count output from before the mark,
    // while a newer one (the same lines printed again) at worst makes a wait time out.
    let k = mark.anchor_lines.len();
    if k > 0 && text.lines.len() >= k {
        let found = (0..=text.lines.len() - k).rev().find(|&start| {
            text.lines[start + k - 1]
                .text
                .starts_with(&mark.anchor_lines[k - 1])
                && (0..k - 1).all(|j| text.lines[start + j].text == mark.anchor_lines[j])
        });
        if let Some(start) = found {
            return (&text.lines[start + k..], MarkAlignment::Anchor);
        }
    }

    // 4. Fallback: the terminal was cleared; every line in the window counts.
    (&text.lines[..], MarkAlignment::Unaligned)
}

/// What a terminal line must contain.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize, schemars::JsonSchema)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum OutputPattern {
    /// The line contains `value` verbatim.
    Substring { value: String },
    /// The line matches the regular expression `value` (Rust `regex` syntax, linear time).
    Regex {
        value: String,
        /// Inline flags such as `i` (case-insensitive), `m`, `s`, or `x`.
        #[serde(default)]
        flags: Option<String>,
    },
}

/// The first terminal line that matched an [`OutputPattern`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct OutputMatch {
    /// The whole matching line.
    pub line: String,
    /// The matched text within the line.
    pub text: String,
    /// Regex capture groups; `null` for a group that did not participate.
    pub groups: Vec<Option<String>>,
    /// How the `since` mark was located, when one was given.
    pub alignment: Option<MarkAlignment>,
}

/// Searches terminal lines for `pattern` (guaranteed linear-time ReDoS-safe regex via `regex` crate).
pub fn find_output_match(
    text: &RexTerminalText,
    pattern: &OutputPattern,
    since: Option<&RexTerminalMark>,
    max_lines: Option<usize>,
) -> Result<Option<OutputMatch>, RexError> {
    let (candidate_lines, alignment) = match since {
        Some(mark) => {
            let (slice, align) = lines_since_mark(text, mark);
            (slice, Some(align))
        }
        None => (&text.lines[..], None),
    };
    let slice = match max_lines {
        Some(n) if n > 0 && candidate_lines.len() > n => {
            &candidate_lines[candidate_lines.len() - n..]
        }
        _ => candidate_lines,
    };

    match pattern {
        OutputPattern::Substring { value } => {
            for line in slice.iter().rev() {
                if line.text.contains(value.as_str()) {
                    return Ok(Some(OutputMatch {
                        line: line.text.clone(),
                        text: value.clone(),
                        groups: Vec::new(),
                        alignment,
                    }));
                }
            }
            Ok(None)
        }
        OutputPattern::Regex { value, flags } => {
            let mut builder = RegexBuilder::new(value);
            builder.size_limit(2 * 1024 * 1024);
            if let Some(f) = flags {
                for ch in f.chars() {
                    match ch {
                        'i' => {
                            builder.case_insensitive(true);
                        }
                        'm' => {
                            builder.multi_line(true);
                        }
                        's' => {
                            builder.dot_matches_new_line(true);
                        }
                        'g' | 'y' | 'u' => {}
                        other => {
                            return Err(RexError::InvalidInput(format!(
                                "unsupported regex flag `{other}`"
                            )));
                        }
                    }
                }
            }
            let re = builder
                .build()
                .map_err(|e| RexError::InvalidInput(format!("invalid regex `{value}`: {e}")))?;
            for line in slice.iter().rev() {
                if let Some(caps) = re.captures(&line.text) {
                    let matched = caps
                        .get(0)
                        .map(|m| m.as_str().to_owned())
                        .unwrap_or_default();
                    let groups = caps
                        .iter()
                        .skip(1)
                        .map(|m| m.map(|g| g.as_str().to_owned()))
                        .collect();
                    return Ok(Some(OutputMatch {
                        line: line.text.clone(),
                        text: matched,
                        groups,
                        alignment,
                    }));
                }
            }
            Ok(None)
        }
    }
}

struct StoredMark {
    id: String,
    session_id: String,
    block_id: String,
    mark: RexTerminalMark,
}

/// Bounded 256-entry LRU mark registry keyed by short `mark-N` handles.
#[derive(Clone, Default)]
pub struct RexMarkStore {
    inner: Arc<Mutex<MarkStoreInner>>,
}

#[derive(Default)]
struct MarkStoreInner {
    next: u64,
    entries: VecDeque<StoredMark>,
}

impl RexMarkStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn put(&self, session_id: &str, block_id: &str, mark: RexTerminalMark) -> String {
        let mut guard = self.inner.lock().unwrap();
        guard.next += 1;
        let id = format!("mark-{}", guard.next);
        guard.entries.push_back(StoredMark {
            id: id.clone(),
            session_id: session_id.to_owned(),
            block_id: block_id.to_owned(),
            mark,
        });
        while guard.entries.len() > MAX_MARKS {
            guard.entries.pop_front();
        }
        id
    }

    pub fn get(
        &self,
        mark_id: &str,
        session_id: &str,
        block_id: &str,
    ) -> Result<RexTerminalMark, RexError> {
        let guard = self.inner.lock().unwrap();
        let entry = guard
            .entries
            .iter()
            .find(|e| e.id == mark_id)
            .ok_or_else(|| RexError::UnknownMark {
                mark_id: mark_id.to_owned(),
                reason: "is unknown or expired".to_owned(),
            })?;
        if entry.session_id != session_id || entry.block_id != block_id {
            return Err(RexError::UnknownMark {
                mark_id: mark_id.to_owned(),
                reason: format!("belongs to block {}", entry.block_id),
            });
        }
        Ok(entry.mark.clone())
    }
}
