use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::{Engine, engine::general_purpose::STANDARD};
use rex_client::{
    DEFAULT_MAX_FILE_BYTES, RexByteDownload, RexError, RexFileInfo, RexHostClient, RexUploadFile,
};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc, oneshot};
use uuid::Uuid;

use crate::error::{ErrorCode, ToolError};
use crate::schema::Bool;
use crate::tools::{
    CursorClosed, FileContent, FileEncoding, FileNotModified, FilePage, PasteFilesArgs,
    PasteResult, ReadFileArgs, ReadFileResult,
};

const MAX_TRANSFERS: usize = 8;
const MAX_PAGE: usize = 1024 * 1024;
const MAX_INLINE: usize = 12 * 1024 * 1024;
const MAX_INLINE_BASE64: usize = 11 * 1024 * 1024;
const MAX_BATCH_BYTES: usize = 16 * 1024 * 1024;
const MAX_BATCH_FILES: usize = 64;
const CURSOR_IDLE: Duration = Duration::from_secs(60);
/// How long a transfer waits for one of its caller's slots before giving up. Slots free up as
/// other transfers end, and an abandoned chunked read frees its slots after `CURSOR_IDLE`.
const ADMIT_WAIT: Duration = Duration::from_secs(20);
const CHUNK_GUIDANCE: &str = "use readFile with chunkBytes and encoding base64 for a larger file";

pub(crate) struct Target<'a> {
    pub owner: &'a str,
    pub host: &'a str,
    pub session: &'a str,
    pub block: &'a str,
}

struct Cursor {
    owner: String,
    host: String,
    session: String,
    block: String,
    path: String,
    calls: mpsc::Sender<PageRequest>,
    completed: Option<std::time::Instant>,
}

/// Where a download cursor's transfer is.
enum Transfer {
    /// Reading from Rex, which holds the transfer's slots until it ends.
    Streaming {
        input: RexByteDownload,
        /// The offset the next page starts at.
        next_offset: u64,
        _slot: (OwnedSemaphorePermit, OwnedSemaphorePermit),
    },
    /// Rex sent the whole file. Only the last page is left, kept to answer a retry.
    Completed,
}

struct PageRequest {
    offset: u64,
    reply: oneshot::Sender<Result<ReadFileResult, ToolError>>,
}

#[derive(Clone)]
pub(crate) struct FileTransfers {
    slots: Arc<Semaphore>,
    principals: crate::PrincipalLimits,
    cursors: Arc<Mutex<HashMap<Uuid, Cursor>>>,
}

impl Default for FileTransfers {
    fn default() -> Self {
        Self {
            slots: Arc::new(Semaphore::new(MAX_TRANSFERS)),
            cursors: Arc::default(),
            principals: Default::default(),
        }
    }
}

impl FileTransfers {
    /// Takes a slot for one transfer, waiting up to `wait` for one to free up, so a few
    /// transfers started together run in turn rather than fail.
    async fn admit(
        &self,
        owner: &str,
        wait: Duration,
    ) -> Result<(OwnedSemaphorePermit, OwnedSemaphorePermit), ToolError> {
        let deadline = tokio::time::Instant::now() + wait;
        let principal =
            tokio::time::timeout_at(deadline, self.principals.slots(owner, 2).acquire_owned())
                .await
                .ok()
                .and_then(Result::ok)
                .ok_or_else(|| {
                    ToolError::new(
                        ErrorCode::RexBusy,
                        "principal file transfer limit reached: two transfers are still running; \
                 finish or close a chunked read (closeCursor) first",
                    )
                })?;
        let global = tokio::time::timeout_at(deadline, self.slots.clone().acquire_owned())
            .await
            .ok()
            .and_then(Result::ok)
            .ok_or_else(|| ToolError::new(ErrorCode::RexBusy, "file transfer limit reached"))?;
        Ok((principal, global))
    }

    pub async fn read(
        &self,
        client: &RexHostClient,
        target: Target<'_>,
        args: &ReadFileArgs,
        timeout: Option<Duration>,
    ) -> Result<ReadFileResult, ToolError> {
        let path = args.path.as_str();
        let chunk = args.chunk_bytes;
        let offset = args.offset;
        let close = args.close_cursor.unwrap_or(false);
        if let Some(token) = &args.cursor {
            return self.resume(target, path, token, offset, close).await;
        }
        if close {
            return Err(ToolError::invalid_input("closeCursor requires a cursor"));
        }
        if offset.is_some() {
            return Err(ToolError::invalid_input("offset requires a cursor"));
        }
        let encoding = args.encoding.unwrap_or(if chunk.is_some() {
            FileEncoding::Base64
        } else {
            FileEncoding::Utf8
        });
        if chunk.is_some() && encoding != FileEncoding::Base64 {
            return Err(ToolError::invalid_input(
                "choose utf8 or base64. Chunked reads require base64",
            ));
        }
        if chunk.is_some_and(|n| n == 0 || n > MAX_PAGE as u64) {
            return Err(ToolError::invalid_input(format!(
                "chunkBytes must be between 1 and {MAX_PAGE}"
            )));
        }
        let max_bytes = args.max_bytes;
        if max_bytes == Some(0) {
            return Err(ToolError::invalid_input("maxBytes must be positive"));
        }
        let inline_limit = if encoding == FileEncoding::Base64 {
            MAX_INLINE_BASE64
        } else {
            MAX_INLINE
        };
        let limit = if chunk.is_some() {
            max_bytes.unwrap_or(u64::MAX)
        } else {
            max_bytes
                .unwrap_or(DEFAULT_MAX_FILE_BYTES as u64)
                .min(inline_limit as u64)
        };
        let validator = args.if_none_match.as_deref();
        let slot = self
            .admit(target.owner, timeout.unwrap_or(ADMIT_WAIT).min(ADMIT_WAIT))
            .await?;
        let explain = |e: RexError| {
            let guide = chunk.is_none()
                && limit == inline_limit as u64
                && matches!(e, RexError::TransferTooLarge { .. });
            let mut e = ToolError::from(e);
            if guide {
                e.message = format!("{}; {CHUNK_GUIDANCE}", e.message);
            }
            e
        };
        let (info, stream) = client
            .open_file(
                target.session,
                target.block,
                path,
                validator,
                limit,
                None,
                timeout,
            )
            .await
            .map_err(explain)?;
        let Some(mut stream) = stream else {
            return Ok(ReadFileResult::NotModified(FileNotModified {
                info,
                not_modified: Bool,
            }));
        };
        let page_len = chunk.unwrap_or(limit) as usize;
        let (bytes, done) = stream.read_page(page_len).await.map_err(explain)?;
        if chunk.is_none() {
            let size = bytes.len();
            let content = if encoding == FileEncoding::Base64 {
                STANDARD.encode(bytes)
            } else {
                String::from_utf8(bytes).map_err(|_| {
                    ToolError::invalid_input("file is invalid UTF-8; retry with base64")
                })?
            };
            return Ok(ReadFileResult::Content(FileContent {
                info,
                not_modified: Bool,
                encoding,
                bytes_read: size,
                content,
            }));
        }

        let id = (!done).then(Uuid::new_v4);
        let first = page(&info, &bytes, 0, id);
        if let Some(id) = id {
            self.track(
                id,
                target,
                path,
                info,
                stream,
                page_len,
                bytes.len() as u64,
                slot,
            );
        }
        Ok(first)
    }

    async fn resume(
        &self,
        target: Target<'_>,
        path: &str,
        token: &str,
        offset: Option<u64>,
        close: bool,
    ) -> Result<ReadFileResult, ToolError> {
        let id = Uuid::parse_str(token)
            .map_err(|_| ToolError::invalid_input("invalid download cursor"))?;
        let calls = {
            let mut entries = self.cursors.lock().expect("cursor lock");
            let cursor = entries
                .get(&id)
                .filter(|c| {
                    c.owner == target.owner
                        && c.host == target.host
                        && c.session == target.session
                        && c.block == target.block
                        && c.path == path
                })
                .ok_or_else(|| ToolError::invalid_input(EXPIRED_CURSOR))?;
            if close {
                entries.remove(&id);
                return Ok(ReadFileResult::Closed(CursorClosed::default()));
            }
            cursor.calls.clone()
        };
        let (reply, response) = oneshot::channel();
        calls
            .try_send(PageRequest {
                offset: offset.ok_or_else(|| ToolError::invalid_input("cursor requires offset"))?,
                reply,
            })
            .map_err(|e| match e {
                mpsc::error::TrySendError::Closed(_) => ToolError::invalid_input(EXPIRED_CURSOR),
                mpsc::error::TrySendError::Full(_) => {
                    ToolError::new(ErrorCode::RexBusy, "download cursor busy")
                }
            })?;
        response.await.map_err(|_| {
            ToolError::new(ErrorCode::RexTransferIncomplete, "download cursor closed")
        })?
    }

    #[allow(clippy::too_many_arguments)]
    fn track(
        &self,
        id: Uuid,
        target: Target<'_>,
        path: &str,
        info: RexFileInfo,
        stream: RexByteDownload,
        page_len: usize,
        next_offset: u64,
        slot: (OwnedSemaphorePermit, OwnedSemaphorePermit),
    ) {
        let (calls, mut requests) = mpsc::channel::<PageRequest>(1);
        let mut entries = self.cursors.lock().expect("cursor lock");
        if entries.len() >= 2 * MAX_TRANSFERS
            && let Some(oldest) = entries
                .iter()
                .filter_map(|(id, c)| c.completed.map(|t| (*id, t)))
                .min_by_key(|(_, t)| *t)
                .map(|(id, _)| id)
        {
            entries.remove(&oldest);
        }
        entries.insert(
            id,
            Cursor {
                owner: target.owner.into(),
                host: target.host.into(),
                session: target.session.into(),
                block: target.block.into(),
                path: path.into(),
                calls,
                completed: None,
            },
        );
        drop(entries);
        let registry = Arc::downgrade(&self.cursors);

        tokio::spawn(async move {
            let mut transfer = Transfer::Streaming {
                input: stream,
                next_offset,
                _slot: slot,
            };
            // Retain the last delivered page so a lost continuation reply can be retried by offset.
            let mut last: Option<(u64, ReadFileResult)> = None;
            let mut idle = tokio::time::Instant::now() + CURSOR_IDLE;
            while tokio::time::Instant::now() < idle {
                let Ok(Some(call)) = tokio::time::timeout_at(idle, requests.recv()).await else {
                    break;
                };

                if let Some((offset, result)) = &last
                    && *offset == call.offset
                {
                    let _ = call.reply.send(Ok(result.clone()));
                    continue;
                }
                let Transfer::Streaming {
                    input, next_offset, ..
                } = &mut transfer
                else {
                    let _ = call
                        .reply
                        .send(Err(ToolError::invalid_input("unexpected download offset")));
                    continue;
                };
                if *next_offset != call.offset {
                    let _ = call
                        .reply
                        .send(Err(ToolError::invalid_input("unexpected download offset")));
                    continue;
                }
                match input.read_page(page_len).await {
                    Ok((bytes, done)) => {
                        idle = tokio::time::Instant::now() + CURSOR_IDLE;
                        let result = page(&info, &bytes, call.offset, (!done).then_some(id));
                        *next_offset += bytes.len() as u64;
                        last = Some((call.offset, result.clone()));
                        if done {
                            // Ending the stream frees its transfer slots.
                            transfer = Transfer::Completed;
                            if let Some(entries) = registry.upgrade()
                                && let Some(cursor) =
                                    entries.lock().expect("cursor lock").get_mut(&id)
                            {
                                cursor.completed = Some(std::time::Instant::now());
                            }
                        }
                        let _ = call.reply.send(Ok(result));
                    }
                    Err(e) => {
                        let _ = call.reply.send(Err(e.into()));
                        break;
                    }
                }
            }
            if let Some(entries) = registry.upgrade() {
                entries.lock().expect("cursor lock").remove(&id);
            }
        });
    }

    pub async fn paste(
        &self,
        client: &RexHostClient,
        target: Target<'_>,
        args: &PasteFilesArgs,
        timeout: Option<Duration>,
    ) -> Result<PasteResult, ToolError> {
        let batch = &args.files;
        if batch.is_empty() || batch.len() > MAX_BATCH_FILES {
            return Err(ToolError::invalid_input(
                "files must contain between 1 and 64 entries",
            ));
        }
        let _slot = self
            .admit(target.owner, timeout.unwrap_or(ADMIT_WAIT).min(ADMIT_WAIT))
            .await?;
        let mut sources = Vec::with_capacity(batch.len());
        let mut total = 0usize;
        for (i, file) in batch.iter().enumerate() {
            let name = file.name.as_str();
            if name.trim().is_empty() {
                return Err(ToolError::invalid_input(format!(
                    "files[{i}] requires a nonempty name"
                )));
            }
            let input = match (&file.text, &file.base64) {
                (Some(s), None) => RexUploadFile::bytes(name, s.as_bytes()),
                (None, Some(s)) => RexUploadFile::base64(name, s).map_err(|e| {
                    let e = ToolError::from(e);
                    ToolError::invalid_input(format!("files[{i}]: {}", e.message))
                })?,
                _ => {
                    return Err(ToolError::invalid_input(format!(
                        "files[{i}] requires exactly one text or base64 string"
                    )));
                }
            };
            total = total.saturating_add(input.size());
            if total > MAX_BATCH_BYTES {
                return Err(ToolError::invalid_input("upload batch exceeds 16 MiB"));
            }
            sources.push(input);
        }
        client
            .paste_sources(target.session, target.block, &sources, None, timeout)
            .await?;
        Ok(PasteResult {
            pasted: sources.len(),
            total_bytes: total,
        })
    }
}

const EXPIRED_CURSOR: &str = "unknown or expired download cursor";

fn page(info: &RexFileInfo, bytes: &[u8], offset: u64, cursor: Option<Uuid>) -> ReadFileResult {
    ReadFileResult::Page(FilePage {
        info: info.clone(),
        not_modified: Bool,
        encoding: FileEncoding::Base64,
        bytes_read: bytes.len(),
        offset,
        done: cursor.is_none(),
        cursor: cursor.map(|id| id.to_string()),
        content: STANDARD.encode(bytes),
    })
}

#[cfg(test)]
mod file_transfer_tests {
    use super::*;

    #[tokio::test]
    async fn transfers_reserve_capacity_for_other_principals() {
        let transfers = FileTransfers::default();
        let quick = Duration::from_millis(50);
        let first = transfers.admit("one", quick).await.unwrap();
        let _second = transfers.admit("one", quick).await.unwrap();
        // A third waits for a slot, and gives up when none frees in time.
        let err = transfers.admit("one", quick).await.unwrap_err();
        assert!(err.message.contains("closeCursor"), "{err}");
        assert!(transfers.admit("two", quick).await.is_ok());
        drop(first);
        assert!(transfers.admit("one", quick).await.is_ok());
    }

    #[tokio::test]
    async fn a_transfer_waits_for_a_slot_to_free_up() {
        let transfers = FileTransfers::default();
        let quick = Duration::from_millis(50);
        let first = transfers.admit("one", quick).await.unwrap();
        let _second = transfers.admit("one", quick).await.unwrap();
        let waiting = {
            let transfers = transfers.clone();
            tokio::spawn(async move { transfers.admit("one", Duration::from_secs(5)).await })
        };
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(
            !waiting.is_finished(),
            "it waits while both slots are taken"
        );
        drop(first);
        assert!(waiting.await.unwrap().is_ok());
    }

    #[tokio::test]
    async fn continuation_checks_owner_and_target_before_sending_a_page_request() {
        let files = FileTransfers::default();
        let id = Uuid::new_v4();
        let (calls, mut requests) = mpsc::channel(1);
        files.cursors.lock().unwrap().insert(
            id,
            Cursor {
                owner: "grant".into(),
                host: "local".into(),
                session: "session".into(),
                block: "block".into(),
                path: "report".into(),
                calls,
                completed: None,
            },
        );
        let target = |owner, host, session, block| Target {
            owner,
            host,
            session,
            block,
        };
        for (owner, host, session, block, path) in [
            ("other", "local", "session", "block", "report"),
            ("grant", "remote", "session", "block", "report"),
            ("grant", "local", "other", "block", "report"),
            ("grant", "local", "session", "other", "report"),
            ("grant", "local", "session", "block", "other"),
        ] {
            let err = files
                .resume(
                    target(owner, host, session, block),
                    path,
                    &id.to_string(),
                    Some(4),
                    false,
                )
                .await
                .unwrap_err();
            assert_eq!(err.code, ErrorCode::RexInvalidInput);
            assert!(err.message.contains("unknown or expired"), "{err}");
        }
        assert!(requests.try_recv().is_err());
        let fake = tokio::spawn(async move {
            let call = requests.recv().await.unwrap();
            assert_eq!(call.offset, 4);
            call.reply
                .send(Ok(ReadFileResult::Closed(CursorClosed::default())))
                .unwrap();
        });
        let page = files
            .resume(
                target("grant", "local", "session", "block"),
                "report",
                &id.to_string(),
                Some(4),
                false,
            )
            .await
            .unwrap();
        assert!(matches!(page, ReadFileResult::Closed(_)));
        fake.await.unwrap();
    }
}
