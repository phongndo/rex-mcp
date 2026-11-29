use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::{Engine, engine::general_purpose::STANDARD};
use rex_client::{
    DEFAULT_MAX_FILE_BYTES, RexByteDownload, RexError, RexFileInfo, RexHostClient, RexUploadFile,
};
use serde_json::{Map, Value, json};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc, oneshot};
use uuid::Uuid;

const MAX_TRANSFERS: usize = 8;
const MAX_PAGE: usize = 1024 * 1024;
const MAX_INLINE: usize = 12 * 1024 * 1024;
const MAX_INLINE_BASE64: usize = 11 * 1024 * 1024;
const MAX_BATCH_BYTES: usize = 16 * 1024 * 1024;
const MAX_BATCH_FILES: usize = 64;
const CURSOR_IDLE: Duration = Duration::from_secs(60);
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

struct PageRequest {
    offset: u64,
    reply: oneshot::Sender<Result<Value, String>>,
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

fn uint(args: &Map<String, Value>, name: &str) -> Result<Option<u64>, String> {
    args.get(name)
        .filter(|v| !v.is_null())
        .map(|value| {
            value
                .as_u64()
                .ok_or_else(|| format!("RexInvalidInput: {name} must be a non-negative integer"))
        })
        .transpose()
}

impl FileTransfers {
    fn admit(&self, owner: &str) -> Result<(OwnedSemaphorePermit, OwnedSemaphorePermit), String> {
        let principal = self
            .principals
            .slots(owner, 2)
            .try_acquire_owned()
            .map_err(|_| "RexBusy: principal file transfer limit reached")?;
        let global = self
            .slots
            .clone()
            .try_acquire_owned()
            .map_err(|_| "RexBusy: file transfer limit reached")?;
        Ok((principal, global))
    }

    pub async fn read(
        &self,
        client: &RexHostClient,
        target: Target<'_>,
        args: &Map<String, Value>,
        timeout: Option<Duration>,
    ) -> Result<Value, String> {
        let path = args
            .get("path")
            .and_then(Value::as_str)
            .filter(|p| !p.is_empty())
            .ok_or("RexInvalidInput: missing file path")?;
        let chunk = uint(args, "chunkBytes")?;
        let offset = uint(args, "offset")?;
        let close = match args.get("closeCursor") {
            None | Some(Value::Null) => false,
            Some(value) => value
                .as_bool()
                .ok_or("RexInvalidInput: closeCursor must be a boolean")?,
        };
        if let Some(token) = args.get("cursor").filter(|v| !v.is_null()) {
            return self.resume(target, path, token, offset, close).await;
        }
        if close {
            return Err("RexInvalidInput: closeCursor requires a cursor".into());
        }
        if offset.is_some() {
            return Err("RexInvalidInput: offset requires a cursor".into());
        }
        let encoding = args
            .get("encoding")
            .filter(|v| !v.is_null())
            .map(|s| s.as_str().ok_or("RexInvalidInput: invalid encoding"))
            .transpose()?
            .unwrap_or(if chunk.is_some() { "base64" } else { "utf8" });
        if !matches!(encoding, "utf8" | "base64") || (chunk.is_some() && encoding != "base64") {
            return Err(
                "RexInvalidInput: choose utf8 or base64. Chunked reads require base64".into(),
            );
        }
        if chunk.is_some_and(|n| n == 0 || n > MAX_PAGE as u64) {
            return Err(format!(
                "RexInvalidInput: chunkBytes must be between 1 and {MAX_PAGE}"
            ));
        }
        let max_bytes = if args.contains_key("maxBytes") {
            uint(args, "maxBytes")?
        } else {
            uint(args, "max_bytes")?
        };
        if max_bytes == Some(0) {
            return Err("RexInvalidInput: maxBytes must be positive".into());
        }
        let inline_limit = if encoding == "base64" {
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
        let validator = args
            .get("ifNoneMatch")
            .or_else(|| args.get("if_none_match"))
            .filter(|v| !v.is_null())
            .map(|v| {
                v.as_str()
                    .ok_or("RexInvalidInput: ifNoneMatch must be a string")
            })
            .transpose()?;
        let slot = self.admit(target.owner)?;
        let explain = |e: RexError| {
            if chunk.is_none()
                && limit == inline_limit as u64
                && matches!(e, RexError::TransferTooLarge { .. })
            {
                format!("{e}; {CHUNK_GUIDANCE}")
            } else {
                e.to_string()
            }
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
            return Ok(json!({"info": info, "notModified": true}));
        };
        let page_len = chunk.unwrap_or(limit) as usize;
        let (bytes, done) = stream.read_page(page_len).await.map_err(explain)?;
        if chunk.is_none() {
            let size = bytes.len();
            let content = if encoding == "base64" {
                STANDARD.encode(bytes)
            } else {
                String::from_utf8(bytes)
                    .map_err(|_| "RexInvalidInput: file is invalid UTF-8; retry with base64")?
            };
            let mut result = json!({"info": info, "notModified": false, "encoding": encoding, "bytesRead": size});
            result["content"] = Value::String(content);
            return Ok(result);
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
        token: &Value,
        offset: Option<u64>,
        close: bool,
    ) -> Result<Value, String> {
        let id = token
            .as_str()
            .and_then(|v| Uuid::parse_str(v).ok())
            .ok_or("RexInvalidInput: invalid download cursor")?;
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
                .ok_or("RexInvalidInput: unknown or expired download cursor")?;
            if close {
                entries.remove(&id);
                return Ok(json!({"closed":true}));
            }
            cursor.calls.clone()
        };
        let (reply, response) = oneshot::channel();
        calls
            .try_send(PageRequest {
                offset: offset.ok_or("RexInvalidInput: cursor requires offset")?,
                reply,
            })
            .map_err(|e| match e {
                mpsc::error::TrySendError::Closed(_) => {
                    "RexInvalidInput: unknown or expired download cursor"
                }
                mpsc::error::TrySendError::Full(_) => "RexBusy: download cursor busy",
            })?;
        response
            .await
            .map_err(|_| "RexTransferIncomplete: download cursor closed")?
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
        mut next_offset: u64,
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
            let mut slot = Some(slot);
            let mut last: Option<(u64, Value)> = None;
            let mut input: Option<RexByteDownload> = Some(stream);
            // Retain the last delivered page so a lost continuation reply can be retried by offset.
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
                if next_offset != call.offset || input.is_none() {
                    let _ = call
                        .reply
                        .send(Err("RexInvalidInput: unexpected download offset".into()));
                    continue;
                }
                let download = input.as_mut().expect("active download");
                match download.read_page(page_len).await {
                    Ok((bytes, done)) => {
                        idle = tokio::time::Instant::now() + CURSOR_IDLE;
                        let result = page(&info, &bytes, call.offset, (!done).then_some(id));
                        next_offset += bytes.len() as u64;
                        last = Some((call.offset, result.clone()));
                        if done {
                            input = None;
                            if let Some(entries) = registry.upgrade()
                                && let Some(cursor) =
                                    entries.lock().expect("cursor lock").get_mut(&id)
                            {
                                cursor.completed = Some(std::time::Instant::now());
                            }
                            drop(slot.take());
                        }
                        let _ = call.reply.send(Ok(result));
                    }
                    Err(e) => {
                        let _ = call.reply.send(Err(e.to_string()));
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
        args: &Map<String, Value>,
        timeout: Option<Duration>,
    ) -> Result<Value, String> {
        let batch = args
            .get("files")
            .and_then(Value::as_array)
            .filter(|files| !files.is_empty() && files.len() <= MAX_BATCH_FILES)
            .ok_or("RexInvalidInput: files must contain between 1 and 64 entries")?;
        let _slot = self.admit(target.owner)?;
        let mut sources = Vec::with_capacity(batch.len());
        let mut total = 0usize;
        for (i, file) in batch.iter().enumerate() {
            let name = file
                .get("name")
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
                .ok_or_else(|| format!("RexInvalidInput: files[{i}] requires a nonempty name"))?;
            let input = match (
                file.get("text").filter(|v| !v.is_null()),
                file.get("base64").filter(|v| !v.is_null()),
            ) {
                (Some(Value::String(s)), None) => RexUploadFile::bytes(name, s.as_bytes()),
                (None, Some(Value::String(s))) => RexUploadFile::base64(name, s).map_err(|e| {
                    format!(
                        "RexInvalidInput: files[{i}]: {}",
                        e.to_string().trim_start_matches("RexInvalidInput: ")
                    )
                })?,
                _ => {
                    return Err(format!(
                        "RexInvalidInput: files[{i}] requires exactly one text or base64 string"
                    ));
                }
            };
            total = total.saturating_add(input.size());
            if total > MAX_BATCH_BYTES {
                return Err("RexInvalidInput: upload batch exceeds 16 MiB".into());
            }
            sources.push(input);
        }
        client
            .paste_sources(target.session, target.block, &sources, None, timeout)
            .await
            .map_err(|e| e.to_string())?;
        Ok(json!({"pasted": sources.len(), "totalBytes": total}))
    }
}

fn page(info: &RexFileInfo, bytes: &[u8], offset: u64, cursor: Option<Uuid>) -> Value {
    let mut result = json!({"info": info, "notModified": false, "encoding": "base64", "bytesRead": bytes.len(),
        "offset": offset, "done": cursor.is_none(), "cursor": cursor});
    result["content"] = Value::String(STANDARD.encode(bytes));
    result
}

#[cfg(test)]
mod file_transfer_tests {
    use super::*;

    #[test]
    fn transfers_reserve_capacity_for_other_principals() {
        let transfers = FileTransfers::default();
        let first = transfers.admit("one").unwrap();
        let _second = transfers.admit("one").unwrap();
        assert!(transfers.admit("one").is_err());
        assert!(transfers.admit("two").is_ok());
        drop(first);
        assert!(transfers.admit("one").is_ok());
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
                    &json!(id),
                    Some(4),
                    false,
                )
                .await
                .unwrap_err();
            assert!(err.contains("unknown or expired"), "{err}");
        }
        assert!(requests.try_recv().is_err());
        let fake = tokio::spawn(async move {
            let call = requests.recv().await.unwrap();
            assert_eq!(call.offset, 4);
            call.reply.send(Ok(json!("ok"))).unwrap();
        });
        let page = files
            .resume(
                target("grant", "local", "session", "block"),
                "report",
                &json!(id),
                Some(4),
                false,
            )
            .await
            .unwrap();
        assert_eq!(page, "ok");
        fake.await.unwrap();
    }
}
