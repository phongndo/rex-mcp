use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use rex_auth::VerifiedCredential;
use rex_client::{AmbientContext, OutputPattern, RexError, RexRuntimePool};
use rex_codemode::ToolDispatcher;
use rex_policy::{ActionRequest, AuditEntry, PolicyEngine, Principal, SessionRule};
use serde_json::{Map, Value, json};

use crate::catalog::{OperationKind, OperationSpec, describe_operation, search_operations};
use crate::webhooks::{SubscribeRequest, WebhookBroker};

/// Policy-enforced Rex dispatcher shared by `--mode=tools` and `rex-codemode` (`djs-embed`).
#[derive(Clone)]
pub struct RexDispatcher {
    pool: Arc<RexRuntimePool>,
    catalog: Arc<Vec<OperationSpec>>,
    policy: PolicyEngine,
    principal: Principal,
    ambient: AmbientContext,
    webhooks: WebhookBroker,
    credential: Option<VerifiedCredential>,
    files: crate::files::FileTransfers,
    forwards: crate::tunnels::Forwards,
    approvals: Option<rex_auth::AuthStore>,
    /// Set only on the one-shot dispatcher that runs an approved call: the operation whose
    /// recorded denial the owner waived.
    approved_op: Option<&'static str>,
}

impl RexDispatcher {
    pub fn new(
        pool: Arc<RexRuntimePool>,
        catalog: Arc<Vec<OperationSpec>>,
        policy: PolicyEngine,
        principal: Principal,
        ambient: AmbientContext,
        webhooks: WebhookBroker,
    ) -> Self {
        Self::with_file_transfers(
            pool,
            catalog,
            policy,
            principal,
            ambient,
            webhooks,
            crate::files::FileTransfers::default(),
        )
    }

    pub(crate) fn with_file_transfers(
        pool: Arc<RexRuntimePool>,
        catalog: Arc<Vec<OperationSpec>>,
        policy: PolicyEngine,
        principal: Principal,
        ambient: AmbientContext,
        webhooks: WebhookBroker,
        files: crate::files::FileTransfers,
    ) -> Self {
        Self {
            pool,
            catalog,
            policy,
            principal,
            ambient,
            webhooks,
            credential: None,
            files,
            forwards: Default::default(),
            approvals: None,
            approved_op: None,
        }
    }

    /// Enables approval requests for grants whose policy opts in.
    pub fn with_approvals(mut self, store: Option<rex_auth::AuthStore>) -> Self {
        self.approvals = store;
        self
    }

    fn waived(&self, operation: &str) -> bool {
        self.approved_op == Some(operation)
    }

    pub(crate) fn with_forwards(mut self, forwards: crate::tunnels::Forwards) -> Self {
        self.forwards = forwards;
        self
    }

    pub fn with_credential(mut self, credential: Option<VerifiedCredential>) -> Self {
        self.credential = credential;
        self
    }

    pub fn principal(&self) -> &Principal {
        &self.principal
    }

    pub fn catalog(&self) -> &[OperationSpec] {
        &self.catalog
    }

    /// Resolves ambient `here: { sessionId, blockId }`, falling back to `target.resolve` when only
    /// `REX_BLOCK` is set (Rex `0.1.0-preview.23`+).
    pub async fn resolve_here(&self) -> Value {
        let hidden = json!({"sessionId":null,"blockId":null});
        if !self.principal.policy.hosts.allows("local")
            || !self.principal.policy.has_scope(rex_policy::Scope::RexRead)
        {
            return hidden;
        }
        let block_id = self.ambient.block_id.clone();
        let mut session_id = self.ambient.session_id.clone();
        if session_id.is_none()
            && let Some(ref bid) = block_id
            && let Ok(Some(resolved)) = self.pool.local().session_for_block(bid).await
        {
            session_id = Some(resolved);
        }
        if self.principal.policy.sessions != SessionRule::All {
            let Some(sid) = session_id.as_deref() else {
                return hidden;
            };
            let label = if self.principal.policy.sessions.prefixes().is_some() {
                self.current_session_label("local", sid, None).await
            } else {
                None
            };
            if self
                .policy
                .check(
                    &self.principal,
                    &ActionRequest {
                        operation: "here",
                        required_scope: rex_policy::Scope::RexRead,
                        is_mutation: false,
                        host: "local",
                        session_id: Some(sid),
                        session_label: label.as_deref(),
                        block_id: block_id.as_deref(),
                    },
                )
                .is_err()
            {
                return hidden;
            }
        }
        json!({
            "sessionId": session_id,
            "blockId": block_id,
        })
    }

    pub async fn run_search(&self, args: Value) -> Value {
        let query = args.get("query").and_then(Value::as_str);
        let namespace = args.get("namespace").and_then(Value::as_str);
        let limit = args
            .get("limit")
            .and_then(Value::as_u64)
            .map(|n| n as usize);
        let here = if (query.is_none() && namespace.is_none())
            || self.principal.policy.sessions != SessionRule::All
            || !self.principal.policy.hosts.allows("local")
        {
            self.resolve_here().await
        } else {
            json!({
                "sessionId": self.ambient.session_id,
                "blockId": self.ambient.block_id,
            })
        };
        search_operations(
            &self.catalog,
            &self.principal,
            query,
            namespace,
            limit,
            here,
        )
    }

    pub fn run_describe(&self, name: &str) -> Value {
        describe_operation(&self.catalog, &self.principal, name)
    }

    /// Authorizes and executes a single Rex operation by name (`rex_<op>` or `<op>`).
    pub async fn dispatch(&self, raw_name: &str, args: Value) -> Result<Value, String> {
        let bare = raw_name.strip_prefix("rex_").unwrap_or(raw_name);
        let op = self
            .catalog
            .iter()
            .find(|o| o.name == bare)
            .ok_or_else(|| format!("RexInvalidInput: unknown operation `{raw_name}`"))?;
        let original_args = self.can_escalate(op).then(|| args.clone());

        let obj = match args {
            Value::Object(fields) if matches!(op.kind, OperationKind::ControlMethod(_)) => fields
                .into_iter()
                .map(|(key, value)| {
                    let key = if key == "requestTimeoutMs" {
                        key
                    } else {
                        camel_to_snake(&key)
                    };
                    (key, value)
                })
                .collect(),
            Value::Object(fields) => fields,
            _ => Map::new(),
        };
        let requested_host = obj
            .get("host")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        let host = requested_host.as_deref().unwrap_or("local");
        let timeout = obj
            .get("requestTimeoutMs")
            .and_then(Value::as_u64)
            .map(|ms| Duration::from_millis(ms.min(600_000)));
        // For raw calls the actual target is nested. Direct control calls above
        // already use the same normalized map that will be sent to Rex.
        let target_id = |camel: &str, snake: &str| {
            let value = if op.name == "api_call" {
                obj.get("payload").and_then(|p| p.get(snake))
            } else {
                obj.get(camel).or_else(|| obj.get(snake))
            };
            value.and_then(Value::as_str).map(str::to_owned)
        };
        let session_id = target_id("sessionId", "session_id");
        let block_id = target_id("blockId", "block_id");
        let management = matches!(op.name, "webhooks_list" | "webhooks_unsubscribe");
        // The broker performs authorization against its session snapshot for webhook operations.
        let target_session = if management || op.name == "webhooks_subscribe" {
            None
        } else {
            session_id
        };
        let action = ActionRequest {
            operation: op.name,
            required_scope: op.scope,
            is_mutation: op.is_mutation,
            host,
            session_id: target_session.as_deref(),
            session_label: None,
            block_id: block_id.as_deref(),
        };
        let mut audit = AuditEntry::from_decision(&self.principal, &action, None);
        if management && requested_host.is_none() {
            audit.host = "*".into();
        }
        let result = self
            .dispatch_request(op, obj, &action, requested_host.as_deref(), timeout)
            .await;
        let result = match (result, original_args) {
            (Err(reason), Some(args))
                if reason.starts_with("PolicyDenied:")
                    && reason != "PolicyDenied: credential is no longer active" =>
            {
                audit.decision = "approval_required";
                audit.reason = Some(reason.clone());
                self.policy.audit().record(audit);
                return self.request_approval(op, &action, args, reason).await;
            }
            (result, _) => result,
        };
        if let Err(reason) = &result
            && (reason.starts_with("PolicyDenied:")
                || reason == "RexInvalidInput: unknown or expired download cursor"
                || (op.name == "webhooks_subscribe" && reason.starts_with("RexRefused:")))
        {
            audit.decision = "deny";
            audit.reason = Some(reason.clone());
        }
        self.policy.audit().record(audit);
        result
    }

    fn can_escalate(&self, op: &OperationSpec) -> bool {
        self.principal.policy.approvals
            && self.approvals.is_some()
            && self.approved_op.is_none()
            && op.name != "approvals_wait"
    }

    /// Parks a denied call as an approval request and tells the agent how to continue.
    async fn request_approval(
        &self,
        op: &OperationSpec,
        action: &ActionRequest<'_>,
        args: Value,
        reason: String,
    ) -> Result<Value, String> {
        let Some(store) = self.approvals.clone() else {
            return Err(reason);
        };
        let request = rex_auth::NewApproval {
            principal_id: self.principal.id.clone(),
            label: self.principal.label.clone(),
            operation: op.name.to_owned(),
            host: action.host.to_owned(),
            session_id: action.session_id.map(str::to_owned),
            block_id: action.block_id.map(str::to_owned),
            arguments: args,
            reason: reason.clone(),
        };
        let record = match store
            .run_blocking(move |s| s.request_approval(request))
            .await
        {
            Ok(record) => record,
            Err(e) => return Err(format!("{reason} (approval request failed: {e})")),
        };
        eprintln!(
            "rex-mcp: approval {} requested by {:?}: {} on host {:?}{}. Approve with `rex-mcp approvals approve {}` or deny with `rex-mcp approvals deny {}`.",
            record.id,
            record.label,
            record.operation,
            // Host and session come from the agent: debug-quote them so they cannot carry
            // terminal control sequences into the operator's console.
            record.host,
            record
                .session_id
                .as_deref()
                .map(|s| format!(" session {s:?}"))
                .unwrap_or_default(),
            record.id,
            record.id,
        );
        let pending = json!({
            "approvalId": record.id,
            "operation": record.operation,
            "reason": reason,
            "expiresInMs": rex_auth::APPROVAL_TTL.as_millis() as u64,
            "next": format!(
                "The user must approve this on the rex-mcp host with `rex-mcp approvals approve {}`. Then call rex_approvals_wait with this approvalId: it runs the original call once and returns its result. Do not repeat the original call.",
                record.id
            ),
        });
        Err(format!("ApprovalRequired: {pending}"))
    }

    /// Waits for the owner's decision on an approval request and runs the call once if approved.
    async fn wait_for_approval(&self, obj: &Map<String, Value>) -> Result<Value, String> {
        let store = self
            .approvals
            .clone()
            .ok_or("RexNotSupported: approvals are not enabled on this server")?;
        let id = req_str(obj, "approvalId", "approval_id")?.to_owned();
        let wait = Duration::from_millis(
            obj.get("timeoutMs")
                .and_then(Value::as_u64)
                .unwrap_or(0)
                .min(600_000),
        );
        let deadline = tokio::time::Instant::now() + wait;
        loop {
            let (claim_id, principal) = (id.clone(), self.principal.id.clone());
            let claim = store
                .run_blocking(move |s| s.claim_approval(&claim_id, &principal))
                .await
                .map_err(|e| match e {
                    rex_auth::AuthError::NotFound(_) => {
                        "RexInvalidInput: unknown approvalId".to_owned()
                    }
                    other => format!("RexInvalidInput: {other}"),
                })?;
            match claim {
                rex_auth::ApprovalClaim::Pending => {
                    let now = tokio::time::Instant::now();
                    if now >= deadline {
                        return Ok(json!({ "status": "pending", "approvalId": id }));
                    }
                    tokio::time::sleep((deadline - now).min(Duration::from_millis(500))).await;
                }
                rex_auth::ApprovalClaim::Denied => {
                    return Ok(json!({ "status": "denied", "approvalId": id }));
                }
                rex_auth::ApprovalClaim::Expired => {
                    return Ok(json!({ "status": "expired", "approvalId": id }));
                }
                rex_auth::ApprovalClaim::Approved(record) => {
                    return self.run_approved(*record).await;
                }
            }
        }
    }

    async fn run_approved(&self, record: rex_auth::ApprovalRecord) -> Result<Value, String> {
        let op = self
            .catalog
            .iter()
            .find(|o| o.name == record.operation)
            .ok_or("RexInvalidResponse: approved operation is no longer available")?;
        if record.remember
            && let Some(session) = &record.session_id
        {
            self.policy
                .ownership()
                .record_session(&self.principal.id, &record.host, session);
        }
        let mut entry = AuditEntry::from_decision(
            &self.principal,
            &ActionRequest {
                operation: op.name,
                required_scope: op.scope,
                is_mutation: op.is_mutation,
                host: &record.host,
                session_id: record.session_id.as_deref(),
                session_label: None,
                block_id: record.block_id.as_deref(),
            },
            None,
        );
        entry.decision = "approved";
        entry.reason = Some(format!("approval {}", record.id));
        self.policy.audit().record(entry);
        let mut runner = self.clone();
        runner.approved_op = Some(op.name);
        let outcome = Box::pin(runner.dispatch(op.name, record.arguments)).await;
        Ok(match outcome {
            Ok(result) => {
                json!({ "status": "approved", "approvalId": record.id, "result": result })
            }
            Err(error) => json!({ "status": "approved", "approvalId": record.id, "error": error }),
        })
    }

    async fn dispatch_request(
        &self,
        op: &OperationSpec,
        mut obj: Map<String, Value>,
        action: &ActionRequest<'_>,
        requested_host: Option<&str>,
        timeout: Option<Duration>,
    ) -> Result<Value, String> {
        let host = action.host;
        if let Some(grant) = &self.credential
            && !grant.is_active().await
        {
            return Err("PolicyDenied: credential is no longer active".into());
        }
        let session_label = if let Some(sid) = action.session_id
            && self.principal.policy.sessions.prefixes().is_some()
            && self.principal.policy.hosts.allows(host)
            && self.principal.policy.has_scope(op.scope)
        {
            self.current_session_label(host, sid, timeout).await
        } else {
            None
        };
        if requested_host.is_none() && matches!(op.name, "webhooks_list" | "webhooks_unsubscribe") {
            if !self.principal.policy.has_scope(op.scope) {
                return Err(format!(
                    "PolicyDenied: missing required scope {}",
                    op.scope.as_str()
                ));
            }
        } else if let Err(e) = self.policy.check(
            &self.principal,
            &ActionRequest {
                session_label: session_label.as_deref(),
                ..*action
            },
        ) && !self.waived(op.name)
        {
            return Err(format!("PolicyDenied: {e}"));
        }
        let rule = &self.principal.policy.sessions;
        let restricted = rule != &SessionRule::All;
        let confined_read = rule.prefixes().is_some()
            || (rule.requires_ownership() && !self.principal.policy.allow_read_unowned);
        if restricted
            && matches!(
                op.name,
                "api_call"
                    | "clients_perform"
                    | "server_stop"
                    | "server_reloadConfig"
                    | "tunnels_forward"
            )
            && !self.waived(op.name)
        {
            return Err("PolicyDenied: host-wide control requires unrestricted sessions".into());
        }
        if confined_read && op.name == "clients_list" && !self.waived(op.name) {
            return Err(
                "PolicyDenied: listing global client attachments requires unrestricted reads"
                    .into(),
            );
        }
        let requires_session = op.input_schema["required"]
            .as_array()
            .is_some_and(|keys| keys.iter().any(|k| k == "sessionId"));
        if action.session_id.is_none_or(str::is_empty) {
            if confined_read && op.name == "events_waitFor" && !self.waived(op.name) {
                return Err("PolicyDenied: a confined event wait requires sessionId".into());
            }
            if requires_session {
                return Err("RexInvalidInput: sessionId is required for this operation".into());
            }
        }
        if matches!(op.name, "sessions_create" | "sessions_setLabel")
            && let Some(prefixes) = rule.prefixes()
            && !obj
                .get("label")
                .and_then(Value::as_str)
                .is_some_and(|label| prefixes.iter().any(|p| label.starts_with(p)))
            && !self.waived(op.name)
        {
            return Err("PolicyDenied: new session label is outside the allowed prefixes".into());
        }
        if matches!(
            op.name,
            "blocks_splitBeside" | "sessions_create" | "windows_create"
        ) && (obj.get("command").is_some_and(|v| !v.is_null())
            || ["layout", "initialWindows", "initial_windows"]
                .iter()
                .filter_map(|k| obj.get(*k))
                .any(contains_command))
            && !self.principal.policy.has_scope(rex_policy::Scope::RexWrite)
            && !self.waived(op.name)
        {
            return Err("PolicyDenied: launching a command requires rex:write".into());
        }
        if op.name == "approvals_wait" {
            return self.wait_for_approval(&obj).await;
        }
        if op.name == "tunnels_list" {
            return Ok(self.forwards.list(&self.principal.id));
        }
        if op.name == "tunnels_close" {
            let id = req_str(&obj, "forwardId", "forward_id")?;
            return self.forwards.close(&self.principal.id, id).await;
        }
        if op.name == "webhooks_list" {
            let subs = self
                .webhooks
                .list_for(&self.principal, requested_host)
                .await;
            return Ok(json!({ "webhooks": subs }));
        }
        if op.name == "webhooks_unsubscribe" {
            let id = req_str(&obj, "id", "id")?;
            let removed = self
                .webhooks
                .unsubscribe_for(&self.principal, requested_host, id)
                .await?;
            return Ok(json!({ "unsubscribed": removed, "id": id }));
        }

        let client = self
            .pool
            .client_for(Some(host))
            .await
            .map_err(|e| e.to_string())?;

        if op.name == "webhooks_subscribe" {
            let host = host.to_owned();
            let request: SubscribeRequest = serde_json::from_value(Value::Object(obj))
                .map_err(|e| format!("RexInvalidInput: invalid webhook request: {e}"))?;
            let registration_timeout = timeout.unwrap_or(client.control().config().request_timeout);
            let resp = tokio::time::timeout(
                registration_timeout,
                self.webhooks.subscribe_with_credential(
                    self.principal.clone(),
                    self.policy.clone(),
                    client,
                    host,
                    request,
                    self.credential.clone(),
                ),
            )
            .await
            .map_err(|_| "RexRequestTimeout: webhook registration timed out")??;
            return serde_json::to_value(resp).map_err(|e| e.to_string());
        }

        match op.name {
            "tunnels_fetch" => {
                let sid = req_str(&obj, "sessionId", "session_id")?;
                return crate::tunnels::fetch(client, sid, &obj).await;
            }
            "tunnels_forward" => {
                let sid = req_str(&obj, "sessionId", "session_id")?;
                return self
                    .forwards
                    .open(client, &self.principal.id, host, sid, &obj)
                    .await;
            }
            "terminals_follow" => {
                let sid = req_str(&obj, "sessionId", "session_id")?;
                let bid = req_str(&obj, "blockId", "block_id")?;
                let cursor = obj.get("cursor").and_then(Value::as_str);
                let max_lines = obj
                    .get("maxLines")
                    .and_then(Value::as_u64)
                    .map_or(200, |n| n as usize);
                let max_bytes = obj
                    .get("maxBytes")
                    .and_then(Value::as_u64)
                    .map(|n| n as usize);
                let wait_ms = obj.get("timeoutMs").and_then(Value::as_u64).unwrap_or(0);
                let followed = client
                    .follow(
                        sid,
                        bid,
                        cursor,
                        max_lines,
                        max_bytes,
                        Duration::from_millis(wait_ms.min(600_000)),
                    )
                    .await
                    .map_err(|e| e.to_string())?;
                return serde_json::to_value(followed).map_err(|e| e.to_string());
            }
            _ => {}
        }

        let response = match op.kind {
            OperationKind::ControlMethod(method) => {
                obj.remove("host");
                obj.remove("requestTimeoutMs");
                let payload_opt = (!obj.is_empty()).then_some(Value::Object(obj));
                client
                    .call(method, payload_opt, timeout)
                    .await
                    .map_err(|e| e.to_string())
            }
            OperationKind::BlockMethod(short_method) => {
                let sid = req_str(&obj, "sessionId", "session_id")?;
                let bid = req_str(&obj, "blockId", "block_id")?;
                let inner = to_snake_payload(
                    &obj,
                    &[
                        "host",
                        "requestTimeoutMs",
                        "sessionId",
                        "session_id",
                        "blockId",
                        "block_id",
                    ],
                );
                let args_opt = (!inner.is_empty()).then_some(Value::Object(inner));
                client
                    .call_block_method(sid, bid, short_method, args_opt, timeout)
                    .await
                    .map_err(|e| e.to_string())
            }
            OperationKind::Composed => {
                self.dispatch_composed(op.name, host, &client, &obj, timeout)
                    .await
            }
        }?;
        if confined_read
            && matches!(
                op.name,
                "sessions_list" | "targets_resolve" | "targets_sessionForBlock"
            )
        {
            return self
                .filter_discovery(action, &client, response, timeout)
                .await;
        }
        if op.name == "events_waitFor"
            && let Some(sid) = action.session_id
            && rule.prefixes().is_some()
            && response.get("event").is_some()
            && !self.waived(op.name)
        {
            let label = self.current_session_label(host, sid, timeout).await;
            self.policy
                .check(
                    &self.principal,
                    &ActionRequest {
                        session_label: label.as_deref(),
                        ..*action
                    },
                )
                .map_err(|e| format!("PolicyDenied: {e}"))?;
        }
        Ok(response)
    }

    async fn filter_discovery(
        &self,
        action: &ActionRequest<'_>,
        client: &rex_client::RexHostClient,
        response: Value,
        timeout: Option<Duration>,
    ) -> Result<Value, String> {
        let permitted = |session: &Value| {
            session["session_id"].as_str().is_some_and(|sid| {
                self.policy
                    .check(
                        &self.principal,
                        &ActionRequest {
                            session_id: Some(sid),
                            session_label: session["label"].as_str(),
                            ..*action
                        },
                    )
                    .is_ok()
            })
        };
        if action.operation == "sessions_list" {
            let rows: Vec<_> = response["sessions"]
                .as_array()
                .into_iter()
                .flatten()
                .filter(|s| permitted(s))
                .collect();
            return Ok(json!({"sessions": rows}));
        }
        let list = client
            .call("session.list", None, timeout)
            .await
            .map_err(|e| e.to_string())?;
        let allowed: std::collections::HashSet<_> = list["sessions"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|s| permitted(s))
            .filter_map(|s| s["session_id"].as_str())
            .collect();
        if action.operation == "targets_sessionForBlock" {
            return Ok(
                json!({"sessionId":response["sessionId"].as_str().filter(|id| allowed.contains(id))}),
            );
        }
        let mut results = Vec::new();
        for result in response["results"].as_array().into_iter().flatten() {
            let target_key = if result.get("match").is_some() {
                "match"
            } else {
                "target"
            };
            let matches: Vec<_> = result
                .get(target_key)
                .into_iter()
                .chain(result["candidates"].as_array().into_iter().flatten())
                .filter(|candidate| {
                    candidate["session_id"]
                        .as_str()
                        .is_some_and(|id| allowed.contains(id))
                })
                .collect();
            results.push(match matches.as_slice() {
                [] => json!({"query":result["query"], "status":"not_found"}),
                [target] => {
                    json!({"query":result["query"], "status":"resolved", (target_key):target})
                }
                _ => json!({"query":result["query"], "status":"ambiguous", "candidates":matches}),
            });
        }
        Ok(json!({"results":results}))
    }

    /// Prefix checks use the current server label. A lookup failure leaves the target unauthorized.
    async fn current_session_label(
        &self,
        host: &str,
        sid: &str,
        timeout: Option<Duration>,
    ) -> Option<String> {
        let client = self.pool.client_for(Some(host)).await.ok()?;
        let sessions = client.call("session.list", None, timeout).await.ok()?;
        sessions
            .get("sessions")?
            .as_array()?
            .iter()
            .find(|s| s.get("session_id").and_then(Value::as_str) == Some(sid))?
            .get("label")?
            .as_str()
            .map(str::to_owned)
    }

    async fn dispatch_composed(
        &self,
        name: &str,
        host: &str,
        client: &rex_client::RexHostClient,
        obj: &Map<String, Value>,
        timeout: Option<Duration>,
    ) -> Result<Value, String> {
        match name {
            "sessions_create" => {
                let mut payload = to_snake_payload(obj, &["host", "requestTimeoutMs", "cwd"]);
                if let Some(cwd) = obj.get("cwd").and_then(Value::as_str)
                    && !payload.contains_key("initial_windows")
                {
                    payload.insert(
                        "initial_windows".to_owned(),
                        json!([{
                            "layout": {
                                "block": {
                                    "flavor": "com.superlogical.terminal.shell",
                                    "options": { "cwd": cwd }
                                }
                            }
                        }]),
                    );
                }
                let res = client
                    .call("session.create", Some(Value::Object(payload)), timeout)
                    .await
                    .map_err(|e| e.to_string())?;
                if let Some(created_id) = res.get("session_id").and_then(Value::as_str) {
                    self.policy
                        .ownership()
                        .record_session(&self.principal.id, host, created_id);
                }
                Ok(res)
            }
            "blocks_splitBeside" => {
                let sid = req_str(obj, "sessionId", "session_id")?;
                let placement = req_str(obj, "placement", "placement")?;
                let (direction, side) = match placement {
                    "right" => ("horizontal", "after"),
                    "left" => ("horizontal", "before"),
                    "below" => ("vertical", "after"),
                    "above" => ("vertical", "before"),
                    other => {
                        return Err(format!(
                            "RexInvalidInput: placement `{other}` must be right|left|above|below"
                        ));
                    }
                };
                let layout = if let Some(explicit) = obj.get("layout") {
                    explicit.clone()
                } else {
                    let mut opts = Map::new();
                    if let Some(cwd) = obj.get("cwd").and_then(Value::as_str) {
                        opts.insert("cwd".to_owned(), Value::String(cwd.to_owned()));
                    }
                    if let Some(cmd) = obj.get("command") {
                        opts.insert("command".to_owned(), cmd.clone());
                    }
                    let mut block = json!({
                        "flavor": "com.superlogical.terminal.shell",
                    });
                    if let Some(label) = obj.get("label").and_then(Value::as_str) {
                        block["label"] = Value::String(label.to_owned());
                    }
                    if !opts.is_empty() {
                        block["options"] = Value::Object(opts);
                    }
                    json!({ "block": block })
                };
                let mut payload = json!({
                    "session_id": sid,
                    "direction": direction,
                    "side": side,
                    "layout": layout,
                });
                if let Some(anchor) = obj
                    .get("anchorId")
                    .or_else(|| obj.get("anchor_id"))
                    .and_then(Value::as_str)
                {
                    payload["anchor_id"] = Value::String(anchor.to_owned());
                }
                if let Some(wid) = obj
                    .get("windowId")
                    .or_else(|| obj.get("window_id"))
                    .and_then(Value::as_str)
                {
                    payload["window_id"] = Value::String(wid.to_owned());
                }
                if let Some(ratio) = obj.get("ratio") {
                    payload["ratio"] = ratio.clone();
                }
                if let Some(focus) = obj.get("focus") {
                    payload["focus"] = focus.clone();
                }
                client
                    .call("session.new_split", Some(payload), timeout)
                    .await
                    .map_err(|e| e.to_string())
            }
            "terminals_mark" => {
                let sid = req_str(obj, "sessionId", "session_id")?;
                let bid = req_str(obj, "blockId", "block_id")?;
                let mark_id = client
                    .mark(sid, bid, timeout)
                    .await
                    .map_err(|e| e.to_string())?;
                Ok(json!({ "markId": mark_id }))
            }
            "terminals_writeLine" => {
                let sid = req_str(obj, "sessionId", "session_id")?;
                let bid = req_str(obj, "blockId", "block_id")?;
                let text = req_str(obj, "text", "text")?;
                let mark_id = client
                    .write_line(sid, bid, text, timeout)
                    .await
                    .map_err(|e| e.to_string())?;
                Ok(json!({ "markId": mark_id }))
            }
            "terminals_waitForOutput" => {
                let sid = req_str(obj, "sessionId", "session_id")?;
                let bid = req_str(obj, "blockId", "block_id")?;
                let pattern_val = obj
                    .get("match")
                    .ok_or_else(|| "RexInvalidInput: missing `match`".to_owned())?;
                let pattern: OutputPattern = serde_json::from_value(pattern_val.clone())
                    .map_err(|e| format!("RexInvalidInput: invalid `match`: {e}"))?;
                let since = obj.get("since").and_then(Value::as_str);
                let lines = obj.get("lines").and_then(Value::as_u64).map(|n| n as usize);
                let wait_ms = req_u64(obj, "timeoutMs")?;
                match client
                    .wait_for_output(
                        sid,
                        bid,
                        &pattern,
                        since,
                        lines,
                        Duration::from_millis(wait_ms),
                    )
                    .await
                {
                    Ok(Some(found)) => Ok(json!({ "timedOut": false, "match": found })),
                    Ok(None) => Ok(json!({ "timedOut": true })),
                    Err(e) => Err(e.to_string()),
                }
            }
            "terminals_waitForQuiet" => {
                let sid = req_str(obj, "sessionId", "session_id")?;
                let bid = req_str(obj, "blockId", "block_id")?;
                let quiet_ms = req_u64(obj, "quietForMs")?;
                let wait_ms = req_u64(obj, "timeoutMs")?;
                match client
                    .wait_for_quiet(
                        sid,
                        bid,
                        Duration::from_millis(quiet_ms),
                        Duration::from_millis(wait_ms),
                    )
                    .await
                {
                    Ok(true) => Ok(json!({ "timedOut": false, "quiet": true })),
                    Ok(false) => Ok(json!({ "timedOut": true })),
                    Err(e) => Err(e.to_string()),
                }
            }
            "terminals_waitForExit" => {
                let sid = req_str(obj, "sessionId", "session_id")?;
                let bid = req_str(obj, "blockId", "block_id")?;
                let wait_ms = req_u64(obj, "timeoutMs")?;
                match client
                    .wait_for_exit(sid, bid, Duration::from_millis(wait_ms))
                    .await
                {
                    Ok(Some(code)) => Ok(json!({
                        "timedOut": false,
                        "exit": { "exitCode": code, "error": null }
                    })),
                    Ok(None) => Ok(json!({ "timedOut": true })),
                    Err(e) => Err(e.to_string()),
                }
            }
            "terminals_readTail" => {
                let sid = req_str(obj, "sessionId", "session_id")?;
                let bid = req_str(obj, "blockId", "block_id")?;
                let max_bytes = obj
                    .get("maxBytes")
                    .and_then(Value::as_u64)
                    .map(|n| n as usize);
                let text = client
                    .read_tail(sid, bid, max_bytes, timeout)
                    .await
                    .map_err(|e| e.to_string())?;
                Ok(json!({
                    "lines": text.line_strings(),
                    "truncated": text.truncated,
                }))
            }
            "terminals_read" => {
                let sid = req_str(obj, "sessionId", "session_id")?;
                let bid = req_str(obj, "blockId", "block_id")?;
                let args = to_snake_payload(
                    obj,
                    &[
                        "host",
                        "requestTimeoutMs",
                        "sessionId",
                        "session_id",
                        "blockId",
                        "block_id",
                    ],
                );
                let args_opt = (!args.is_empty()).then_some(Value::Object(args));
                let content = client
                    .read_full(sid, bid, args_opt, timeout)
                    .await
                    .map_err(|e| e.to_string())?;
                Ok(Value::String(content))
            }
            "terminals_readFile" | "terminals_pasteFiles" => {
                let target = crate::files::Target {
                    owner: &self.principal.id,
                    host,
                    session: req_str(obj, "sessionId", "session_id")?,
                    block: req_str(obj, "blockId", "block_id")?,
                };
                if name == "terminals_readFile" {
                    self.files.read(client, target, obj, timeout).await
                } else {
                    self.files.paste(client, target, obj, timeout).await
                }
            }
            "events_waitFor" => {
                let ev_type = obj.get("type").and_then(Value::as_str);
                let sid = obj
                    .get("sessionId")
                    .or_else(|| obj.get("session_id"))
                    .and_then(Value::as_str);
                let bid = obj
                    .get("blockId")
                    .or_else(|| obj.get("block_id"))
                    .and_then(Value::as_str);
                let wait_ms = req_u64(obj, "timeoutMs")?;
                match client
                    .wait_for_event(ev_type, sid, bid, Duration::from_millis(wait_ms))
                    .await
                {
                    Ok(Some(ev)) => Ok(json!({ "timedOut": false, "event": ev })),
                    Ok(None) => Ok(json!({ "timedOut": true })),
                    Err(e) => Err(e.to_string()),
                }
            }
            "targets_sessionForBlock" => {
                let bid = req_str(obj, "blockId", "block_id")?;
                let sid = client
                    .session_for_block(bid)
                    .await
                    .map_err(|e| e.to_string())?;
                Ok(json!({ "sessionId": sid }))
            }
            "api_call" => {
                let method = req_str(obj, "method", "method")?;
                let payload = obj.get("payload").cloned();
                client
                    .call(method, payload, timeout)
                    .await
                    .map_err(|e| e.to_string())
            }
            other => {
                Err(RexError::InvalidInput(format!("unhandled operation `{other}`")).to_string())
            }
        }
    }
}

impl ToolDispatcher for RexDispatcher {
    fn call(
        &self,
        name: String,
        args: Value,
    ) -> Pin<Box<dyn Future<Output = Result<Value, String>> + Send + '_>> {
        Box::pin(async move { self.dispatch(&name, args).await })
    }

    fn search(
        &self,
        args: Value,
    ) -> Pin<Box<dyn Future<Output = Result<Value, String>> + Send + '_>> {
        Box::pin(async move {
            if let Some(grant) = &self.credential
                && !grant.is_active().await
            {
                return Err("PolicyDenied: credential is no longer active".into());
            }
            Ok(self.run_search(args).await)
        })
    }

    fn describe(&self, name: &str) -> Value {
        self.run_describe(name)
    }
}

fn req_str<'a>(obj: &'a Map<String, Value>, camel: &str, snake: &str) -> Result<&'a str, String> {
    obj.get(camel)
        .or_else(|| obj.get(snake))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| format!("RexInvalidInput: missing required string `{camel}`"))
}

fn req_u64(obj: &Map<String, Value>, key: &str) -> Result<u64, String> {
    obj.get(key)
        .and_then(|v| {
            v.as_u64().or_else(|| {
                v.as_f64()
                    .filter(|f| f.is_finite() && *f >= 0.0 && f.fract() == 0.0)
                    .map(|f| f as u64)
            })
        })
        .map(|n| n.min(600_000))
        .ok_or_else(|| format!("RexInvalidInput: missing required non-negative integer `{key}`"))
}

fn contains_command(value: &Value) -> bool {
    match value {
        Value::Object(obj) => obj.contains_key("command") || obj.values().any(contains_command),
        Value::Array(items) => items.iter().any(contains_command),
        _ => false,
    }
}

fn to_snake_payload(obj: &Map<String, Value>, skip: &[&str]) -> Map<String, Value> {
    let mut out = Map::new();
    for (k, v) in obj {
        if skip.contains(&k.as_str()) {
            continue;
        }
        out.insert(camel_to_snake(k), v.clone());
    }
    out
}

fn camel_to_snake(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 4);
    for (idx, ch) in input.chars().enumerate() {
        if ch.is_ascii_uppercase() {
            if idx > 0 {
                out.push('_');
            }
            out.push(ch.to_ascii_lowercase());
        } else {
            out.push(ch);
        }
    }
    out
}
