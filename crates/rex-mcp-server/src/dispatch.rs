use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use rex_auth::VerifiedCredential;
use rex_client::{AmbientContext, RexRuntimePool};
use rex_codemode::{ToolDispatcher, ToolFailure};
use rex_policy::{ActionRequest, AuditEntry, PolicyEngine, Principal, SessionRule};
use serde_json::{Map, Value, json};

use crate::catalog::{OperationKind, OperationSpec, describe_operation, search_operations};
use crate::error::{ErrorCode, ToolError};
use crate::schema::{Bool, RexResponse};
use crate::tools::{self as t, Wait, emit, parse_input};
use crate::webhooks::WebhookBroker;

const INACTIVE_CREDENTIAL: &str = "credential is no longer active";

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

    pub async fn run_search(&self, args: Value) -> Result<Value, ToolError> {
        let args: t::SearchArgs = match args {
            // `rex_search("terminals")` is a natural way to write a search.
            Value::String(query) => t::SearchArgs {
                query: Some(query),
                ..Default::default()
            },
            Value::Null => t::SearchArgs::default(),
            args => serde_json::from_value(args)
                .map_err(|e| ToolError::invalid_input(format!("rex_search: {e}")))?,
        };
        let query = args.query.as_deref();
        let namespace = args.namespace.as_deref();
        let limit = args.limit;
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
        Ok(search_operations(
            &self.catalog,
            &self.principal,
            query,
            namespace,
            limit,
            here,
        ))
    }

    /// The full description, with every error code, as `describeTool(name)` returns it.
    pub fn run_describe(&self, name: &str) -> Value {
        describe_operation(&self.catalog, &self.principal, name, false)
    }

    /// The description `rex_describe` returns: the shared error codes are listed once per
    /// response rather than in every tool.
    pub fn run_describe_compact(&self, name: &str) -> Value {
        describe_operation(&self.catalog, &self.principal, name, true)
    }

    /// Authorizes and executes a single Rex operation by name (`rex_<op>` or `<op>`).
    pub async fn dispatch(&self, raw_name: &str, args: Value) -> Result<Value, ToolError> {
        let bare = raw_name.strip_prefix("rex_").unwrap_or(raw_name);
        let op = self
            .catalog
            .iter()
            .find(|o| o.name == bare)
            .ok_or_else(|| {
                let near = crate::suggest::similar(
                    bare,
                    self.catalog
                        .iter()
                        .filter(|o| self.principal.policy.has_scope(o.scope))
                        .map(|o| o.name),
                );
                let near: Vec<String> = near.iter().map(|n| format!("rex_{n}")).collect();
                let near: Vec<&str> = near.iter().map(String::as_str).collect();
                ToolError::invalid_input(format!(
                    "unknown operation `{raw_name}`{}",
                    crate::suggest::did_you_mean(&near)
                ))
            })?;
        // One canonical camelCase map feeds the permission checks, the approval record and the
        // handler, so no alias can name a different target than the one that was authorized.
        let mut obj = match args {
            Value::Object(fields) => t::normalize_args(op.name, fields)?,
            _ => Map::new(),
        };
        let requested_host = obj
            .get("host")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        let host = requested_host.as_deref().unwrap_or("local");
        // Labels, window positions and ID suffixes become full IDs before anything reads the
        // targets, so the permission check, the audit log, an approval record and the handler
        // all see the same ID, and a label renamed later can't redirect an approved call.
        let resolve_timeout = obj
            .get("requestTimeoutMs")
            .and_then(|ms| serde_json::from_value::<crate::schema::Millis>(ms.clone()).ok())
            .map(crate::schema::Millis::duration);
        if let Err(error) = self
            .resolve_targets(op, host, &mut obj, resolve_timeout)
            .await
        {
            // Record it like any other refused call, with the targets as the caller named them.
            let action = ActionRequest {
                operation: op.name,
                required_scope: op.scope,
                is_mutation: op.is_mutation,
                host,
                session_id: obj.get("sessionId").and_then(Value::as_str),
                session_label: None,
                block_id: obj.get("blockId").and_then(Value::as_str),
            };
            let mut audit = AuditEntry::from_decision(&self.principal, &action, None);
            audit.decision = "deny";
            audit.reason = Some(error.to_string());
            self.policy.audit().record(audit);
            return Err(error);
        }
        let original_args = self.can_escalate(op).then(|| Value::Object(obj.clone()));
        // Read the deadline the way the typed `CallOptions` does (aliases, whole floats), and keep
        // both spellings out of payloads forwarded to Rex.
        // Read the deadline the way the typed `CallOptions` does (whole floats too), and keep it
        // out of payloads forwarded to Rex.
        let timeout = match obj.remove("requestTimeoutMs") {
            None | Some(Value::Null) => None,
            Some(ms) => {
                let ms: crate::schema::Millis = serde_json::from_value(ms).map_err(|e| {
                    ToolError::invalid_input(format!("{raw_name}: requestTimeoutMs: {e}"))
                })?;
                Some(ms.duration())
            }
        };
        // For raw calls the actual target is nested in the snake_case payload Rex receives.
        let target_id = |camel: &str, snake: &str| {
            let value = if op.name == "api_call" {
                obj.get("payload").and_then(|p| p.get(snake))
            } else {
                obj.get(camel)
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
            (Err(denial), Some(args))
                if denial.is(ErrorCode::PolicyDenied) && denial.message != INACTIVE_CREDENTIAL =>
            {
                audit.decision = "approval_required";
                audit.reason = Some(denial.to_string());
                self.policy.audit().record(audit);
                return self.request_approval(op, &action, args, denial).await;
            }
            (result, _) => result,
        };
        if let Err(error) = &result
            && (error.is(ErrorCode::PolicyDenied)
                || (error.is(ErrorCode::RexInvalidInput)
                    && error.message == "unknown or expired download cursor")
                || (op.name == t::WebhooksSubscribe::NAME && error.is(ErrorCode::RexRefused)))
        {
            audit.decision = "deny";
            audit.reason = Some(error.to_string());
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
        denial: ToolError,
    ) -> Result<Value, ToolError> {
        let Some(store) = self.approvals.clone() else {
            return Err(denial);
        };
        let reason = denial.to_string();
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
            Err(e) => {
                return Err(ToolError::denied(format!(
                    "{} (approval request failed: {e})",
                    denial.message
                )));
            }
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
        let mut error = ToolError::new(ErrorCode::ApprovalRequired, pending.to_string());
        if let Value::Object(details) = pending {
            error.details = details;
        }
        Err(error)
    }

    /// Waits for the owner's decision on an approval request and runs the call once if approved.
    async fn wait_for_approval(
        &self,
        args: t::ApprovalWaitArgs,
    ) -> Result<t::ApprovalWaitResult, ToolError> {
        let store = self.approvals.clone().ok_or_else(|| {
            ToolError::new(
                ErrorCode::RexNotSupported,
                "approvals are not enabled on this server",
            )
        })?;
        let id = args.approval_id.0;
        let wait = args.timeout_ms.unwrap_or_default().duration();
        let deadline = tokio::time::Instant::now() + wait;
        loop {
            let (claim_id, principal) = (id.clone(), self.principal.id.clone());
            let claim = store
                .run_blocking(move |s| s.claim_approval(&claim_id, &principal))
                .await
                .map_err(|e| match e {
                    rex_auth::AuthError::NotFound(_) => {
                        ToolError::invalid_input("unknown approvalId")
                    }
                    other => ToolError::invalid_input(other.to_string()),
                })?;
            match claim {
                rex_auth::ApprovalClaim::Pending => {
                    let now = tokio::time::Instant::now();
                    if now >= deadline {
                        return Ok(t::ApprovalWaitResult::Pending { approval_id: id });
                    }
                    tokio::time::sleep((deadline - now).min(Duration::from_millis(500))).await;
                }
                rex_auth::ApprovalClaim::Denied => {
                    return Ok(t::ApprovalWaitResult::Denied { approval_id: id });
                }
                rex_auth::ApprovalClaim::Expired => {
                    return Ok(t::ApprovalWaitResult::Expired { approval_id: id });
                }
                rex_auth::ApprovalClaim::Approved(record) => {
                    return self.run_approved(*record).await;
                }
            }
        }
    }

    async fn run_approved(
        &self,
        record: rex_auth::ApprovalRecord,
    ) -> Result<t::ApprovalWaitResult, ToolError> {
        let op = self
            .catalog
            .iter()
            .find(|o| o.name == record.operation)
            .ok_or_else(|| {
                ToolError::new(
                    ErrorCode::RexInvalidResponse,
                    "approved operation is no longer available",
                )
            })?;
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
        let (result, error, failure) = match outcome {
            Ok(result) => (Some(result), None, None),
            Err(e) => (None, Some(e.to_string()), Some(e.to_json())),
        };
        Ok(t::ApprovalWaitResult::Approved {
            approval_id: record.id,
            result,
            error,
            failure,
        })
    }

    async fn dispatch_request(
        &self,
        op: &OperationSpec,
        obj: Map<String, Value>,
        action: &ActionRequest<'_>,
        requested_host: Option<&str>,
        timeout: Option<Duration>,
    ) -> Result<Value, ToolError> {
        let host = action.host;
        if let Some(grant) = &self.credential
            && !grant.is_active().await
        {
            return Err(ToolError::denied(INACTIVE_CREDENTIAL));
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
                return Err(ToolError::denied(format!(
                    "missing required scope {}",
                    op.scope.as_str()
                )));
            }
        } else if let Err(e) = self.policy.check(
            &self.principal,
            &ActionRequest {
                session_label: session_label.as_deref(),
                ..*action
            },
        ) && !self.waived(op.name)
        {
            return Err(ToolError::denied(e.to_string()));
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
                    | "hosts_put"
                    | "hosts_remove"
            )
            && !self.waived(op.name)
        {
            return Err(ToolError::denied(
                "host-wide control requires unrestricted sessions",
            ));
        }
        if confined_read && op.name == "clients_list" && !self.waived(op.name) {
            return Err(ToolError::denied(
                "listing global client attachments requires unrestricted reads",
            ));
        }
        let requires_session = op.requires("sessionId");
        if action.session_id.is_none_or(str::is_empty) {
            if confined_read && op.name == "events_waitFor" && !self.waived(op.name) {
                return Err(ToolError::denied(
                    "a confined event wait requires sessionId",
                ));
            }
            if requires_session {
                return Err(ToolError::invalid_input(
                    "sessionId is required for this operation",
                ));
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
            return Err(ToolError::denied(
                "new session label is outside the allowed prefixes",
            ));
        }
        // Starting a program, or typing into a new terminal, is writing to it.
        if matches!(
            op.name,
            "blocks_splitBeside" | "sessions_create" | "windows_create" | "layers_create"
        ) && (TERMINAL_PROGRAM_KEYS
            .iter()
            .any(|k| obj.get(*k).is_some_and(|v| !v.is_null()))
            || ["layout", "initialWindows", "initial_windows"]
                .iter()
                .filter_map(|k| obj.get(*k))
                .any(contains_command))
            && !self.principal.policy.has_scope(rex_policy::Scope::RexWrite)
            && !self.waived(op.name)
        {
            return Err(ToolError::denied("launching a command requires rex:write"));
        }
        // `terminals_run` needs rex:write for its scope and opens a pane, which is layout.
        if op.name == t::TerminalsRun::NAME
            && !self
                .principal
                .policy
                .has_scope(rex_policy::Scope::RexLayout)
            && !self.waived(op.name)
        {
            return Err(ToolError::denied("opening a pane requires rex:layout"));
        }
        // Permission checks above run on the raw arguments, so a denied caller sees
        // PolicyDenied (and can ask for approval) before any argument is parsed.
        match op.name {
            t::ApprovalsWait::NAME => {
                let args = parse_input::<t::ApprovalsWait>(&obj)?;
                return emit::<t::ApprovalsWait>(self.wait_for_approval(args).await?);
            }
            t::TunnelsList::NAME => {
                parse_input::<t::TunnelsList>(&obj)?;
                return emit::<t::TunnelsList>(self.forwards.list(&self.principal.id));
            }
            t::TunnelsClose::NAME => {
                let args = parse_input::<t::TunnelsClose>(&obj)?;
                let closed = self
                    .forwards
                    .close(&self.principal.id, &args.forward_id)
                    .await?;
                return emit::<t::TunnelsClose>(closed);
            }
            t::WebhooksList::NAME => {
                parse_input::<t::WebhooksList>(&obj)?;
                let webhooks = self
                    .webhooks
                    .list_for(&self.principal, requested_host)
                    .await;
                return emit::<t::WebhooksList>(t::WebhookList { webhooks });
            }
            t::WebhooksUnsubscribe::NAME => {
                let args = parse_input::<t::WebhooksUnsubscribe>(&obj)?;
                let unsubscribed = self
                    .webhooks
                    .unsubscribe_for(&self.principal, requested_host, &args.id)
                    .await?;
                return emit::<t::WebhooksUnsubscribe>(t::Unsubscribed {
                    unsubscribed,
                    id: args.id.0,
                });
            }
            _ => {}
        }

        let client = self.pool.client_for(Some(host)).await?;

        match op.name {
            t::WebhooksSubscribe::NAME => {
                let args = parse_input::<t::WebhooksSubscribe>(&obj)?;
                let registration_timeout =
                    timeout.unwrap_or(client.control().config().request_timeout);
                let resp = tokio::time::timeout(
                    registration_timeout,
                    self.webhooks.subscribe_with_credential(
                        self.principal.clone(),
                        self.policy.clone(),
                        client,
                        host.to_owned(),
                        args.request,
                        self.credential.clone(),
                    ),
                )
                .await
                .map_err(|_| {
                    ToolError::new(
                        ErrorCode::RexRequestTimeout,
                        "webhook registration timed out",
                    )
                })??;
                return emit::<t::WebhooksSubscribe>(resp);
            }
            t::TunnelsFetch::NAME => {
                let args = parse_input::<t::TunnelsFetch>(&obj)?;
                return emit::<t::TunnelsFetch>(crate::tunnels::fetch(client, &args).await?);
            }
            t::TunnelsForward::NAME => {
                let args = parse_input::<t::TunnelsForward>(&obj)?;
                let forward = self
                    .forwards
                    .open(client, &self.principal.id, host, &args)
                    .await?;
                return emit::<t::TunnelsForward>(forward);
            }
            t::TerminalsFollow::NAME => {
                let args = parse_input::<t::TerminalsFollow>(&obj)?;
                let followed = client
                    .follow(
                        &args.target.session_id,
                        &args.target.block_id,
                        args.cursor.as_deref(),
                        args.max_lines.unwrap_or(200),
                        args.max_bytes,
                        args.timeout_ms.unwrap_or_default().duration(),
                    )
                    .await?;
                return emit::<t::TerminalsFollow>(followed);
            }
            _ => {}
        }

        let response = match op.kind {
            OperationKind::ControlMethod(method) => {
                // Rex validates the payload too; this catches type errors with a clear message
                // and leaves undeclared fields to be forwarded as before.
                op.validate(&obj)?;
                let mut payload = to_snake_payload(&obj, &["host", "requestTimeoutMs"]);
                adapt_control_payload(op.name, &mut payload)?;
                let payload_opt = (!payload.is_empty()).then_some(Value::Object(payload));
                // Input events wait for the pane's input turn, like every other input.
                let turn = match (op.name, payload_opt.as_ref()) {
                    ("blocks_sendEvent", Some(p)) => match (
                        p.get("session_id").and_then(Value::as_str),
                        p.get("block_id").and_then(Value::as_str),
                    ) {
                        (Some(sid), Some(bid)) => Some(client.input_turn(sid, bid).await),
                        _ => None,
                    },
                    _ => None,
                };
                let res = client.call(method, payload_opt, timeout).await?;
                drop(turn);
                // Hosts named by label resolve through the local host list: drop the cached
                // routes when it changes.
                if method == "hosts.remove" && host == "local" {
                    self.pool.forget_host_labels().await;
                }
                res
            }
            OperationKind::BlockMethod(short_method) => {
                op.validate(&obj)?;
                let sid = req_str(&obj, "sessionId", "session_id")?;
                let bid = req_str(&obj, "blockId", "block_id")?;
                let mut inner = to_snake_payload(&obj, BLOCK_TARGET_KEYS);
                if op.name == "terminals_listDir"
                    && let Some(files) = inner.remove("include_files")
                    && !files.is_null()
                {
                    // Rex calls it `files`.
                    inner.insert("files".to_owned(), files);
                }
                let args_opt = (!inner.is_empty()).then_some(Value::Object(inner));
                // Typed text waits for the pane's input turn, like every other input.
                let _turn = if op.name == "terminals_write" {
                    Some(client.input_turn(sid, bid).await)
                } else {
                    None
                };
                client
                    .call_block_method(sid, bid, short_method, args_opt, timeout)
                    .await?
            }
            OperationKind::Composed => {
                self.dispatch_composed(op.name, host, &client, &obj, timeout)
                    .await?
            }
        };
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
                .map_err(|e| ToolError::denied(e.to_string()))?;
        }
        Ok(response)
    }

    async fn filter_discovery(
        &self,
        action: &ActionRequest<'_>,
        client: &rex_client::RexHostClient,
        response: Value,
        timeout: Option<Duration>,
    ) -> Result<Value, ToolError> {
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
        let list = client.call("session.list", None, timeout).await?;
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
    /// Rewrites `sessionId`, `windowId` and block arguments (`blockId`, `anchorId` and the like) that name their
    /// target by label, window position or ID suffix into full IDs, using Rex's `target.resolve`.
    ///
    /// A grant limited to some sessions only matches sessions it may use: a label of any other
    /// session reads as not found, so labels can't be used to learn what else exists.
    async fn resolve_targets(
        &self,
        op: &OperationSpec,
        host: &str,
        obj: &mut Map<String, Value>,
        timeout: Option<Duration>,
    ) -> Result<(), ToolError> {
        // Raw calls take Rex's own payload; webhook filters are checked by the broker.
        if matches!(op.name, "api_call" | "targets_resolve") {
            return Ok(());
        }
        let pending = |key: &str, prefixes: &[&str]| -> Option<String> {
            let value = obj.get(key)?.as_str()?.trim();
            (!value.is_empty() && !prefixes.iter().any(|p| value.starts_with(p)))
                .then(|| value.to_owned())
        };
        let session_query = pending("sessionId", &["session:"]);
        let block_queries: Vec<(&str, String)> = [
            ("blockId", pending("blockId", &["block:"])),
            ("anchorId", pending("anchorId", &["block:", "split:"])),
            ("anchorBlockId", pending("anchorBlockId", &["block:"])),
            ("otherBlockId", pending("otherBlockId", &["block:"])),
            ("beforeBlockId", pending("beforeBlockId", &["block:"])),
            ("afterBlockId", pending("afterBlockId", &["block:"])),
        ]
        .into_iter()
        .filter_map(|(key, q)| q.map(|q| (key, q)))
        .collect();
        let window_queries: Vec<(&str, String)> = [
            ("windowId", pending("windowId", &["window:"])),
            ("beforeWindowId", pending("beforeWindowId", &["window:"])),
        ]
        .into_iter()
        .filter_map(|(key, q)| q.map(|q| (key, q)))
        .collect();
        if session_query.is_none() && block_queries.is_empty() && window_queries.is_empty() {
            return Ok(());
        }
        // Resolving reads Rex, so only for a grant that could read this host at all.
        if !self.principal.policy.hosts.allows(host)
            || !self.principal.policy.has_scope(rex_policy::Scope::RexRead)
        {
            return Ok(());
        }
        if let Some(grant) = &self.credential
            && !grant.is_active().await
        {
            return Err(ToolError::denied(INACTIVE_CREDENTIAL));
        }
        let client = self.pool.client_for(Some(host)).await?;
        let resolve = |kind: &'static str, query: String, session: Option<String>| {
            let client = &client;
            async move {
                let mut payload = json!({ "kinds": [kind], "queries": [query] });
                if let Some(session) = session {
                    payload["scope"] = json!({ "session": session });
                }
                let res = client
                    .call("target.resolve", Some(payload), timeout)
                    .await?;
                Ok::<Value, ToolError>(res["results"][0].clone())
            }
        };

        if let Some(query) = session_query {
            let result = resolve("session", query.clone(), None).await?;
            let mut candidates: Vec<Value> = match result["status"].as_str() {
                Some("resolved") => vec![result["target"].clone()],
                Some("ambiguous") => result["candidates"].as_array().cloned().unwrap_or_default(),
                _ => Vec::new(),
            };
            candidates.retain(|c| self.may_use_session(op, host, c));
            let session_id = match candidates.as_slice() {
                [one] => one["session_id"].as_str().unwrap_or_default().to_owned(),
                [] => {
                    return Err(ToolError::new(
                        ErrorCode::RexSessionNotFound,
                        format!("no session matches `{query}`"),
                    ));
                }
                several => {
                    return Err(ToolError::invalid_input(format!(
                        "`{query}` matches several sessions; pass one of their IDs: {}",
                        describe_candidates(several, "session_id")
                    )));
                }
            };
            obj.insert("sessionId".to_owned(), Value::String(session_id));
        }

        let session = obj
            .get("sessionId")
            .and_then(Value::as_str)
            .map(str::to_owned);
        // Looking up a block or window reads the session, so a limited grant must be able to use
        // it first. Otherwise leave the names alone: the permission check denies the call, and no
        // lookup reveals what the session holds.
        if let Some(sid) = session.as_deref()
            && (!block_queries.is_empty() || !window_queries.is_empty())
            && self.principal.policy.sessions != SessionRule::All
        {
            let label = match self.principal.policy.sessions.prefixes() {
                Some(_) => self.current_session_label(host, sid, timeout).await,
                None => None,
            };
            if !self.may_use_session(op, host, &json!({ "session_id": sid, "label": label })) {
                // Denied without an approval request: a name resolved only after approval could
                // by then mean a different pane. With full IDs, the call can ask for approval.
                return Err(ToolError::denied(
                    "this grant may not look up names in that session; pass full block and window IDs",
                ));
            }
        }
        let lookups = block_queries
            .into_iter()
            .map(|(key, q)| (key, "block", "block_id", q))
            .chain(
                window_queries
                    .into_iter()
                    .map(|(key, q)| (key, "window", "window_id", q)),
            );
        for (key, kind, id_field, query) in lookups {
            // Blocks and windows are looked up inside the call's session; without one, Rex
            // reports the missing session itself.
            let Some(session) = session.clone() else {
                return Ok(());
            };
            let result = resolve(kind, query.clone(), Some(session)).await?;
            let id = match result["status"].as_str() {
                Some("resolved") => result["target"][id_field].as_str().map(str::to_owned),
                Some("ambiguous") => {
                    let candidates = result["candidates"].as_array().cloned().unwrap_or_default();
                    return Err(ToolError::invalid_input(format!(
                        "`{query}` matches several {kind}s; pass one of their IDs: {}",
                        describe_candidates(&candidates, id_field)
                    )));
                }
                _ => None,
            };
            let Some(id) = id else {
                return Err(ToolError::new(
                    ErrorCode::RexNotFound,
                    format!("no {kind} in the session matches `{query}`"),
                ));
            };
            obj.insert(key.to_owned(), Value::String(id));
        }
        Ok(())
    }

    /// Whether this grant may use the session `target.resolve` matched, for `op`.
    fn may_use_session(&self, op: &OperationSpec, host: &str, target: &Value) -> bool {
        if self.principal.policy.sessions == SessionRule::All {
            return true;
        }
        let Some(session_id) = target["session_id"].as_str() else {
            return false;
        };
        self.policy
            .check(
                &self.principal,
                &ActionRequest {
                    operation: op.name,
                    required_scope: rex_policy::Scope::RexRead,
                    is_mutation: false,
                    host,
                    session_id: Some(session_id),
                    session_label: target["label"].as_str(),
                    block_id: None,
                },
            )
            .is_ok()
    }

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

    /// `terminals_run`: open a pane that keeps its output after the program exits, wait for the
    /// exit, read the end of the output, then close the pane unless asked to keep it.
    async fn run_command(
        &self,
        host: &str,
        client: &rex_client::RexHostClient,
        args: t::RunArgs,
        timeout: Option<Duration>,
    ) -> Result<t::RunResult, ToolError> {
        let mut terminal = args.terminal;
        match (&args.script, &terminal.command) {
            (Some(script), None) => {
                terminal.command = Some(vec!["sh".into(), "-c".into(), script.clone()]);
            }
            (None, Some(_)) => {}
            _ => {
                return Err(ToolError::invalid_input(
                    "rex_terminals_run: pass exactly one of `command` and `script`",
                ));
            }
        }
        let keep_open = terminal.keep_open.unwrap_or(false);
        // Rex would close the pane when the program exits, taking its output with it.
        terminal.keep_open = Some(true);
        let layout = terminal.layout(args.label.as_deref());
        let focus = args.focus.unwrap_or(false);
        let session_id = args.session_id.to_string();

        let created = if args.new_window.unwrap_or(false) {
            let payload = json!({ "session_id": session_id, "layout": layout, "focus": focus });
            client
                .call("session.new_window", Some(payload), timeout)
                .await?
        } else {
            let anchor = match args.anchor_id {
                Some(anchor) => Some(anchor),
                None if host == "local" => {
                    let here = self.resolve_here().await;
                    (here["sessionId"].as_str() == Some(session_id.as_str()))
                        .then(|| here["blockId"].as_str().map(str::to_owned))
                        .flatten()
                }
                None => None,
            };
            let (direction, side) = args.placement.unwrap_or(t::Placement::Below).split();
            let mut payload = json!({
                "session_id": session_id,
                "direction": direction,
                "side": side,
                "layout": layout,
                "focus": focus,
            });
            if let Some(anchor) = anchor {
                payload["anchor_id"] = Value::String(anchor);
            }
            // `ratio` is the new pane's share; Rex's is the share of the left or top side.
            if let Some(ratio) = args.ratio {
                payload["ratio"] = json!(if side == "after" { 1.0 - ratio } else { ratio });
            }
            client
                .call("session.new_split", Some(payload), timeout)
                .await?
        };
        let block_id = created["block_ids"][0]
            .as_str()
            .ok_or_else(|| {
                ToolError::new(
                    ErrorCode::RexInvalidResponse,
                    "Rex created the pane but returned no block ID",
                )
            })?
            .to_owned();

        // From here the program may have run: an error names its pane, so the caller can look
        // at it or close it rather than run the command again.
        let in_pane = |e: rex_client::RexError| {
            let e = ToolError::from(e);
            let message = format!("{} (the command's pane is {block_id})", e.message);
            ToolError::new(e.code, message).with("blockId", block_id.clone())
        };
        let wait = args.timeout_ms.duration();
        // If this call is dropped before it finishes (a cancelled request, or a sibling call
        // that failed in a script), the pane would stay open: finish the job in the background.
        let mut tidy = RunPaneGuard {
            client: client.clone(),
            session_id: session_id.clone(),
            block_id: block_id.clone(),
            deadline: tokio::time::Instant::now() + wait,
            keep_open,
            armed: true,
        };
        let exit_code = client
            .wait_for_exit(&session_id, &block_id, wait)
            .await
            .map_err(|e| {
                // An error names the pane for the caller to look at: leave it.
                tidy.armed = false;
                in_pane(e)
            })?;
        let tail = client
            .read_tail(
                &session_id,
                &block_id,
                Some(args.max_bytes.unwrap_or(RUN_TAIL_BYTES)),
                timeout,
            )
            .await
            .map_err(|e| {
                // An error names the pane for the caller to look at: leave it.
                tidy.armed = false;
                in_pane(e)
            })?;
        let mut lines = tail.line_strings();
        while lines.last().is_some_and(|l| l.trim().is_empty()) {
            lines.pop();
        }
        // Closing is tidying up: if it fails, the exit code and output still stand. The guard
        // stays on until the close is done, so a call dropped during it still closes the pane.
        let closed = exit_code.is_some()
            && !keep_open
            && client
                .call(
                    "block.close",
                    Some(json!({ "session_id": session_id, "block_id": block_id })),
                    timeout,
                )
                .await
                .is_ok();
        tidy.armed = false;
        Ok(t::RunResult {
            timed_out: exit_code.is_none(),
            exit_code,
            output: lines.join("\n"),
            truncated: tail.truncated,
            block_id,
            closed,
        })
    }

    async fn dispatch_composed(
        &self,
        name: &str,
        host: &str,
        client: &rex_client::RexHostClient,
        obj: &Map<String, Value>,
        timeout: Option<Duration>,
    ) -> Result<Value, ToolError> {
        match name {
            t::SessionsCreate::NAME => {
                let args = parse_input::<t::SessionsCreate>(obj)?;
                let mut skip = vec!["host", "requestTimeoutMs"];
                skip.extend(TERMINAL_OPTION_KEYS);
                let mut payload = to_snake_payload(obj, &skip);
                if !args.terminal.is_empty() && !payload.contains_key("initial_windows") {
                    payload.insert(
                        "initial_windows".to_owned(),
                        json!([{ "layout": args.terminal.layout(None) }]),
                    );
                }
                let res = client
                    .call("session.create", Some(Value::Object(payload)), timeout)
                    .await?;
                if let Some(created_id) = res.get("session_id").and_then(Value::as_str) {
                    self.policy
                        .ownership()
                        .record_session(&self.principal.id, host, created_id);
                }
                emit::<t::SessionsCreate>(RexResponse(res))
            }
            t::BlocksSplitBeside::NAME => {
                let args = parse_input::<t::BlocksSplitBeside>(obj)?;
                let (direction, side) = args.placement.split();
                let layout = match args.layout {
                    Some(explicit) => Value::Object(explicit),
                    None => args.terminal.layout(args.label.as_deref()),
                };
                let mut payload = json!({
                    "session_id": args.session_id,
                    "direction": direction,
                    "side": side,
                    "layout": layout,
                });
                if let Some(anchor) = args.anchor_id {
                    payload["anchor_id"] = Value::String(anchor);
                }
                if let Some(wid) = args.window_id {
                    payload["window_id"] = Value::String(wid);
                }
                if let Some(ratio) = args.ratio {
                    payload["ratio"] = json!(ratio);
                }
                if let Some(focus) = args.focus {
                    payload["focus"] = json!(focus);
                }
                let res = client
                    .call("session.new_split", Some(payload), timeout)
                    .await?;
                emit::<t::BlocksSplitBeside>(RexResponse(res))
            }
            t::WindowsCreate::NAME => {
                let args = parse_input::<t::WindowsCreate>(obj)?;
                let layout = match args.layout {
                    Some(explicit) => Value::Object(explicit),
                    None => args.terminal.layout(None),
                };
                let mut payload = json!({ "session_id": args.session_id, "layout": layout });
                if let Some(label) = args.label.or(args.window_label) {
                    payload["window_label"] = Value::String(label);
                }
                if let Some(focus) = args.focus {
                    payload["focus"] = json!(focus);
                }
                let res = client
                    .call("session.new_window", Some(payload), timeout)
                    .await?;
                emit::<t::WindowsCreate>(RexResponse(res))
            }
            t::HostsPut::NAME => {
                let args = parse_input::<t::HostsPut>(obj)?;
                let payload = json!({ "host": args.entry });
                let res = client.call("hosts.put", Some(payload), timeout).await?;
                // Hosts named by label resolve through this list: drop the cached routes.
                if host == "local" {
                    self.pool.forget_host_labels().await;
                }
                emit::<t::HostsPut>(RexResponse(res))
            }
            t::LayersCreate::NAME => {
                let args = parse_input::<t::LayersCreate>(obj)?;
                let layout = match args.layout {
                    Some(explicit) => Value::Object(explicit),
                    None => args.terminal.layout(args.label.as_deref()),
                };
                let mut payload = json!({
                    "session_id": args.session_id,
                    "bounds": args.bounds,
                    "layout": layout,
                });
                if let Some(window) = args.window_id {
                    payload["window_id"] = Value::String(window);
                }
                if let Some(focus) = args.focus {
                    payload["focus"] = json!(focus);
                }
                let res = client
                    .call("session.new_layer", Some(payload), timeout)
                    .await?;
                emit::<t::LayersCreate>(RexResponse(res))
            }
            t::BlocksMove::NAME => {
                let args = parse_input::<t::BlocksMove>(obj)?;
                let (direction, side) = args.placement.unwrap_or(t::Placement::Right).split();
                let mut payload = json!({
                    "session_id": args.session_id,
                    "block_id": args.block_id,
                    "anchor_block_id": args.anchor_block_id,
                    "direction": direction,
                    "side": side,
                });
                if let Some(ratio) = args.ratio {
                    payload["ratio"] = json!(ratio);
                }
                let res = client
                    .call("session.move_block", Some(payload), timeout)
                    .await?;
                emit::<t::BlocksMove>(RexResponse(res))
            }
            t::TerminalsSendKeys::NAME => {
                let args = parse_input::<t::TerminalsSendKeys>(obj)?;
                if !(1..=MAX_KEYS).contains(&args.keys.len()) {
                    return Err(ToolError::invalid_input(format!(
                        "rex_terminals_sendKeys: `keys` takes 1 to {MAX_KEYS} keys, got {}",
                        args.keys.len()
                    )));
                }
                // Parse every key first, so a typo sends nothing rather than half the keys.
                let presses = args
                    .keys
                    .iter()
                    .map(|k| crate::keys::parse(k))
                    .collect::<Result<Vec<_>, _>>()
                    .map_err(|e| {
                        ToolError::invalid_input(format!("rex_terminals_sendKeys: {e}"))
                    })?;
                let b = &args.target;
                // In the pane's input turn, so the keys never land inside another call's input,
                // such as between an agent prompt's paste and its Enter.
                let steps = presses
                    .iter()
                    .flat_map(|press| {
                        ["press", "release"]
                            .map(|action| rex_client::InputStep::Event(press.event(action)))
                    })
                    .collect();
                client
                    .send_input(&b.session_id, &b.block_id, steps, timeout)
                    .await?;
                emit::<t::TerminalsSendKeys>(t::KeysSent {
                    sent: presses.len(),
                })
            }
            t::TerminalsRun::NAME => {
                let args = parse_input::<t::TerminalsRun>(obj)?;
                emit::<t::TerminalsRun>(self.run_command(host, client, args, timeout).await?)
            }
            t::TerminalsMark::NAME => {
                let args = parse_input::<t::TerminalsMark>(obj)?;
                let b = &args.target;
                let mark_id = client.mark(&b.session_id, &b.block_id, timeout).await?;
                emit::<t::TerminalsMark>(t::MarkResult { mark_id })
            }
            t::TerminalsWriteLine::NAME => {
                let args = parse_input::<t::TerminalsWriteLine>(obj)?;
                let b = &args.target;
                let mark_id = client
                    .write_line(&b.session_id, &b.block_id, &args.text, timeout)
                    .await?;
                emit::<t::TerminalsWriteLine>(t::MarkResult { mark_id })
            }
            t::TerminalsWaitForOutput::NAME => {
                let args = parse_input::<t::TerminalsWaitForOutput>(obj)?;
                let b = &args.target;
                let found = client
                    .wait_for_output(
                        &b.session_id,
                        &b.block_id,
                        &args.pattern,
                        args.since.as_deref(),
                        args.lines,
                        args.timeout_ms.duration(),
                    )
                    .await?;
                emit::<t::TerminalsWaitForOutput>(Wait::from_option(found.map(|found| {
                    t::Matched {
                        timed_out: Bool,
                        found,
                    }
                })))
            }
            t::TerminalsWaitForQuiet::NAME => {
                let args = parse_input::<t::TerminalsWaitForQuiet>(obj)?;
                let b = &args.target;
                let quiet = client
                    .wait_for_quiet(
                        &b.session_id,
                        &b.block_id,
                        args.quiet_for_ms.duration(),
                        args.timeout_ms.duration(),
                    )
                    .await?;
                emit::<t::TerminalsWaitForQuiet>(Wait::from_option(quiet.then(t::Quiet::default)))
            }
            t::TerminalsWaitForExit::NAME => {
                let args = parse_input::<t::TerminalsWaitForExit>(obj)?;
                let b = &args.target;
                let code = client
                    .wait_for_exit(&b.session_id, &b.block_id, args.timeout_ms.duration())
                    .await?;
                emit::<t::TerminalsWaitForExit>(Wait::from_option(code.map(t::Exited::new)))
            }
            t::TerminalsReadTail::NAME => {
                let args = parse_input::<t::TerminalsReadTail>(obj)?;
                let b = &args.target;
                let text = client
                    .read_tail(&b.session_id, &b.block_id, args.max_bytes, timeout)
                    .await?;
                let lines = text.line_strings();
                emit::<t::TerminalsReadTail>(t::ReadTailResult {
                    lines: if args.trim.unwrap_or(false) {
                        trim_screen(&lines)
                    } else {
                        lines
                    },
                    truncated: text.truncated,
                })
            }
            t::TerminalsRead::NAME => {
                let args = parse_input::<t::TerminalsRead>(obj)?;
                let b = &args.target;
                let rest = to_snake_payload(obj, BLOCK_TARGET_KEYS);
                let rest = (!rest.is_empty()).then_some(Value::Object(rest));
                let content = client
                    .read_full(&b.session_id, &b.block_id, rest, timeout)
                    .await?;
                emit::<t::TerminalsRead>(content)
            }
            t::TerminalsReadFile::NAME => {
                let args = parse_input::<t::TerminalsReadFile>(obj)?;
                let target = crate::files::Target {
                    owner: &self.principal.id,
                    host,
                    session: &args.target.session_id,
                    block: &args.target.block_id,
                };
                let read = self.files.read(client, target, &args, timeout).await?;
                emit::<t::TerminalsReadFile>(read)
            }
            t::TerminalsPasteFiles::NAME => {
                let args = parse_input::<t::TerminalsPasteFiles>(obj)?;
                let target = crate::files::Target {
                    owner: &self.principal.id,
                    host,
                    session: &args.target.session_id,
                    block: &args.target.block_id,
                };
                let pasted = self.files.paste(client, target, &args, timeout).await?;
                emit::<t::TerminalsPasteFiles>(pasted)
            }
            t::EventsWaitFor::NAME => {
                let args = parse_input::<t::EventsWaitFor>(obj)?;
                let waited = client
                    .wait_for_event(
                        args.after.as_deref(),
                        args.event_type.as_deref(),
                        args.session_id.as_deref(),
                        args.block_id.as_deref(),
                        args.timeout_ms.duration(),
                    )
                    .await?;
                let may_read_copies = self.principal.policy.has_scope(rex_policy::Scope::RexFiles);
                emit::<t::EventsWaitFor>(match waited {
                    rex_client::RexEventWait::Arrived {
                        mut event,
                        cursor,
                        gap,
                    } => {
                        let copied = event
                            .view()
                            .is_some_and(|v| COPIED_TEXT_EVENTS.contains(&v.name));
                        if copied && !may_read_copies {
                            withhold_copied_text(&mut event.payload);
                        }
                        t::EventWait::Arrived(t::EventArrived {
                            timed_out: Bool,
                            event,
                            cursor,
                            gap,
                        })
                    }
                    rex_client::RexEventWait::TimedOut { cursor, gap } => {
                        t::EventWait::TimedOut(t::EventTimedOut {
                            timed_out: Bool,
                            cursor,
                            gap,
                        })
                    }
                })
            }
            t::TargetsSessionForBlock::NAME => {
                let args = parse_input::<t::TargetsSessionForBlock>(obj)?;
                let session_id = client.session_for_block(&args.block_id).await?;
                emit::<t::TargetsSessionForBlock>(t::SessionForBlockResult { session_id })
            }
            t::ApiCall::NAME => {
                let args = parse_input::<t::ApiCall>(obj)?;
                let res = client
                    .call(&args.method, args.payload.map(Value::Object), timeout)
                    .await?;
                emit::<t::ApiCall>(RexResponse(res))
            }
            other => Err(ToolError::internal(format!(
                "unhandled operation `{other}`"
            ))),
        }
    }
}

const BLOCK_TARGET_KEYS: &[&str] = &[
    "host",
    "requestTimeoutMs",
    "sessionId",
    "session_id",
    "blockId",
    "block_id",
];

impl From<ToolError> for ToolFailure {
    fn from(error: ToolError) -> Self {
        ToolFailure {
            message: error.to_string(),
            error: error.to_json(),
        }
    }
}

impl ToolDispatcher for RexDispatcher {
    fn call(
        &self,
        name: String,
        args: Value,
    ) -> Pin<Box<dyn Future<Output = Result<Value, ToolFailure>> + Send + '_>> {
        Box::pin(async move { Ok(self.dispatch(&name, args).await?) })
    }

    fn search(
        &self,
        args: Value,
    ) -> Pin<Box<dyn Future<Output = Result<Value, ToolFailure>> + Send + '_>> {
        Box::pin(async move {
            if let Some(grant) = &self.credential
                && !grant.is_active().await
            {
                return Err(ToolError::denied(INACTIVE_CREDENTIAL).into());
            }
            Ok(self.run_search(args).await?)
        })
    }

    fn describe(&self, name: &str) -> Value {
        self.run_describe(name)
    }
}

fn req_str<'a>(
    obj: &'a Map<String, Value>,
    camel: &str,
    snake: &str,
) -> Result<&'a str, ToolError> {
    obj.get(camel)
        .or_else(|| obj.get(snake))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| ToolError::invalid_input(format!("missing required string `{camel}`")))
}

/// Arguments that choose the program a new terminal runs, or type into it: setting any of them
/// is writing to the terminal, so it needs rex:write.
const TERMINAL_PROGRAM_KEYS: &[&str] = &["command", "initialInput", "shell", "pathPrepend"];

/// The same options inside a Rex layout, under Rex's names (`args` is Rex's older `command`).
const LAYOUT_PROGRAM_KEYS: &[&str] = &["command", "initial_input", "shell", "path_prepend", "args"];

/// True when a Rex layout chooses a terminal's program or types into its terminal.
fn contains_command(value: &Value) -> bool {
    match value {
        Value::Object(obj) => {
            LAYOUT_PROGRAM_KEYS
                .iter()
                .any(|k| obj.get(*k).is_some_and(|v| !v.is_null()))
                || obj.values().any(contains_command)
        }
        Value::Array(items) => items.iter().any(contains_command),
        _ => false,
    }
}

/// How many of the last non-blank lines of a screen count as a TUI's input area, where
/// `trim_screen` drops borders.
const INPUT_AREA_LINES: usize = 6;

/// A terminal's lines without trailing spaces or the runs of blank lines a full-screen program
/// pads with, and, in its last few lines, the borders TUIs draw around their input box and an
/// empty input line. Box-drawing lines higher up, such as a table in a reply, stay.
fn trim_screen(lines: &[String]) -> Vec<String> {
    let is_frame = |c: char| ('\u{2500}'..='\u{259f}').contains(&c);
    let lines: Vec<&str> = lines.iter().map(|l| l.trim_end()).collect();
    let mut area_start = lines.len();
    let mut counted = 0;
    while area_start > 0 && counted < INPUT_AREA_LINES {
        area_start -= 1;
        if !lines[area_start].is_empty() {
            counted += 1;
        }
    }
    let mut out: Vec<String> = Vec::new();
    for (i, line) in lines.iter().enumerate() {
        if i >= area_start && !line.is_empty() {
            let inner = line.trim_matches(|c: char| c.is_whitespace() || is_frame(c));
            // A border, or an input line with nothing typed in it.
            if inner.is_empty() || matches!(inner, ">" | "❯" | "›" | "$") {
                continue;
            }
        }
        if line.is_empty() && out.last().is_none_or(String::is_empty) {
            continue;
        }
        out.push((*line).to_owned());
    }
    while out.last().is_some_and(String::is_empty) {
        out.pop();
    }
    out
}

/// Closes a `terminals_run` pane whose call was dropped before it finished: once its program exits
/// within the call's own timeout, unless it was asked to stay open. A program still running at
/// the deadline keeps its pane, as a timed-out run does.
struct RunPaneGuard {
    client: rex_client::RexHostClient,
    session_id: String,
    block_id: String,
    deadline: tokio::time::Instant,
    keep_open: bool,
    armed: bool,
}

impl Drop for RunPaneGuard {
    fn drop(&mut self) {
        if !self.armed || self.keep_open {
            return;
        }
        let Ok(runtime) = tokio::runtime::Handle::try_current() else {
            return;
        };
        let client = self.client.clone();
        let (session_id, block_id) = (self.session_id.clone(), self.block_id.clone());
        let deadline = self.deadline;
        runtime.spawn(async move {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if let Ok(Some(_)) = client
                .wait_for_exit(&session_id, &block_id, remaining)
                .await
            {
                let payload = json!({ "session_id": session_id, "block_id": block_id });
                let _ = client.call("block.close", Some(payload), None).await;
            }
        });
    }
}
/// Rex events that carry text a program copied, or the user selected, in a terminal.
pub(crate) const COPIED_TEXT_EVENTS: [&str; 2] = ["clipboard_written", "selection_copied"];

/// Removes the text from a clipboard or selection event, however Rex nests it, for grants
/// without `rex:files`: copies can hold secrets, so reading them needs the scope that reading
/// files does. The copy's `id` and `bytes` stay.
fn withhold_copied_text(value: &mut Value) {
    match value {
        Value::Object(obj) => {
            if obj.remove("text").is_some() {
                obj.insert(
                    "text_withheld".into(),
                    json!("reading copied text needs rex:files"),
                );
            }
            obj.values_mut().for_each(withhold_copied_text);
        }
        Value::Array(items) => items.iter_mut().for_each(withhold_copied_text),
        _ => {}
    }
}

/// Most keys one rex_terminals_sendKeys call presses.
const MAX_KEYS: usize = 256;

/// `label (id), …` for an ambiguity error.
fn describe_candidates(candidates: &[Value], id_field: &str) -> String {
    candidates
        .iter()
        .map(|c| {
            let id = c[id_field].as_str().unwrap_or("?");
            match (c["label"].as_str(), c["where"].as_str()) {
                (Some(label), Some(place)) => format!("{label} ({id}, {place})"),
                (Some(label), None) => format!("{label} ({id})"),
                _ => id.to_owned(),
            }
        })
        .collect::<Vec<_>>()
        .join(", ")
}

/// Arguments that become a terminal's options rather than fields of Rex's request.
const TERMINAL_OPTION_KEYS: &[&str] = &[
    "cwd",
    "command",
    "shell",
    "login",
    "interactive",
    "keepOpen",
    "initialInput",
    "pathPrepend",
    "size",
];

/// Default size of the output `terminals_run` returns.
const RUN_TAIL_BYTES: usize = 16 * 1024;

/// Where a tool's arguments differ from the Rex method's payload.
fn adapt_control_payload(op: &str, payload: &mut Map<String, Value>) -> Result<(), ToolError> {
    match op {
        "targets_resolve" => {
            // Rex requires at least one kind; without any, look for the three a target can be.
            let empty = payload
                .get("kinds")
                .is_none_or(|k| k.is_null() || k.as_array().is_some_and(Vec::is_empty));
            if empty {
                payload.insert("kinds".to_owned(), json!(["session", "window", "block"]));
            }
        }
        "blocks_zoom" => {
            // A missing target would zoom whatever the user last focused: ask for one.
            let given = |key: &str| payload.get(key).is_some_and(|v| !v.is_null());
            match (given("block_id"), given("window_id")) {
                (true, true) => {
                    return Err(ToolError::invalid_input(
                        "rex_blocks_zoom: pass blockId or windowId, not both",
                    ));
                }
                (false, false) => {
                    return Err(ToolError::invalid_input(
                        "rex_blocks_zoom: missing field `blockId` (or `windowId`)",
                    ));
                }
                _ => {}
            }
            payload.retain(|_, v| !v.is_null());
            // Rex calls it `zoom`.
            if let Some(zoomed) = payload.remove("zoomed") {
                payload.insert("zoom".to_owned(), zoomed);
            }
        }
        _ => {}
    }
    Ok(())
}

fn to_snake_payload(obj: &Map<String, Value>, skip: &[&str]) -> Map<String, Value> {
    let mut out = Map::new();
    for (k, v) in obj {
        if skip.contains(&k.as_str()) {
            continue;
        }
        out.insert(t::camel_to_snake(k), v.clone());
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn trimmed_screens_drop_padding_and_the_empty_input_box() {
        let screen: Vec<String> = [
            "> what is 2+2?",
            "",
            "",
            "  4   ",
            "",
            "",
            "",
            "╭──────────────╮",
            "│ >            │",
            "╰──────────────╯",
            "  ? for shortcuts",
            "",
        ]
        .iter()
        .map(|s| (*s).to_owned())
        .collect();
        assert_eq!(
            trim_screen(&screen),
            ["> what is 2+2?", "", "  4", "", "  ? for shortcuts"]
        );
        // Text inside a box is kept.
        assert_eq!(trim_screen(&["│ > draft │".to_owned()]), ["│ > draft │"]);
        // A table in the reply keeps its borders; only the input area loses them.
        let reply: Vec<String> = [
            "┌───┬───┐",
            "│ a │ b │",
            "└───┴───┘",
            "done.",
            "",
            "line 1",
            "line 2",
            "line 3",
            "────────",
            "❯",
            "────────",
            "  status",
        ]
        .iter()
        .map(|s| (*s).to_owned())
        .collect();
        assert_eq!(
            trim_screen(&reply),
            [
                "┌───┬───┐",
                "│ a │ b │",
                "└───┴───┘",
                "done.",
                "",
                "line 1",
                "line 2",
                "line 3",
                "  status"
            ]
        );
    }
}
