use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use rex_auth::VerifiedCredential;
use rex_client::{AmbientContext, OutputWait, RexRuntimePool};
use rex_codemode::{ToolDispatcher, ToolFailure};
use rex_policy::{ActionRequest, AuditEntry, PolicyEngine, Principal, SessionRule};
use serde_json::{Map, Value, json};

use crate::agents;
use crate::catalog::{OperationKind, OperationSpec, describe_operation, search_operations};
use crate::error::{ErrorCode, ToolError};
use crate::schema::{Bool, RexResponse};
use crate::tools::{self as t, Wait, emit, parse_input};
use crate::webhooks::WebhookBroker;

/// Environment `terminals_run` gives its program unless the caller sets these: every pager
/// prints straight through. Profiles often set `PAGER` itself, so the specific ones matter more.
const RUN_ENV: [(&str, &str); 6] = [
    ("PAGER", "cat"),
    ("GIT_PAGER", "cat"),
    ("MANPAGER", "cat"),
    ("SYSTEMD_PAGER", "cat"),
    ("GH_PAGER", "cat"),
    ("BAT_PAGER", "cat"),
];

/// How long `terminals_run` waits for its program unless told: well inside a Code Mode script's
/// default deadline of two minutes, so a long command returns `timedOut` and its pane rather than
/// ending the script.
const RUN_WAIT: Duration = Duration::from_secs(60);

/// The terminal size `terminals_run` asks for unless the caller gives one: wide enough that
/// programs which fit their output to the terminal don't cut it short.
const RUN_SIZE: t::TerminalSize = t::TerminalSize {
    columns: 200,
    rows: 50,
};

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
    launched: crate::launched::Launched,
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
            launched: Default::default(),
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

    pub(crate) fn with_launched(mut self, launched: crate::launched::Launched) -> Self {
        self.launched = launched;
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

    /// Before a create call opens a pane on `terminal`: when the pane will close as its program
    /// exits, starts keeping its session's events, so a later wait or close on it is answered
    /// from them even when the program exits at once. Whether they are kept.
    async fn keep_exits_for(
        &self,
        client: &rex_client::RexHostClient,
        session_id: &str,
        terminal: &t::TerminalOptions,
    ) -> bool {
        let program = terminal.command.as_ref().is_some_and(|c| !c.is_empty());
        // Without them a closed pane's calls fail as before; that isn't worth failing for.
        program && terminal.keep_open != Some(true) && client.keep_exits(session_id).await.is_ok()
    }

    /// Remembers how the one terminal a create call opened was started, for a later restart.
    fn record_launch(
        &self,
        host: &str,
        session_id: &str,
        block_ids: &Value,
        label: Option<&str>,
        terminal: &t::TerminalOptions,
        watched: bool,
    ) {
        if let Some([block]) = block_ids.as_array().map(Vec::as_slice)
            && let Some(block) = block.as_str()
        {
            self.launched_pane(host, session_id, block, label, terminal, watched);
        }
    }

    /// Remembers how `block` was started, in `session_id` and under `label`; `watched` says
    /// whether its session's events are kept (see [`Self::keep_exits_for`]).
    fn launched_pane(
        &self,
        host: &str,
        session_id: &str,
        block: &str,
        label: Option<&str>,
        terminal: &t::TerminalOptions,
        watched: bool,
    ) {
        self.launched.record(
            &self.principal.id,
            host,
            block,
            crate::launched::Launch::new(session_id, label, terminal, watched),
        );
    }

    /// `terminals_waitForOutput`, kept out of `dispatch_composed` so its stack frame stays small.
    async fn wait_for_output(
        &self,
        client: &rex_client::RexHostClient,
        host: &str,
        args: &t::WaitForOutputArgs,
    ) -> Result<Wait<t::OutputOutcome>, ToolError> {
        let b = &args.target;
        let found = match client
            .wait_for_output(
                &b.session_id,
                &b.block_id,
                &args.pattern.0,
                args.since.as_deref(),
                args.lines,
                args.timeout_ms.duration(),
            )
            .await
        {
            Err(e) if gone(&e) => Some(OutputWait::Exited(
                self.exit_after_close(client, host, &b.session_id, &b.block_id, e)
                    .await?,
            )),
            found => found?,
        };
        Ok(Wait::from_option(found.map(|found| match found {
            OutputWait::Matched(found) => t::OutputOutcome::Matched(t::Matched {
                timed_out: Bool,
                found,
            }),
            OutputWait::Exited(code) => t::OutputOutcome::Exited(t::Exited::new(code)),
        })))
    }

    /// `terminals_waitForExit`, kept out of `dispatch_composed` so its stack frame stays small.
    async fn wait_for_exit(
        &self,
        client: &rex_client::RexHostClient,
        host: &str,
        args: &t::WaitForExitArgs,
    ) -> Result<Wait<t::Exited>, ToolError> {
        let b = &args.target;
        let code = match client
            .wait_for_exit(&b.session_id, &b.block_id, args.timeout_ms.duration())
            .await
        {
            Err(e) if gone(&e) => Some(
                self.exit_after_close(client, host, &b.session_id, &b.block_id, e)
                    .await?,
            ),
            code => code?,
        };
        Ok(Wait::from_option(code.map(t::Exited::new)))
    }

    /// The exit code of a pane this grant started on a program, for a wait that found it gone
    /// (`e`): such a pane closes when its program exits. `e` itself for any other pane.
    async fn exit_after_close(
        &self,
        client: &rex_client::RexHostClient,
        host: &str,
        session: &str,
        block: &str,
        e: rex_client::RexError,
    ) -> Result<i64, ToolError> {
        match self.closed_launch(client, host, session, block).await {
            Some(rex_client::RexClosedBlock {
                exit_code: Some(code),
            }) => Ok(code),
            _ => Err(e.into()),
        }
    }

    /// Calls Rex's `method` for a Rex-method operation. Closing a pane this grant started on a
    /// program, after it closed itself when the program exited, is already done.
    async fn call_closing(
        &self,
        client: &rex_client::RexHostClient,
        host: &str,
        op: &str,
        method: &str,
        payload: Option<Value>,
        timeout: Option<Duration>,
    ) -> Result<Value, ToolError> {
        let target = |key: &str| {
            payload
                .as_ref()
                .and_then(|p| p.get(key))
                .and_then(Value::as_str)
                .map(str::to_owned)
        };
        let closing = (op == t::BlocksClose::NAME)
            .then(|| target("session_id").zip(target("block_id")))
            .flatten();
        match client.call(method, payload, timeout).await {
            Err(e) if gone(&e) && closing.is_some() => {
                let (session, block) = closing.unwrap_or_default();
                match self.closed_launch(client, host, &session, &block).await {
                    Some(_) => Ok(json!({ "block_id": block, "already_closed": true })),
                    None => Err(e.into()),
                }
            }
            res => Ok(res?),
        }
    }

    /// How a pane this grant started on a program in `session` ended, once Rex has closed it,
    /// for a wait or close that found it gone. `None` for another grant's or session's pane, a
    /// pane kept open on exit, one whose session's events aren't kept, or one not seen closing.
    async fn closed_launch(
        &self,
        client: &rex_client::RexHostClient,
        host: &str,
        session: &str,
        block: &str,
    ) -> Option<rex_client::RexClosedBlock> {
        let launch = self.launched.get(&self.principal.id, host, block)?;
        if launch.session != session || !launch.answers_after_close() {
            return None;
        }
        client.closed_block(block, CLOSE_EVENT_WAIT).await
    }

    /// Authorizes and executes a single Rex operation by name (`rex_<op>` or `<op>`).
    pub async fn dispatch(&self, raw_name: &str, args: Value) -> Result<Value, ToolError> {
        let Some(mut span) = crate::trace::Span::start("op", raw_name, &args) else {
            return self.dispatch_untraced(raw_name, args).await;
        };
        let bare = raw_name.strip_prefix("rex_").unwrap_or(raw_name);
        let resolved = crate::aliases::resolve(bare, |n| self.catalog.iter().any(|o| o.name == n))
            .unwrap_or_else(|| bare.to_owned());
        let op = self.catalog.iter().find(|o| o.name == resolved);
        span.set(
            "op",
            op.map_or(Value::Null, |o| Value::String(o.name.to_owned())),
        );
        let result = self.dispatch_untraced(raw_name, args).await;
        match &result {
            Ok(value) => span.finish(Ok(serde_json::to_vec(value).map_or(0, |v| v.len()))),
            Err(error) => {
                if let Some(op) = op {
                    span.set("declared", Value::Bool(op.errors.contains(&error.code)));
                }
                span.finish(Err(error));
            }
        }
        result
    }

    async fn dispatch_untraced(&self, raw_name: &str, args: Value) -> Result<Value, ToolError> {
        let bare = raw_name.strip_prefix("rex_").unwrap_or(raw_name);
        let aliased = crate::aliases::resolve(bare, |n| self.catalog.iter().any(|o| o.name == n));
        let bare = aliased.as_deref().unwrap_or(bare);
        let op = self
            .catalog
            .iter()
            .find(|o| o.name == bare)
            .ok_or_else(|| {
                let near = crate::suggest::similar_tool(
                    bare,
                    self.catalog
                        .iter()
                        .filter(|o| self.principal.policy.has_scope(o.scope))
                        .map(|o| o.name),
                );
                let near: Vec<String> = near.iter().map(|n| format!("rex_{n}")).collect();
                let near: Vec<&str> = near.iter().map(String::as_str).collect();
                ToolError::invalid_input(crate::catalog::unknown_name("operation", raw_name, &near))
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
        // Only a session left out takes the default. One given but malformed fails, rather
        // than turning into the caller's own session.
        let session_given = match obj.get("sessionId") {
            None | Some(Value::Null) => false,
            Some(Value::String(s)) if !s.trim().is_empty() => true,
            Some(_) if op.session_default => {
                return Err(ToolError::invalid_input(format!(
                    "{raw_name}: sessionId must be a session ID, label or the end of an ID; \
                     leave it out to use the default"
                )));
            }
            Some(_) => true,
        };
        let defaulted = if op.session_default && !session_given {
            self.default_session(host, &obj, resolve_timeout).await
        } else if op.name == t::AgentsWaitFor::NAME && !session_given {
            // Panes named without a session are in the session of the first one named by full
            // ID, as other tools take it, or in the caller's own on the local host.
            match first_named_block(&obj) {
                Some(named) => self.default_session(host, &named, resolve_timeout).await,
                None => Ok(None),
            }
        } else {
            Ok(None)
        };
        // The filled-in session goes through every check below, like a named one, and a
        // failure to find it is recorded like any other refused target.
        let resolved = match defaulted {
            Ok(session) => {
                if let Some(session) = session {
                    obj.insert("sessionId".to_owned(), Value::String(session));
                }
                if op.block_default
                    && host == "local"
                    && obj.get("blockId").is_none_or(Value::is_null)
                {
                    let here = self.resolve_here().await;
                    if here["sessionId"].is_string()
                        && obj.get("sessionId") == Some(&here["sessionId"])
                    {
                        obj.insert("blockId".to_owned(), here["blockId"].clone());
                    }
                }
                self.resolve_targets(op, host, &mut obj, resolve_timeout)
                    .await
            }
            Err(error) => Err(error),
        };
        if let Err(error) = resolved {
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
        let result =
            Box::pin(self.dispatch_request(op, obj, &action, requested_host.as_deref(), timeout))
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
        let mut result = result;
        if op.passthrough
            && let Ok(value) = &mut result
        {
            alias_ids(value);
        }
        result
    }

    /// The session a call that leaves out `sessionId` acts on: the session of the block it
    /// names by full ID, or else, on the local host, the caller's own.
    async fn default_session(
        &self,
        host: &str,
        obj: &Map<String, Value>,
        timeout: Option<Duration>,
    ) -> Result<Option<String>, ToolError> {
        let named_block = BLOCK_ID_KEYS
            .iter()
            .filter_map(|key| obj.get(*key).and_then(Value::as_str))
            .map(str::trim)
            .find(|id| id.starts_with("block:"));
        // Looking a block up reads Rex, so only for a grant that could read any session on the
        // host: a lookup must not reveal where a block lives to a session-limited grant.
        if let Some(block) = named_block
            && self.principal.policy.sessions == SessionRule::All
            && self.principal.policy.hosts.allows(host)
            && self.principal.policy.has_scope(rex_policy::Scope::RexRead)
        {
            if let Some(grant) = &self.credential
                && !grant.is_active().await
            {
                return Err(ToolError::denied(INACTIVE_CREDENTIAL));
            }
            let client = self.pool.client_for(Some(host)).await?;
            let res = client
                .call(
                    "target.resolve",
                    Some(json!({ "kinds": ["block"], "queries": [block] })),
                    timeout,
                )
                .await?;
            if let Some(session) = res
                .pointer("/results/0/target/session_id")
                .or_else(|| res.pointer("/results/0/match/session_id"))
                .and_then(Value::as_str)
            {
                return Ok(Some(session.to_owned()));
            }
        }
        // A pane this grant started may have closed, so Rex can't look it up: it was in the
        // session it started in.
        if let Some(block) = named_block
            && let Some(launch) = self.launched.get(&self.principal.id, host, block)
        {
            return Ok(Some(launch.session));
        }
        if host != "local" {
            return Ok(None);
        }
        Ok(self.resolve_here().await["sessionId"]
            .as_str()
            .map(str::to_owned))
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
        let requires_session = op.requires("sessionId") || op.session_default;
        if action.session_id.is_none_or(str::is_empty) {
            if confined_read && op.name == "events_waitFor" && !self.waived(op.name) {
                return Err(ToolError::denied(
                    "a confined event wait requires sessionId",
                ));
            }
            if requires_session {
                return Err(ToolError::invalid_input(missing_session(op, host)));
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
        // `terminals_restart` needs rex:session:admin for its scope, since it closes a pane, and
        // starts a program too.
        if op.name == t::TerminalsRestart::NAME
            && !self.principal.policy.has_scope(rex_policy::Scope::RexWrite)
            && !self.waived(op.name)
        {
            return Err(ToolError::denied("launching a command requires rex:write"));
        }
        // `terminals_run` and `agents_start` need rex:write for their scope; they and
        // `terminals_restart` open a pane, which is layout.
        if matches!(
            op.name,
            t::TerminalsRun::NAME | t::AgentsStart::NAME | t::TerminalsRestart::NAME
        ) && !self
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
                let opened = |block: &str| {
                    let label = Some(crate::tunnels::FETCH_LABEL);
                    self.launched
                        .label(host, args.session_id.as_str(), block, label);
                };
                return emit::<t::TunnelsFetch>(
                    crate::tunnels::fetch(client, &args, opened).await?,
                );
            }
            t::TunnelsForward::NAME => {
                let args = parse_input::<t::TunnelsForward>(&obj)?;
                let forward = self
                    .forwards
                    .open(client, &self.principal.id, host, &args, &self.launched)
                    .await?;
                return emit::<t::TunnelsForward>(forward);
            }
            t::SessionsListBlocks::NAME => {
                let args = parse_input::<t::SessionsListBlocks>(&obj)?;
                let session_id = args.session_id.to_string();
                let payload = json!({ "session_id": session_id });
                let mut listed = client
                    .call("session.list_blocks", Some(payload), timeout)
                    .await?;
                if args.details == Some(true) {
                    add_block_details(&client, &session_id, &mut listed, timeout).await;
                    for block in listed["blocks"].as_array().into_iter().flatten() {
                        if let (Some(id), Some(cwd)) =
                            (block["block_id"].as_str(), block["cwd"].as_str())
                        {
                            self.launched.saw_cwd(&self.principal.id, host, id, cwd);
                        }
                    }
                }
                return Ok(listed);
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
                // A label set here is kept, as Rex says nothing of a closed pane's label.
                let relabelled = payload_opt
                    .as_ref()
                    .filter(|_| method == "session.set_block_label")
                    .and_then(|p| {
                        let session = p.get("session_id")?.as_str()?.to_owned();
                        let block = p.get("block_id")?.as_str()?.to_owned();
                        let label = p.get("label").and_then(Value::as_str).map(str::to_owned);
                        Some((session, block, label))
                    });
                let res = Box::pin(self.call_closing(
                    &client,
                    host,
                    op.name,
                    method,
                    payload_opt,
                    timeout,
                ))
                .await?;
                drop(turn);
                if let Some((session, block, label)) = relabelled {
                    self.launched
                        .label(host, &session, &block, label.as_deref());
                }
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
            // Boxed: its future is the largest, and kept inline it would be copied through
            // every caller's stack frame.
            OperationKind::Composed => {
                Box::pin(self.dispatch_composed(op.name, host, &client, &obj, timeout)).await?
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
        // `blockIds` (agents_waitFor) names several panes: each name is pinned like `blockId`.
        let list_queries: Vec<(usize, String)> = obj
            .get("blockIds")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .enumerate()
            .filter_map(|(i, v)| {
                let q = v.as_str()?.trim();
                (!q.is_empty() && !q.starts_with("block:")).then(|| (i, q.to_owned()))
            })
            .collect();
        if session_query.is_none()
            && block_queries.is_empty()
            && window_queries.is_empty()
            && list_queries.is_empty()
        {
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
            && (!block_queries.is_empty() || !window_queries.is_empty() || !list_queries.is_empty())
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
            let result = resolve(kind, query.clone(), Some(session.clone())).await?;
            let id = match result["status"].as_str() {
                Some("resolved") => result["target"][id_field].as_str().map(str::to_owned),
                Some("ambiguous") => {
                    let candidates = result["candidates"].as_array().cloned().unwrap_or_default();
                    return Err(ToolError::invalid_input(format!(
                        "`{query}` matches several {kind}s; pass one of their IDs: {}",
                        describe_candidates(&candidates, id_field)
                    )));
                }
                // A pane this grant started on a program closes when the program exits: a wait
                // or close may still name it as it was named, and is answered from its events.
                _ if kind == "block" && key == "blockId" && answers_closed(op.name) => {
                    match self
                        .launched
                        .closed_by_name(&self.principal.id, host, &session, &query)
                    {
                        Some(named) if named.by_label => {
                            // Still open, it was renamed elsewhere: the label isn't its own.
                            let payload = json!({ "session_id": session });
                            let listed = client
                                .call("session.list_blocks", Some(payload), timeout)
                                .await?;
                            let open = listed["blocks"].as_array().is_some_and(|blocks| {
                                blocks.iter().any(|b| b["block_id"] == named.block.as_str())
                            });
                            // Rex says nothing of a closed pane's label: if a pane closed since
                            // that this server doesn't know by another label, the label may
                            // have been that pane's.
                            let moved =
                                client
                                    .closed_after(&session, &named.block)
                                    .is_none_or(|later| {
                                        later.iter().any(|block| {
                                            self.launched.may_have_been(host, block, &query)
                                        })
                                    });
                            if open {
                                None
                            } else if moved {
                                return Err(ToolError::new(
                                    ErrorCode::RexNotFound,
                                    format!(
                                        "no block in the session matches `{query}`. The pane this \
                                     server started as `{query}`, {}, has closed, and so has a \
                                     pane since that may have had that label: name the one you \
                                     mean by its ID",
                                        named.block
                                    ),
                                ));
                            } else {
                                Some(named.block)
                            }
                        }
                        named => named.map(|named| named.block),
                    }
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
        if let Some(session) = session.clone() {
            for (index, query) in list_queries {
                let result = resolve("block", query.clone(), Some(session.clone())).await?;
                let id = match result["status"].as_str() {
                    Some("resolved") => result["target"]["block_id"].as_str().map(str::to_owned),
                    Some("ambiguous") => {
                        let candidates =
                            result["candidates"].as_array().cloned().unwrap_or_default();
                        return Err(ToolError::invalid_input(format!(
                            "`{query}` matches several blocks; pass one of their IDs: {}",
                            describe_candidates(&candidates, "block_id")
                        )));
                    }
                    _ => None,
                };
                let Some(id) = id else {
                    return Err(ToolError::new(
                        ErrorCode::RexNotFound,
                        format!("no block in the session matches `{query}`"),
                    ));
                };
                obj["blockIds"][index] = Value::String(id);
            }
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
        // The output is read back from the screen: a pager would wait for keys that never
        // come, and a narrow pane would cut lines that programs fit to the terminal's width.
        let env = terminal.env.get_or_insert_with(Default::default);
        for (name, value) in RUN_ENV {
            env.entry(name.to_owned())
                .or_insert(crate::schema::EnvValue(Some(value.to_owned())));
        }
        terminal.size.get_or_insert(RUN_SIZE);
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
            match client
                .call("session.new_split", Some(payload), timeout)
                .await
            {
                // A session with no window has nothing to split: the pane opens a window.
                Err(rex_client::RexError::Conflict(message)) if message.contains("no windows") => {
                    let payload =
                        json!({ "session_id": session_id, "layout": layout, "focus": focus });
                    client
                        .call("session.new_window", Some(payload), timeout)
                        .await?
                }
                created => created?,
            }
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
        // It closes under its label, which Rex then forgets.
        self.launched
            .label(host, &session_id, &block_id, args.label.as_deref());
        let wait = args
            .timeout_ms
            .map_or(RUN_WAIT, crate::schema::Millis::duration);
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
        if !closed {
            // It stays open on exit (`keepOpen` above), so its events needn't be kept.
            self.launched_pane(
                host,
                &session_id,
                &block_id,
                args.label.as_deref(),
                &terminal,
                false,
            );
        }
        Ok(t::RunResult {
            timed_out: exit_code.is_none(),
            exit_code,
            output: lines.join("\n"),
            truncated: tail.truncated,
            block_id,
            closed,
        })
    }

    /// The command line of the program `block_id` was started on, read from `/proc` on the
    /// pane's machine, or else why it can't be. Restarting stops that program even when the new
    /// one can't start, so this takes only what surely reruns it: a program, not a shell, whose
    /// command line is complete, starts with the `argv0` Rex reports, and names the file Rex says
    /// was run. A bare name or a relative path becomes that file: the new pane's PATH or folder
    /// may find another program, or none.
    async fn running_command(
        &self,
        client: &rex_client::RexHostClient,
        session_id: &str,
        block_id: &str,
        process: &Value,
        timeout: Option<Duration>,
    ) -> Result<Vec<String>, &'static str> {
        const LIMIT: usize = 64 * 1024;
        if !self.principal.policy.has_scope(rex_policy::Scope::RexFiles) {
            return Err("reading a program's command line needs rex:files");
        }
        let child = process
            .get("child")
            .filter(|p| p.is_object())
            .ok_or("its program has exited, so its command line is gone")?;
        let (Some(pid), Some(argv0), Some(invoked)) = (
            child["pid"].as_u64(),
            child["argv0"].as_str(),
            child["invoked_path"]
                .as_str()
                .filter(|p| p.starts_with('/')),
        ) else {
            return Err("Rex doesn't say which process its program is");
        };
        let file_name = |path: &str| path.rsplit('/').next().unwrap_or_default().to_owned();
        let name = child["name"].as_str().unwrap_or_default();
        if [name, &file_name(argv0), &file_name(invoked)]
            .iter()
            .any(|n| agents::SHELLS.contains(&n.trim_start_matches('-')))
        {
            return Err("it runs a shell, whose command line doesn't say what it was running");
        }
        let bytes = client
            .read_file(
                session_id,
                block_id,
                &format!("/proc/{pid}/cmdline"),
                None,
                Some(LIMIT),
                None,
                timeout,
            )
            .await
            .map_err(|_| "its program's command line can't be read there (Linux only)")?
            .bytes;
        let argv: Option<Vec<String>> = String::from_utf8(bytes)
            .ok()
            .filter(|line| line.len() < LIMIT)
            .and_then(|line| line.strip_suffix('\0').map(str::to_owned))
            .map(|line| line.split('\0').map(str::to_owned).collect());
        let Some(mut argv) = argv.filter(|argv| {
            argv.first()
                .is_some_and(|a| a == argv0 && file_name(a) == file_name(invoked))
        }) else {
            return Err("its program's command line can't be read whole, or doesn't name it");
        };
        if !argv[0].starts_with('/') {
            argv[0] = invoked.to_owned();
        }
        Ok(argv)
    }

    /// Replaces a terminal with a new one in the same place. Rex can't start a pane's program
    /// again, so the new pane opens beside the old one, which closes, leaving the new one its
    /// space; it takes the old one's label, zoom and focus. A program still running may hold
    /// what its replacement needs, such as a server's port, so it is stopped first, while a
    /// placeholder keeps the pane's place: Rex's close returns once the program has exited. An
    /// exited program holds nothing, so its pane closes only once the new one has opened. A
    /// detached terminal is replaced by a detached one.
    async fn restart_terminal(
        &self,
        host: &str,
        client: &rex_client::RexHostClient,
        args: t::RestartArgs,
        timeout: Option<Duration>,
    ) -> Result<t::RestartResult, ToolError> {
        // Closing the caller's own pane would stop the caller.
        if host == "local"
            && self.resolve_here().await["blockId"] == args.block_id.to_string().as_str()
        {
            return Err(ToolError::invalid_input(
                "rex_terminals_restart: that's your own pane, and closing it would stop you",
            ));
        }
        let session_id = args.session_id.to_string();
        let old = args.block_id.to_string();
        let grant = self.principal.id.as_str();
        let mut terminal = args.terminal;
        // Without a command: how this server started the pane, or else, once the pane is
        // looked up, its running program's command line.
        let mut command_from = None;
        match (&args.script, &terminal.command) {
            (Some(script), None) => {
                terminal.command = Some(vec!["sh".into(), "-c".into(), script.clone()]);
            }
            (None, Some(_)) => {}
            (None, None) => match self.launched.get(grant, host, &old) {
                Some(started) => {
                    terminal = terminal.or(started.terminal);
                    command_from = Some("started");
                }
                None => command_from = Some("process"),
            },
            (Some(_), Some(_)) => {
                return Err(ToolError::invalid_input(
                    "rex_terminals_restart: pass one of `command` and `script`, not both",
                ));
            }
        }
        let listed = client
            .call(
                "session.list_blocks",
                Some(json!({ "session_id": session_id })),
                timeout,
            )
            .await?;
        let block = listed["blocks"]
            .as_array()
            .and_then(|blocks| blocks.iter().find(|b| b["block_id"] == old.as_str()))
            .cloned()
            .ok_or_else(|| {
                ToolError::new(
                    ErrorCode::RexNotFound,
                    format!("block {old} not found in session {session_id}"),
                )
            })?;
        if block["flavor"] != t::TERMINAL_FLAVOR {
            return Err(ToolError::invalid_input(format!(
                "rex_terminals_restart: {old} isn't a terminal"
            )));
        }
        // It closes under the label it has now.
        self.launched
            .label(host, &session_id, &old, block["label"].as_str());
        let process = client
            .call_block_method(&session_id, &old, "process", None, timeout)
            .await?;
        let running = ["foreground", "child"]
            .iter()
            .find_map(|key| process.get(*key).filter(|p| p.is_object()));
        if command_from == Some("process") {
            match self
                .running_command(client, &session_id, &old, &process, timeout)
                .await
            {
                Ok(argv) => terminal.command = Some(argv),
                Err(why) => {
                    return Err(ToolError::invalid_input(format!(
                        "rex_terminals_restart: pass `command` or `script`: {old} wasn't started \
                         by this server, and {why}"
                    )));
                }
            }
        }
        if terminal.cwd.is_none() {
            // An exited program's working directory is gone from Rex: use the one this server
            // last saw it in, or start it as this server first did.
            match running.and_then(|p| p["cwd"].as_str()) {
                Some(cwd) => terminal.cwd = Some(cwd.to_owned()),
                None => match self.launched.cwd(grant, host, &old) {
                    Some(cwd) => terminal.cwd = Some(cwd),
                    None if self.launched.get(grant, host, &old).is_some() => {}
                    None => {
                        return Err(ToolError::invalid_input(format!(
                            "rex_terminals_restart: pass `cwd`: {old}'s program has exited, \
                             so Rex no longer knows its working directory"
                        )));
                    }
                },
            }
        }
        terminal.keep_open.get_or_insert(true);
        // An exited program's last lines say why it stopped, and they close with its pane.
        let (previous_exit_code, previous_output) = if running.is_none() {
            let tail = client
                .read_tail(&session_id, &old, Some(RESTART_TAIL_BYTES), timeout)
                .await?;
            let mut lines = tail.line_strings();
            while lines.last().is_some_and(|l| l.trim().is_empty()) {
                lines.pop();
            }
            let code = process
                .pointer("/last_exit/exit_code")
                .and_then(Value::as_i64);
            (code, Some(lines.join("\n")))
        } else {
            (None, None)
        };
        let detached = block["placement"] == "detached";
        let (zoomed, focused) = if detached {
            (false, false)
        } else {
            let view = client
                .call(
                    "session.view",
                    Some(json!({ "session_id": session_id })),
                    timeout,
                )
                .await?;
            let windows = view["windows"].as_array().map(Vec::as_slice).unwrap_or(&[]);
            let zoomed = windows.iter().any(|w| w["zoomed_block_id"] == old.as_str());
            // Focusing a pane makes its window the active one, so focus follows the pane only
            // in the window the user is on.
            let focused = windows.iter().any(|w| {
                w["focused_block_id"] == old.as_str() && w["window_id"] == view["active_window_id"]
            });
            (zoomed, focused)
        };
        let close = |block: &str| {
            let payload = json!({ "session_id": session_id, "block_id": block });
            client.call("block.close", Some(payload), timeout)
        };

        let watched = self.keep_exits_for(client, &session_id, &terminal).await;
        // A Rex without the placeholder's kind of block gets the old order.
        let holder = if running.is_some() && !detached {
            let payload = json!({
                "session_id": session_id,
                "anchor_id": old,
                "direction": "horizontal",
                "side": "after",
                "layout": { "block": { "flavor": PLACEHOLDER_FLAVOR } },
                "focus": false,
            });
            let holder = client
                .call("session.new_split", Some(payload), timeout)
                .await
                .ok()
                .and_then(|created| created["block_ids"][0].as_str().map(str::to_owned));
            if let Some(holder) = &holder {
                self.launched.label(host, &session_id, holder, None);
            }
            holder
        } else {
            None
        };
        let stop_first = running.is_some() && (detached || holder.is_some());
        // Once the old program is stopping, an error says what was to run, so the caller can
        // start it: it may not have passed it.
        let stopped = |what: String, e: rex_client::RexError| {
            let e = ToolError::from(e);
            let mut error = ToolError::new(e.code, format!("{} ({what})", e.message))
                .with("previousBlockId", old.clone())
                .with("command", json!(terminal.command));
            if let Some(cwd) = &terminal.cwd {
                error = error.with("cwd", cwd.clone());
            }
            error
        };
        if stop_first {
            // Gone already, its program exited and Rex closed it: it holds nothing.
            if let Err(e) = close(&old).await
                && !gone(&e)
            {
                if let Some(holder) = &holder {
                    let _ = close(holder).await;
                }
                return Err(stopped(
                    format!(
                        "the old pane {old} didn't close, and may still be stopping; nothing \
                         was started in its place"
                    ),
                    e,
                ));
            }
            self.launched.forget(grant, host, &old);
        }
        let anchor = holder.as_deref().unwrap_or(&old);
        let created = if detached {
            let mut payload = json!({ "session_id": session_id, "flavor": t::TERMINAL_FLAVOR });
            let options = terminal.to_rex_options();
            if !options.is_empty() {
                payload["options"] = Value::Object(options);
            }
            let created = client
                .call("session.new_block", Some(payload), timeout)
                .await;
            created.map(|created| created["block_id"].clone())
        } else {
            let payload = json!({
                "session_id": session_id,
                "anchor_id": anchor,
                "direction": "horizontal",
                "side": "after",
                "layout": terminal.layout(None),
                // The user's focus stays where it is.
                "focus": false,
            });
            let created = client
                .call("session.new_split", Some(payload), timeout)
                .await;
            created.map(|created| created["block_ids"][0].clone())
        };
        let created = match created {
            Ok(created) => created,
            Err(e) if stop_first => {
                if let Some(holder) = &holder {
                    let _ = close(holder).await;
                }
                return Err(stopped(
                    format!(
                        "the old program was stopped first and its pane {old} closed, so \
                         nothing runs in its place: start it with rex_blocks_splitBeside"
                    ),
                    e,
                ));
            }
            Err(e) => return Err(e.into()),
        };
        let new = created
            .as_str()
            .ok_or_else(|| {
                ToolError::new(
                    ErrorCode::RexInvalidResponse,
                    "Rex created the pane but returned no block ID",
                )
            })?
            .to_owned();
        let label = args
            .label
            .or_else(|| block["label"].as_str().map(str::to_owned));
        self.launched_pane(
            host,
            &session_id,
            &new,
            label.as_deref(),
            &terminal,
            watched,
        );

        // From here the new pane exists: an error names it, and the old one, so the caller can
        // finish the job rather than start another program.
        let both = |what: &str, e: rex_client::RexError| {
            let e = ToolError::from(e);
            let message = format!(
                "{} ({what}; the new pane is {new}, the old one {old})",
                e.message
            );
            ToolError::new(e.code, message)
                .with("blockId", new.clone())
                .with("previousBlockId", old.clone())
        };
        if let Some(holder) = &holder {
            close(holder).await.map_err(|e| {
                both(
                    &format!("the pane restarted, but its placeholder {holder} didn't close"),
                    e,
                )
            })?;
        }
        if !stop_first {
            match close(&old).await {
                Err(e) if !gone(&e) => {
                    return Err(both(
                        "the new pane started, but the old one didn't close",
                        e,
                    ));
                }
                _ => {}
            }
            self.launched.forget(grant, host, &old);
        }
        if let Some(label) = &label {
            let payload = json!({ "session_id": session_id, "block_id": new, "label": label });
            client
                .call("session.set_block_label", Some(payload), timeout)
                .await
                .map_err(|e| both("the pane restarted, but its label wasn't set", e))?;
        }
        if zoomed {
            let payload = json!({ "session_id": session_id, "block_id": new, "zoom": true });
            client
                .call("session.zoom_block", Some(payload), timeout)
                .await
                .map_err(|e| both("the pane restarted, but wasn't zoomed again", e))?;
        }
        if focused {
            let payload = json!({ "session_id": session_id, "block_id": new });
            client
                .call("session.focus_block", Some(payload), timeout)
                .await
                .map_err(|e| both("the pane restarted, but wasn't focused again", e))?;
        }
        Ok(t::RestartResult {
            block_id: new,
            command: terminal.command.unwrap_or_default(),
            command_from,
            previous_block_id: old,
            label,
            previous_exit_code,
            previous_output,
        })
    }

    /// The sessions on this host the grant may read, for agents tools called without one.
    async fn readable_sessions(
        &self,
        op_name: &str,
        host: &str,
        client: &rex_client::RexHostClient,
        timeout: Option<Duration>,
    ) -> Result<Vec<String>, ToolError> {
        let op = self
            .catalog
            .iter()
            .find(|o| o.name == op_name)
            .expect("dispatched operations are in the catalog");
        let listed = client.call("session.list", None, timeout).await?;
        Ok(listed["sessions"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|s| self.may_use_session(op, host, s))
            .filter_map(|s| s["session_id"].as_str().map(str::to_owned))
            .collect())
    }

    /// `agents_list`: the panes in one session, or every session the grant may read, whose
    /// program reports a status. A failed read fails the call rather than leaving an agent
    /// out; only panes and sessions that closed meanwhile are skipped.
    async fn list_agents(
        &self,
        op_name: &str,
        host: &str,
        client: &rex_client::RexHostClient,
        args: t::AgentsListArgs,
        timeout: Option<Duration>,
    ) -> Result<t::AgentList, ToolError> {
        let explicit = args.session_id.is_some();
        let sessions = match args.session_id {
            Some(session) => vec![session],
            None => {
                self.readable_sessions(op_name, host, client, timeout)
                    .await?
            }
        };
        let mut blocks = Vec::new();
        for session in sessions {
            match agents::terminal_blocks(client, &session, timeout).await {
                Ok(found) => blocks.extend(found.into_iter().map(|(b, l)| (session.clone(), b, l))),
                // A session closed since it was listed simply has no agents.
                Err(e) if !explicit && closed_meanwhile(&e) => {}
                Err(e) => return Err(e),
            }
        }
        let may_read_commands = self.principal.policy.has_scope(rex_policy::Scope::RexFiles);
        let include_all = args.include_all.unwrap_or(false);
        let mut agents = Vec::new();
        for (_, read) in agents::read_states(client, &blocks, timeout).await {
            let mut agent = match read {
                Ok(agent) => agent,
                Err(e) if closed_meanwhile(&e) => continue,
                Err(e) => return Err(e),
            };
            if agent.state() == t::AgentStatus::None && agent.app.is_none() && !include_all {
                continue;
            }
            agents::add_resume(client, &mut agent, may_read_commands, timeout).await;
            agents.push(agent.view());
        }
        Ok(t::AgentList { agents })
    }

    /// For a grant limited to session label prefixes: checks again that it may use these
    /// sessions, since one may have been renamed out of its prefixes during a wait, before
    /// their state is returned or input is sent. A rename doesn't change what an ownership or
    /// unrestricted grant may use.
    async fn recheck_sessions(
        &self,
        op_name: &str,
        host: &str,
        sessions: &[String],
        timeout: Option<Duration>,
    ) -> Result<(), ToolError> {
        if self.principal.policy.sessions.prefixes().is_none() || self.waived(op_name) {
            return Ok(());
        }
        let op = self
            .catalog
            .iter()
            .find(|o| o.name == op_name)
            .expect("dispatched operations are in the catalog");
        let mut checked = std::collections::BTreeSet::new();
        for sid in sessions {
            if !checked.insert(sid.as_str()) {
                continue;
            }
            let label = self.current_session_label(host, sid, timeout).await;
            self.policy
                .check(
                    &self.principal,
                    &ActionRequest {
                        operation: op.name,
                        required_scope: op.scope,
                        is_mutation: op.is_mutation,
                        host,
                        session_id: Some(sid),
                        session_label: label.as_deref(),
                        block_id: None,
                    },
                )
                .map_err(|e| ToolError::denied(e.to_string()))?;
        }
        Ok(())
    }

    /// `agents_start`: open a pane running the agent's program, then wait for its first status
    /// report, or for its screen to settle without one.
    async fn start_agent(
        &self,
        host: &str,
        client: &rex_client::RexHostClient,
        args: t::AgentsStartArgs,
        timeout: Option<Duration>,
    ) -> Result<t::AgentStarted, ToolError> {
        if args.terminal.command.as_ref().is_none_or(Vec::is_empty) {
            return Err(ToolError::invalid_input(
                "rex_agents_start: `command` is required, such as [\"claude\"]",
            ));
        }
        let session_id = args.session_id.to_string();
        // Before the pane exists, so its first report can't slip past the wait.
        client.control().ensure_attached(&session_id).await?;
        let watched = self
            .keep_exits_for(client, &session_id, &args.terminal)
            .await;
        let cursor = agents::cursor_now(client).await?;
        let layout = args.terminal.layout(args.label.as_deref());
        let focus = args.focus.unwrap_or(false);
        let created = match &args.anchor_id {
            None => {
                let payload = json!({ "session_id": session_id, "layout": layout, "focus": focus });
                client
                    .call("session.new_window", Some(payload), timeout)
                    .await?
            }
            Some(anchor) => {
                let (direction, side) = args.placement.unwrap_or(t::Placement::Right).split();
                let mut payload = json!({
                    "session_id": session_id,
                    "anchor_id": anchor,
                    "direction": direction,
                    "side": side,
                    "layout": layout,
                    "focus": focus,
                });
                if let Some(ratio) = args.ratio {
                    payload["ratio"] = json!(if side == "after" { 1.0 - ratio } else { ratio });
                }
                client
                    .call("session.new_split", Some(payload), timeout)
                    .await?
            }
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
        self.launched_pane(
            host,
            &session_id,
            &block_id,
            args.label.as_deref(),
            &args.terminal,
            watched,
        );
        let window_id = created["window_id"].as_str().map(str::to_owned);
        // From here the program is running: an error names its pane.
        let in_pane = |e: ToolError| {
            let message = format!("{} (the agent's pane is {block_id})", e.message);
            ToolError::new(e.code, message).with("blockId", block_id.clone())
        };
        let wait = args
            .timeout_ms
            .unwrap_or(crate::schema::Millis(30_000))
            .duration();
        let deadline = tokio::time::Instant::now() + wait;
        let mut watch = agents::Watch::start(
            client,
            vec![session_id.clone()],
            vec![(session_id.clone(), block_id.clone(), args.label.clone())],
            None,
            Some(cursor),
            false,
            timeout,
        )
        .await
        .map_err(in_pane)?;
        if watch.agents[&block_id].state() == t::AgentStatus::None {
            // Some programs, such as Codex at its folder trust question, report nothing until
            // answered: stop waiting once the screen has been quiet for a while.
            let settled = async {
                tokio::time::sleep(START_QUIET).await;
                let _ = client
                    .wait_for_quiet(&session_id, &block_id, START_QUIET, wait)
                    .await;
            };
            tokio::select! {
                waited = watch.wait_until(client, deadline, timeout, |_, a| {
                    a.state() != t::AgentStatus::None
                }) => { waited.map_err(in_pane)?; }
                () = settled => {}
            }
        }
        if watch.agents[&block_id].state() == t::AgentStatus::None {
            // Read again for the process name, which picks its profile before it reports.
            watch
                .reread(client, &block_id, timeout)
                .await
                .map_err(in_pane)?;
        }
        let mut agent = watch.into_agent(&block_id);
        let may_read_commands = self.principal.policy.has_scope(rex_policy::Scope::RexFiles);
        agents::add_resume(client, &mut agent, may_read_commands, timeout).await;
        Ok(t::AgentStarted {
            window_id,
            agent: agent.view(),
        })
    }

    /// `agents_waitFor`.
    async fn wait_for_agents(
        &self,
        op_name: &str,
        host: &str,
        client: &rex_client::RexHostClient,
        args: t::AgentsWaitForArgs,
        timeout: Option<Duration>,
    ) -> Result<t::AgentWait, ToolError> {
        // The dispatcher fills in the session for panes named without one, before checking
        // the grant may use it. Without `here`, on another host or outside Rex, there's none.
        if args.session_id.is_none() && args.block_ids.is_some() {
            return Err(ToolError::invalid_input(
                "rex_agents_waitFor: pass `sessionId` with `blockIds`: there is no `here` to \
                 take it from on another host or outside Rex",
            ));
        }
        let listed = match &args.session_id {
            Some(session) => vec![session.clone()],
            None => {
                self.readable_sessions(op_name, host, client, timeout)
                    .await?
            }
        };
        // Attach and take the event position before listing panes, so a pane that starts and
        // reports in between is still seen.
        let mut sessions = Vec::new();
        for session in listed {
            match client.control().ensure_attached(&session).await {
                Ok(()) => sessions.push(session),
                Err(e) => {
                    let e = ToolError::from(e);
                    // Without `sessionId`, a session closed since it was listed has no agents.
                    if !(args.session_id.is_none() && closed_meanwhile(&e)) {
                        return Err(e);
                    }
                }
            }
        }
        let start = agents::cursor_now(client).await?;
        let (targets, adopt) = match (&args.session_id, args.block_ids) {
            (Some(session), Some(ids)) => (
                agent_targets(client, session, ids, "agents_waitFor", timeout).await?,
                false,
            ),
            (Some(session), None) => {
                let blocks = agents::terminal_blocks(client, session, timeout).await?;
                let targets = blocks
                    .into_iter()
                    .map(|(b, l)| (session.clone(), b, l))
                    .collect();
                (targets, true)
            }
            (None, _) => {
                let mut targets = Vec::new();
                let mut open = Vec::new();
                for session in sessions {
                    match agents::terminal_blocks(client, &session, timeout).await {
                        Ok(found) => {
                            targets.extend(found.into_iter().map(|(b, l)| (session.clone(), b, l)));
                            open.push(session);
                        }
                        Err(e) if closed_meanwhile(&e) => {}
                        Err(e) => return Err(e),
                    }
                }
                sessions = open;
                (targets, true)
            }
        };
        let deadline = tokio::time::Instant::now() + args.timeout_ms.duration();
        let mut watch = agents::Watch::start(
            client,
            sessions,
            targets,
            args.after.as_deref(),
            Some(start),
            adopt,
            timeout,
        )
        .await?;
        let already = if args.after.is_none() {
            watch.matching(&args.states)
        } else {
            watch.changed_into(&args.states)
        };
        let result = if !already.is_empty() {
            t::AgentWait {
                timed_out: false,
                agents: watch.states_of(&already),
                cursor: watch.cursor(),
                gap: watch.gap,
            }
        } else {
            let states = args.states;
            let waited = watch
                .wait_until(client, deadline, timeout, |_, a| {
                    states.contains(&a.state())
                })
                .await?;
            match waited {
                agents::Waited::Matched(blocks) => t::AgentWait {
                    timed_out: false,
                    agents: watch.states_of(&blocks),
                    cursor: watch.cursor(),
                    gap: watch.gap,
                },
                agents::Waited::TimedOut => t::AgentWait {
                    timed_out: true,
                    agents: Vec::new(),
                    cursor: watch.cursor(),
                    gap: watch.gap,
                },
            }
        };
        let sessions: Vec<String> = result.agents.iter().map(|a| a.session_id.clone()).collect();
        self.recheck_sessions(op_name, host, &sessions, timeout)
            .await?;
        Ok(result)
    }

    /// `agents_act`.
    async fn act_on_agent(
        &self,
        op_name: &str,
        host: &str,
        client: &rex_client::RexHostClient,
        args: t::AgentsActArgs,
        timeout: Option<Duration>,
    ) -> Result<t::AgentActed, ToolError> {
        if args.action.is_some() && args.keys.is_some() {
            return Err(ToolError::invalid_input(
                "rex_agents_act: pass `action` or `keys`, not both",
            ));
        }
        let parse = |keys: &[String]| {
            keys.iter()
                .map(|k| crate::keys::parse(k))
                .collect::<Result<Vec<_>, _>>()
                .map_err(|e| ToolError::invalid_input(format!("rex_agents_act: {e}")))
        };
        let mut keys = parse(args.keys.as_deref().unwrap_or_default())?;
        if args.paste.is_none() && keys.is_empty() && args.action.is_none() {
            return Err(ToolError::invalid_input(
                "rex_agents_act: pass `paste`, `action`, `keys`, or a combination",
            ));
        }
        if keys.len() > MAX_KEYS {
            return Err(ToolError::invalid_input(format!(
                "rex_agents_act: `keys` takes at most {MAX_KEYS} keys"
            )));
        }
        let session_id = args.target.session_id.to_string();
        let target = agent_targets(
            client,
            &session_id,
            vec![args.target.block_id.to_string()],
            "agents_act",
            timeout,
        )
        .await?;
        // The pane's ID as Rex resolved it, which differs from what was passed for a label.
        let (block_id, label) = (target[0].1.clone(), target[0].2.clone());
        let deadline = tokio::time::Instant::now() + args.timeout_ms.duration();
        let mut watch = Box::pin(agents::Watch::start(
            client,
            vec![session_id.clone()],
            target,
            None,
            None,
            false,
            timeout,
        ))
        .await?;
        if watch.agents[&block_id].state() == t::AgentStatus::Exited {
            return Err(ToolError::new(
                ErrorCode::RexBlockClosed,
                format!("{block_id} has exited; there is nothing to send input to"),
            ));
        }
        let wait_for_finish = args.finish == Some(true);
        let not_sent = |watch| Acted::NotSent.output(wait_for_finish, watch, &block_id);

        if let Some(when) = &args.when
            && !when.contains(&watch.agents[&block_id].state())
        {
            let waited = Box::pin(watch.wait_until(client, deadline, timeout, |_, a| {
                when.contains(&a.state()) || a.state() == t::AgentStatus::Exited
            }))
            .await?;
            // An agent that quit has nothing to send input to, whatever `when` names.
            if matches!(waited, agents::Waited::TimedOut)
                || watch.agents[&block_id].state() == t::AgentStatus::Exited
            {
                return Ok(not_sent(watch));
            }
        }

        // A program can report `blocked` before its prompt takes keys: let the screen settle
        // first. The cap covers opening the data stream too.
        let settle = args
            .settle_ms
            .map_or(AGENT_SETTLE, crate::schema::Millis::duration);
        if !settle.is_zero() {
            let cap =
                (settle * 4).min(deadline.saturating_duration_since(tokio::time::Instant::now()));
            let quiet = client.wait_for_quiet(&session_id, &block_id, settle, cap);
            let _ = tokio::time::timeout(cap, quiet).await;
        }

        // From here until the input is sent, nothing else types into the pane: check its state
        // again, and start counting changes, with nothing in between. The prompt waited for can
        // be gone by now, answered by someone else, or the agent can have quit.
        let turn = client.input_turn(&session_id, &block_id).await;
        self.recheck_sessions(op_name, host, std::slice::from_ref(&session_id), timeout)
            .await?;
        watch = Box::pin(agents::Watch::start(
            client,
            vec![session_id.clone()],
            vec![(session_id.clone(), block_id.clone(), label)],
            None,
            None,
            false,
            timeout,
        ))
        .await?;
        let before = watch.agents[&block_id].clone();
        if before.state() == t::AgentStatus::Exited
            || args
                .when
                .as_ref()
                .is_some_and(|when| !when.contains(&before.state()))
        {
            return Ok(not_sent(watch));
        }
        if let Some(action) = &args.action {
            keys = parse(&agents::action_keys(&before, action)?)?;
        }
        let clear = if args.clear_input.unwrap_or(false) {
            parse(&agents::action_keys(&before, "clear")?)?
        } else {
            Vec::new()
        };
        let steps = agents::input_steps(
            &clear,
            args.paste.as_deref(),
            args.submit.unwrap_or(true),
            &keys,
        );
        // A slash command such as /new often changes no state, and `expect: []` says the input
        // needs none: the screen changing confirms those, as well as a change of state.
        let by_screen = args.expect.as_ref().is_some_and(Vec::is_empty)
            || (args.expect.is_none()
                && args
                    .paste
                    .as_deref()
                    .is_some_and(agents::looks_like_slash_command));
        let screen_before = if by_screen {
            Some(screen_text(client, &session_id, &block_id, timeout).await?)
        } else {
            None
        };
        client
            .send_input_in_turn(turn, &session_id, &block_id, steps, timeout)
            .await?;

        let finished_states = agents::finished_states(&before);
        let stops = [
            t::AgentStatus::Blocked,
            t::AgentStatus::Error,
            t::AgentStatus::Exited,
        ];
        let before_key = agents::seen_key(&before);
        let expect = args.expect.clone();
        // A program that hasn't reported yet can still confirm with its first report, if it is
        // a known agent (Codex reports nothing at its trust question); a plain terminal can't.
        let can_confirm = before.state() != t::AgentStatus::None
            || expect.is_some()
            || before.reported
            || agents::profile_for(before.app.as_deref(), before.process.as_deref()).is_some();
        // Input an agent accepts changes its state within moments, unless it was busy, or the
        // caller named a state to wait for that it isn't in yet.
        let bounded = before.state() != t::AgentStatus::Working
            && expect
                .as_ref()
                .is_none_or(|states| states.contains(&before.state()));
        let confirm_by = if bounded {
            deadline.min(tokio::time::Instant::now() + CONFIRM_WINDOW)
        } else {
            deadline
        };
        // A change counts, including a second prompt right after the first. Without `expect`
        // any change confirms; with it, a change into one of its states does, and stopping at
        // blocked, error or exited ends the wait unconfirmed.
        let confirmed = if let Some(screen_before) = &screen_before {
            let confirm_by = deadline.min(tokio::time::Instant::now() + SCREEN_CONFIRM_WINDOW);
            let mut confirmed = false;
            while !confirmed && tokio::time::Instant::now() < confirm_by {
                let step = confirm_by.min(tokio::time::Instant::now() + SCREEN_POLL);
                let waited = Box::pin(watch.wait_until(client, step, timeout, |_, a| {
                    agents::seen_key(a) != before_key
                }))
                .await?;
                confirmed = matches!(waited, agents::Waited::Matched(_))
                    || screen_text(client, &session_id, &block_id, timeout).await?
                        != *screen_before;
            }
            confirmed
        } else {
            can_confirm && {
                // Once it has moved, coming back to where it was counts too: done, working, done
                // is a whole new turn.
                let mut moved = false;
                let waited = Box::pin(watch.wait_until(client, confirm_by, timeout, |_, a| {
                    moved |= agents::seen_key(a) != before_key;
                    moved
                        && expect
                            .as_ref()
                            .is_none_or(|s| s.contains(&a.state()) || stops.contains(&a.state()))
                }))
                .await?;
                let now = watch.agents[&block_id].state();
                let matched = matches!(waited, agents::Waited::Matched(_));
                matched && expect.as_ref().is_none_or(|s| s.contains(&now))
            }
        };
        let acted = if !confirmed {
            Acted::Unconfirmed
        } else if !wait_for_finish {
            Acted::Confirmed { finished: None }
        } else {
            // Input the screen confirmed may still start a turn, such as /review: give it a
            // moment to. One that starts none, such as /clear, may still move the agent, from
            // done to idle say, but never to working: there is nothing to wait for.
            let busy = |state: t::AgentStatus| {
                matches!(state, t::AgentStatus::Working | t::AgentStatus::Blocked)
            };
            let mut started_none = false;
            if screen_before.is_some() && !busy(watch.agents[&block_id].state()) {
                let grace = deadline.min(tokio::time::Instant::now() + SLASH_TURN_GRACE);
                let waited = Box::pin(watch.wait_until(client, grace, timeout, |_, a| {
                    busy(a.state()) || stops.contains(&a.state())
                }))
                .await?;
                started_none = matches!(waited, agents::Waited::TimedOut);
            }
            // Waits only wake on a change, so once the input is confirmed, a finished state is
            // this turn's: the agent left the state the input found it in. That holds for
            // OpenCode too, which finishes on idle, where it also starts.
            // Such input can end its turn back at idle: Claude Code's /clear goes to working,
            // then idle, and never done.
            let mut finished_states = finished_states.clone();
            if screen_before.is_some() && !finished_states.contains(&t::AgentStatus::Idle) {
                finished_states.push(t::AgentStatus::Idle);
            }
            let now = watch.agents[&block_id].state();
            let finished = if started_none || finished_states.contains(&now) {
                true
            } else if stops.contains(&now) {
                false
            } else {
                let waited = Box::pin(watch.wait_until(client, deadline, timeout, |_, a| {
                    stops.contains(&a.state()) || finished_states.contains(&a.state())
                }))
                .await?;
                let end = watch.agents[&block_id].state();
                matches!(waited, agents::Waited::Matched(_)) && finished_states.contains(&end)
            };
            if finished {
                // A program can report the end of its turn before it has painted the reply:
                // Claude Code reports `done` from a hook and animates until its hooks finish.
                // Wait, briefly, for the screen to settle, so the reply reads back whole.
                let cap = REPLY_SETTLE
                    .min(deadline.saturating_duration_since(tokio::time::Instant::now()));
                let quiet = client.wait_for_quiet(&session_id, &block_id, AGENT_SETTLE, cap);
                let _ = tokio::time::timeout(cap, quiet).await;
            }
            Acted::Confirmed {
                finished: Some(finished),
            }
        };
        self.recheck_sessions(op_name, host, std::slice::from_ref(&session_id), timeout)
            .await?;
        Ok(acted.output(wait_for_finish, watch, &block_id))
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
                // Like `rex new`, a session starts with one terminal unless `initialWindows`
                // says otherwise (`[]` for none), so panes can be opened in it straight away.
                let one_terminal = !payload.contains_key("initial_windows");
                if one_terminal {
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
                    // Its terminal, when it runs a program, is remembered like any other. Its
                    // events can only be kept once the session exists: a program that closed
                    // its pane before then left no close to read back.
                    if one_terminal {
                        let mut watched = self
                            .keep_exits_for(client, created_id, &args.terminal)
                            .await;
                        if watched
                            && let Some(block) = res["initial_windows"][0]["block_ids"][0].as_str()
                        {
                            let payload = json!({ "session_id": created_id });
                            watched = client
                                .call("session.list_blocks", Some(payload), timeout)
                                .await
                                .is_ok_and(|listed| {
                                    listed["blocks"].as_array().is_some_and(|blocks| {
                                        blocks.iter().any(|b| b["block_id"] == block)
                                    })
                                });
                        }
                        self.record_launch(
                            host,
                            created_id,
                            &res["initial_windows"][0]["block_ids"],
                            None,
                            &args.terminal,
                            watched,
                        );
                    }
                }
                emit::<t::SessionsCreate>(RexResponse(res))
            }
            t::BlocksSplitBeside::NAME => {
                let args = parse_input::<t::BlocksSplitBeside>(obj)?;
                let (direction, side) = args.placement.unwrap_or(t::Placement::Right).split();
                let explicit = args.layout.is_some();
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
                // Rex takes an anchor or a window, not both; the anchor names its own window.
                match (args.anchor_id, args.window_id) {
                    (Some(anchor), _) => payload["anchor_id"] = Value::String(anchor),
                    (None, Some(window)) => payload["window_id"] = Value::String(window),
                    (None, None) => {}
                }
                if let Some(ratio) = args.ratio {
                    payload["ratio"] = json!(ratio);
                }
                if let Some(focus) = args.focus {
                    payload["focus"] = json!(focus);
                }
                let watched = !explicit
                    && Box::pin(self.keep_exits_for(client, &args.session_id, &args.terminal))
                        .await;
                let mut res = client
                    .call("session.new_split", Some(payload), timeout)
                    .await?;
                // One new pane is `blockId`, as other tools that open one return it.
                if let Some([block]) = res["block_ids"].as_array().map(Vec::as_slice) {
                    res["block_id"] = block.clone();
                }
                if !explicit {
                    self.record_launch(
                        host,
                        &args.session_id,
                        &res["block_ids"],
                        args.label.as_deref(),
                        &args.terminal,
                        watched,
                    );
                }
                emit::<t::BlocksSplitBeside>(RexResponse(res))
            }
            t::WindowsCreate::NAME => {
                let args = parse_input::<t::WindowsCreate>(obj)?;
                let explicit = args.layout.is_some();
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
                let watched = !explicit
                    && Box::pin(self.keep_exits_for(client, &args.session_id, &args.terminal))
                        .await;
                let res = client
                    .call("session.new_window", Some(payload), timeout)
                    .await?;
                if !explicit {
                    self.record_launch(
                        host,
                        &args.session_id,
                        &res["block_ids"],
                        None,
                        &args.terminal,
                        watched,
                    );
                }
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
                let explicit = args.layout.is_some();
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
                let watched = !explicit
                    && Box::pin(self.keep_exits_for(client, &args.session_id, &args.terminal))
                        .await;
                let res = client
                    .call("session.new_layer", Some(payload), timeout)
                    .await?;
                if !explicit {
                    self.record_launch(
                        host,
                        &args.session_id,
                        &res["block_ids"],
                        args.label.as_deref(),
                        &args.terminal,
                        watched,
                    );
                }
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
                emit::<t::TerminalsRun>(
                    Box::pin(self.run_command(host, client, args, timeout)).await?,
                )
            }
            t::TerminalsRestart::NAME => {
                let args = parse_input::<t::TerminalsRestart>(obj)?;
                let restarted =
                    Box::pin(self.restart_terminal(host, client, args, timeout)).await?;
                emit::<t::TerminalsRestart>(restarted)
            }
            // Boxed: the agents handlers are large futures, and inlining them all into this
            // match would make every dispatch future large enough to overflow a stack.
            t::AgentsList::NAME => {
                let args = parse_input::<t::AgentsList>(obj)?;
                let listed = Box::pin(self.list_agents(name, host, client, args, timeout));
                emit::<t::AgentsList>(listed.await?)
            }
            t::AgentsStart::NAME => {
                let args = parse_input::<t::AgentsStart>(obj)?;
                emit::<t::AgentsStart>(
                    Box::pin(self.start_agent(host, client, args, timeout)).await?,
                )
            }
            t::AgentsWaitFor::NAME => {
                let args = parse_input::<t::AgentsWaitFor>(obj)?;
                let waited = Box::pin(self.wait_for_agents(name, host, client, args, timeout));
                emit::<t::AgentsWaitFor>(waited.await?)
            }
            t::AgentsAct::NAME => {
                let args = parse_input::<t::AgentsAct>(obj)?;
                let acted = Box::pin(self.act_on_agent(name, host, client, args, timeout));
                emit::<t::AgentsAct>(acted.await?)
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
                let waited = Box::pin(self.wait_for_output(client, host, &args)).await?;
                emit::<t::TerminalsWaitForOutput>(waited)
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
                let waited = Box::pin(self.wait_for_exit(client, host, &args)).await?;
                emit::<t::TerminalsWaitForExit>(waited)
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
                        let name = event.view().map(|v| v.name.to_owned());
                        let name = name.as_deref().unwrap_or("");
                        if !may_read_copies {
                            if COPIED_TEXT_EVENTS.contains(&name) {
                                withhold_copied_text(&mut event.payload);
                            }
                            if RESUME_COMMAND_EVENTS.contains(&name) {
                                withhold_resume_commands(&mut event.payload);
                            }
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

/// Arguments that name a block, whose session a call without `sessionId` acts on.
const BLOCK_ID_KEYS: &[&str] = &[
    "blockId",
    "anchorId",
    "anchorBlockId",
    "otherBlockId",
    "beforeBlockId",
    "afterBlockId",
];

/// Why a call without `sessionId` has no session to act on.
fn missing_session(op: &OperationSpec, host: &str) -> String {
    if !op.session_default {
        format!(
            "sessionId is required: name the session for rex_{}",
            op.name
        )
    } else if host != "local" {
        format!(
            "sessionId is required on host `{host}`: `here` is the caller's pane on the local \
             host only. Pass a session from rex_sessions_list({{ host: \"{host}\" }}), or one \
             you created there"
        )
    } else {
        "sessionId is required: there is no current session (`here`) to default to, because \
         rex-mcp isn't running in a Rex pane or the grant can't see it. Pass a session from \
         rex_sessions_list, or create one"
            .to_owned()
    }
}

/// Adds a camelCase copy of each snake_case ID field (`session_id` → `sessionId`) at the top
/// level and in the objects of top-level lists, so a result's IDs feed the next call as is.
fn alias_ids(value: &mut Value) {
    fn alias_object(object: &mut Map<String, Value>) {
        let ids: Vec<(String, Value)> = object
            .iter()
            .filter(|(key, _)| key.contains('_') && (key.ends_with("_id") || key.ends_with("_ids")))
            .map(|(key, value)| (camel_case(key), value.clone()))
            .collect();
        for (key, value) in ids {
            object.entry(key).or_insert(value);
        }
    }
    let Some(object) = value.as_object_mut() else {
        return;
    };
    for list in object.values_mut().filter_map(Value::as_array_mut) {
        for item in list.iter_mut().filter_map(Value::as_object_mut) {
            alias_object(item);
        }
    }
    alias_object(object);
}

fn camel_case(snake: &str) -> String {
    let mut out = String::with_capacity(snake.len());
    let mut upper = false;
    for c in snake.chars() {
        if c == '_' {
            upper = true;
        } else if upper {
            out.extend(c.to_uppercase());
            upper = false;
        } else {
            out.push(c);
        }
    }
    out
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

/// The panes to watch in a session: each given as a block ID, a label or the end of an ID. A
/// full ID that is no longer a pane stays, and reads as exited.
async fn agent_targets(
    client: &rex_client::RexHostClient,
    session_id: &str,
    ids: Vec<String>,
    tool: &str,
    timeout: Option<Duration>,
) -> Result<Vec<(String, String, Option<String>)>, ToolError> {
    if ids.is_empty() {
        return Err(ToolError::invalid_input(format!(
            "rex_{tool}: `blockIds` needs at least one block"
        )));
    }
    let blocks = agents::terminal_blocks(client, session_id, timeout).await?;
    let mut targets = Vec::new();
    for id in ids {
        let id = if id.starts_with("block:") {
            id
        } else {
            let found = client
                .call(
                    "target.resolve",
                    Some(json!({ "kinds": ["block"], "queries": [id],
                                 "scope": { "session": session_id } })),
                    timeout,
                )
                .await?;
            let result = &found["results"][0];
            match result["status"].as_str() {
                Some("resolved") => result["target"]["block_id"]
                    .as_str()
                    .unwrap_or_default()
                    .to_owned(),
                Some("ambiguous") => {
                    let candidates = result["candidates"].as_array().cloned().unwrap_or_default();
                    return Err(ToolError::invalid_input(format!(
                        "rex_{tool}: `{id}` matches several blocks; pass one of their IDs: {}",
                        describe_candidates(&candidates, "block_id")
                    )));
                }
                _ => {
                    return Err(ToolError::new(
                        ErrorCode::RexNotFound,
                        format!("no block in session {session_id} matches `{id}`"),
                    ));
                }
            }
        };
        let found = blocks.iter().find(|(b, _)| *b == id);
        // A pane that is gone stays, and reads as exited; one in another session is refused.
        if found.is_none() && client.session_for_block(&id).await?.is_some() {
            return Err(ToolError::new(
                ErrorCode::RexNotFound,
                format!("{id} is not a terminal in session {session_id}"),
            ));
        }
        let label = found.and_then(|(_, l)| l.clone());
        targets.push((session_id.to_owned(), id, label));
    }
    Ok(targets)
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

/// How an `agents_act` call ended. Each case holds only what can be true of it: nothing sent
/// can't be confirmed, and only confirmed input can have finished a turn.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Acted {
    /// The agent never reached `when` in time, left it, or quit before the input's turn.
    NotSent,
    /// Sent, but no change in the agent showed it took the input.
    Unconfirmed,
    /// Sent and taken. `finished` is whether the turn then finished, when asked to wait for it.
    Confirmed { finished: Option<bool> },
}

impl Acted {
    /// `(sent, confirmed, finished)` as the tool reports them. With `finish`, input that wasn't
    /// sent or confirmed didn't finish a turn; without it, `finished` is absent.
    fn flags(self, wait_for_finish: bool) -> (bool, bool, Option<bool>) {
        let unfinished = wait_for_finish.then_some(false);
        match self {
            Acted::NotSent => (false, false, unfinished),
            Acted::Unconfirmed => (true, false, unfinished),
            Acted::Confirmed { finished } => (true, true, finished),
        }
    }

    fn output(self, wait_for_finish: bool, watch: agents::Watch, block_id: &str) -> t::AgentActed {
        let (sent, confirmed, finished) = self.flags(wait_for_finish);
        t::AgentActed {
            sent,
            confirmed,
            finished,
            cursor: watch.cursor(),
            agent: watch.into_agent(block_id).view(),
        }
    }
}

/// Adds what is in each terminal of a `session.list_blocks` response: its working directory,
/// the program in its foreground, and whether its program exited, which tell one pane from
/// another better than a label. A terminal whose details couldn't be read says why instead.
async fn add_block_details(
    client: &rex_client::RexHostClient,
    session_id: &str,
    listed: &mut Value,
    timeout: Option<Duration>,
) {
    let Some(blocks) = listed.get_mut("blocks").and_then(Value::as_array_mut) else {
        return;
    };
    let terminals: Vec<Option<String>> = blocks
        .iter()
        .map(|block| {
            let terminal = block["creator_name"] == "com.superlogical.terminal"
                || block["flavor"] == t::TERMINAL_FLAVOR;
            terminal
                .then(|| block["block_id"].as_str().map(str::to_owned))
                .flatten()
        })
        .collect();
    let reads = terminals.iter().map(|block| async move {
        match block {
            Some(block) => Some(
                client
                    .call_block_method(session_id, block, "process", None, timeout)
                    .await,
            ),
            None => None,
        }
    });
    let processes = futures_util::future::join_all(reads).await;
    for (block, process) in blocks.iter_mut().zip(processes) {
        let (Some(block), Some(process)) = (block.as_object_mut(), process) else {
            continue;
        };
        let process = match process {
            Ok(process) => process,
            Err(error) => {
                let code = Value::String(ToolError::from(error).code.as_str().to_owned());
                block.insert("details_error".to_owned(), code);
                continue;
            }
        };
        let present = |key: &str| process.get(key).filter(|p| p.is_object());
        let running = present("foreground").or_else(|| present("child"));
        let field = |name: &str| {
            running
                .and_then(|p| p.get(name))
                .cloned()
                .unwrap_or(Value::Null)
        };
        block.insert("cwd".to_owned(), field("cwd"));
        block.insert("program".to_owned(), field("name"));
        let exit = process.pointer("/last_exit/exit_code").cloned();
        let exited = running.is_none() && exit.is_some();
        block.insert("exited".to_owned(), Value::Bool(exited));
        if exited {
            block.insert("exit_code".to_owned(), exit.unwrap_or(Value::Null));
        }
    }
}

/// The text on a terminal's screen, to tell whether input changed it.
async fn screen_text(
    client: &rex_client::RexHostClient,
    session_id: &str,
    block_id: &str,
    timeout: Option<Duration>,
) -> Result<Vec<String>, ToolError> {
    Ok(client
        .read_tail(session_id, block_id, Some(SCREEN_BYTES), timeout)
        .await?
        .line_strings())
}

/// How much of the screen `agents_act` compares, before and after input.
const SCREEN_BYTES: usize = 16 * 1024;

/// How long `agents_act` waits for input to change an agent's state, when it wasn't busy,
/// before saying it wasn't confirmed.
const CONFIRM_WINDOW: Duration = Duration::from_secs(15);
/// How long `agents_act` waits for the screen or the state to change after a slash command
/// or input sent with `expect: []`.
const SCREEN_CONFIRM_WINDOW: Duration = Duration::from_secs(3);
/// How often `agents_act` looks at the screen while it waits for that.
const SCREEN_POLL: Duration = Duration::from_millis(200);
/// How long, after the screen confirmed such input, `agents_act` with `finish` waits for the
/// agent to start working before deciding the input started no turn.
const SLASH_TURN_GRACE: Duration = Duration::from_secs(2);
/// How long `agents_act` waits for a quiet screen before sending, unless told otherwise.
const AGENT_SETTLE: Duration = Duration::from_millis(300);
/// The most `agents_act` waits, after a turn finishes, for the screen to settle.
const REPLY_SETTLE: Duration = Duration::from_secs(3);
/// How long a just-started agent's screen must be quiet before `agents_start` stops waiting for
/// its first report.
const START_QUIET: Duration = Duration::from_secs(3);

/// A pane or session that closed between being listed and being read: skipped by the calls
/// that look at many, rather than failing them.
fn closed_meanwhile(e: &ToolError) -> bool {
    e.is(ErrorCode::RexNotFound)
        || e.is(ErrorCode::RexBlockClosed)
        || e.is(ErrorCode::RexSessionNotFound)
}

/// Rex events that carry text a program copied, or the user selected, in a terminal.
pub(crate) const COPIED_TEXT_EVENTS: [&str; 2] = ["clipboard_written", "selection_copied"];

/// Rex events that carry a command a program reported for resuming it, which can hold a secret
/// such as a token passed as a flag.
pub(crate) const RESUME_COMMAND_EVENTS: [&str; 1] = ["program_resume_changed"];

/// Removes resume commands from a `program_resume_changed` event, however Rex nests it, for
/// grants without `rex:files`. The rest of each record stays.
fn withhold_resume_commands(value: &mut Value) {
    match value {
        Value::Object(obj) => {
            if obj.remove("command").is_some() {
                obj.insert(
                    "command_withheld".into(),
                    json!("reading resume commands needs rex:files"),
                );
            }
            obj.values_mut().for_each(withhold_resume_commands);
        }
        Value::Array(items) => items.iter_mut().for_each(withhold_resume_commands),
        _ => {}
    }
}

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
/// The kind of block that holds a restarting pane's place while its old program stops: one
/// that runs nothing, so none of the user's code starts and stops with it.
const PLACEHOLDER_FLAVOR: &str = "com.superlogical.fs.fs";

/// Most bytes of an exited program's output `terminals_restart` returns.
const RESTART_TAIL_BYTES: usize = 4 * 1024;

/// How long a wait or close that found a pane gone waits for Rex's word that it closed, which
/// can come just after.
const CLOSE_EVENT_WAIT: Duration = Duration::from_secs(2);

/// For `agents_waitFor`'s `blockIds` without a session: the first pane named by full ID, or
/// else the first named, as `blockId`, for [`RexDispatcher::default_session`].
fn first_named_block(obj: &Map<String, Value>) -> Option<Map<String, Value>> {
    let ids: Vec<&str> = obj
        .get("blockIds")?
        .as_array()?
        .iter()
        .filter_map(Value::as_str)
        .map(str::trim)
        .collect();
    let first = ids
        .iter()
        .find(|id| id.starts_with("block:"))
        .or_else(|| ids.first())?;
    Some(Map::from_iter([(
        "blockId".to_owned(),
        Value::from(*first),
    )]))
}

/// The operations that answer for a pane this grant started on a program after Rex closed it
/// on exit.
fn answers_closed(op: &str) -> bool {
    [
        t::TerminalsWaitForOutput::NAME,
        t::TerminalsWaitForExit::NAME,
        t::BlocksClose::NAME,
    ]
    .contains(&op)
}

/// Rex's answer for a pane that is gone, or that closed or lost its program while a call
/// watched it.
fn gone(e: &rex_client::RexError) -> bool {
    matches!(
        e,
        rex_client::RexError::NotFound(_)
            | rex_client::RexError::BlockClosed(_)
            | rex_client::RexError::TerminalExited { .. }
    )
}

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
    fn an_act_outcome_reports_only_consistent_flags() {
        use Acted::*;
        // Without `finish`, `finished` is absent whatever happened.
        for acted in [NotSent, Unconfirmed, Confirmed { finished: None }] {
            assert_eq!(acted.flags(false).2, None, "{acted:?}");
        }
        assert_eq!(NotSent.flags(true), (false, false, Some(false)));
        assert_eq!(Unconfirmed.flags(true), (true, false, Some(false)));
        assert_eq!(
            Confirmed {
                finished: Some(true)
            }
            .flags(true),
            (true, true, Some(true))
        );
        // No outcome is confirmed without being sent, or finished without being confirmed.
        for wait in [false, true] {
            for acted in [
                NotSent,
                Unconfirmed,
                Confirmed { finished: None },
                Confirmed {
                    finished: Some(false),
                },
                Confirmed {
                    finished: Some(true),
                },
            ] {
                let (sent, confirmed, finished) = acted.flags(wait);
                assert!(sent || !confirmed);
                assert!(confirmed || finished != Some(true));
            }
        }
    }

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

    #[test]
    fn resume_commands_are_withheld_however_deeply_rex_nests_them() {
        let mut event = json!({
            "type": "session_event",
            "payload": { "session_id": "session:s", "event": { "type": "block_event", "payload": {
                "block_id": "block:a", "name": "program_resume_changed",
                "payload": { "records": [
                    { "program": "claude", "command": ["claude", "--token", "s3cret"], "cwd": "/w" },
                ] },
            } } },
        });
        withhold_resume_commands(&mut event);
        let text = event.to_string();
        assert!(!text.contains("s3cret"), "{text}");
        let record = event
            .pointer("/payload/event/payload/payload/records/0")
            .unwrap();
        assert_eq!(
            record["command_withheld"],
            "reading resume commands needs rex:files"
        );
        assert_eq!(record["program"], "claude");
        assert_eq!(record["cwd"], "/w");
    }
}
