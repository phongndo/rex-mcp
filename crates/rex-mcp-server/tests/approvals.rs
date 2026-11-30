use std::sync::Arc;

use rex_auth::AuthStore;
use rex_client::{AmbientContext, RexConfig, RexRuntimePool};
use rex_mcp_server::{ErrorCode, RexDispatcher, ToolError, WebhookBroker, build_catalog};
use rex_policy::{AuditLogger, OwnershipRegistry, PolicyEngine, Preset, Principal};
use serde_json::{Value, json};

fn dispatcher(store: &AuthStore, approvals: bool) -> RexDispatcher {
    // Nothing listens here: every call in these tests is decided before Rex is contacted,
    // except the approved one, which must get past policy and fail only on the connection.
    let pool = Arc::new(RexRuntimePool::new(
        RexConfig::with_address("ws://127.0.0.1:9").unwrap(),
    ));
    let mut principal = Principal::local_stdio(Preset::Sandboxed);
    principal.id = "grant:bot".into();
    principal.policy.approvals = approvals;
    RexDispatcher::new(
        pool,
        Arc::new(build_catalog()),
        PolicyEngine::new(OwnershipRegistry::new(), AuditLogger::noop()),
        principal,
        AmbientContext::default(),
        WebhookBroker::default(),
    )
    .with_approvals(Some(store.clone()))
}

fn approval_id(error: &ToolError) -> String {
    assert_eq!(error.code, ErrorCode::ApprovalRequired, "{error}");
    assert_eq!(error.details["operation"], "terminals_writeLine");
    // The text form still carries the request as JSON after the code.
    let text = error.to_string();
    let parsed: Value =
        serde_json::from_str(text.strip_prefix("ApprovalRequired: ").unwrap()).unwrap();
    assert_eq!(parsed["approvalId"], error.details["approvalId"]);
    error.details["approvalId"].as_str().unwrap().to_owned()
}

fn write_line() -> Value {
    json!({ "sessionId": "session:not-mine", "blockId": "block:1", "text": "make deploy" })
}

#[tokio::test]
async fn denied_calls_become_single_use_approval_requests() {
    let store = AuthStore::in_memory();
    let bot = dispatcher(&store, true);

    let denied_id = approval_id(
        &bot.dispatch("terminals_writeLine", write_line())
            .await
            .unwrap_err(),
    );
    let pending = bot
        .dispatch("approvals_wait", json!({ "approvalId": denied_id }))
        .await
        .unwrap();
    assert_eq!(pending["status"], "pending");
    let listed = store.list_approvals(false).unwrap();
    assert_eq!(listed[0].arguments["text"], "make deploy");
    store.decide_approval(&denied_id, false, false).unwrap();
    let denied = bot
        .dispatch("approvals_wait", json!({ "approvalId": denied_id }))
        .await
        .unwrap();
    assert_eq!(denied["status"], "denied");

    let id = approval_id(
        &bot.dispatch("terminals_writeLine", write_line())
            .await
            .unwrap_err(),
    );
    store.decide_approval(&id, true, false).unwrap();
    let ran = bot
        .dispatch(
            "approvals_wait",
            json!({ "approvalId": id, "timeoutMs": 1000 }),
        )
        .await
        .unwrap();
    assert_eq!(ran["status"], "approved");
    let error = ran["error"].as_str().unwrap();
    let code = ran["failure"]["code"].as_str().unwrap();
    assert!(
        !matches!(code, "PolicyDenied" | "ApprovalRequired"),
        "the approved call must get past policy: {error}"
    );
    assert!(error.starts_with(&format!("{code}: ")), "{error}");
    let reused = bot
        .dispatch("approvals_wait", json!({ "approvalId": id }))
        .await
        .unwrap_err();
    assert_eq!(reused.code, ErrorCode::RexInvalidInput);
    assert!(reused.message.contains("already used"), "{reused}");

    // The waiver covered only that one call: the same call asks again.
    approval_id(
        &bot.dispatch("terminals_writeLine", write_line())
            .await
            .unwrap_err(),
    );

    // Another grant cannot wait on (or run) this grant's request.
    let mut other = Principal::local_stdio(Preset::Sandboxed);
    other.id = "grant:other".into();
    other.policy.approvals = true;
    let stranger = RexDispatcher::new(
        Arc::new(RexRuntimePool::new(
            RexConfig::with_address("ws://127.0.0.1:9").unwrap(),
        )),
        Arc::new(build_catalog()),
        PolicyEngine::new(OwnershipRegistry::new(), AuditLogger::noop()),
        other,
        AmbientContext::default(),
        WebhookBroker::default(),
    )
    .with_approvals(Some(store.clone()));
    let foreign = stranger
        .dispatch("approvals_wait", json!({ "approvalId": id }))
        .await
        .unwrap_err();
    assert_eq!(foreign.code, ErrorCode::RexInvalidInput);
    assert!(foreign.message.contains("unknown approvalId"), "{foreign}");
}

#[tokio::test]
async fn grants_without_approvals_are_denied_outright() {
    let store = AuthStore::in_memory();
    let bot = dispatcher(&store, false);
    let error = bot
        .dispatch("terminals_writeLine", write_line())
        .await
        .unwrap_err();
    assert_eq!(error.code, ErrorCode::PolicyDenied, "{error}");
    assert!(error.to_string().starts_with("PolicyDenied: "), "{error}");
    assert!(store.list_approvals(true).unwrap().is_empty());
}
