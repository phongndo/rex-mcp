//! Scoped permissions, host/session confinement, and append-only JSONL audit logging.

mod audit;
mod scope;

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, RwLock};

use serde::{Deserialize, Serialize};
use thiserror::Error;

pub use audit::{AuditEntry, AuditLogger};
pub use scope::{Preset, Scope, ScopeParseError};

/// Which Rex hosts a principal may address.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum HostRule {
    /// Only the default `"local"` Rex server.
    LocalOnly,
    /// Explicit set of allowed host labels (e.g. `["local", "buildbox"]`).
    AllowList { hosts: BTreeSet<String> },
    /// Any host reachable from the server.
    All,
}

impl HostRule {
    pub fn allows(&self, host: &str) -> bool {
        match self {
            HostRule::LocalOnly => host == "local",
            HostRule::AllowList { hosts } => hosts.contains(host),
            HostRule::All => true,
        }
    }
}

/// Which Rex sessions a principal may mutate (or target).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum SessionRule {
    /// Any session on an allowed host.
    All,
    /// Sessions whose label starts with one of the configured prefixes.
    AllowPrefixes { prefixes: Vec<String> },
    /// Mutations are confined to sessions created by this principal.
    OwnedOnly,
    /// Both the session label and ownership must satisfy the grant.
    OwnedWithPrefixes { prefixes: Vec<String> },
}

impl SessionRule {
    pub fn prefixes(&self) -> Option<&[String]> {
        match self {
            Self::AllowPrefixes { prefixes } | Self::OwnedWithPrefixes { prefixes } => {
                Some(prefixes)
            }
            _ => None,
        }
    }

    pub fn requires_ownership(&self) -> bool {
        matches!(self, Self::OwnedOnly | Self::OwnedWithPrefixes { .. })
    }
}

/// Effective authorization policy attached to an authenticated principal or local stdio session.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GrantPolicy {
    pub scopes: BTreeSet<Scope>,
    pub hosts: HostRule,
    pub sessions: SessionRule,
    /// Whether `OwnedOnly` still allows reading non-owned sessions when `rex:read` is granted.
    pub allow_read_unowned: bool,
    /// When set, a call this policy denies becomes a pending approval request that the owner can
    /// approve from the `rex-mcp approvals` CLI instead of failing outright.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub approvals: bool,
}

impl GrantPolicy {
    pub fn from_preset(preset: Preset) -> Self {
        match preset {
            Preset::ReadOnly => Self {
                scopes: [Scope::RexRead].into_iter().collect(),
                hosts: HostRule::LocalOnly,
                sessions: SessionRule::All,
                allow_read_unowned: true,
                approvals: false,
            },
            Preset::Sandboxed => Self {
                scopes: [
                    Scope::RexRead,
                    Scope::RexLayout,
                    Scope::RexWrite,
                    Scope::RexSessionAdmin,
                ]
                .into_iter()
                .collect(),
                hosts: HostRule::LocalOnly,
                sessions: SessionRule::OwnedOnly,
                allow_read_unowned: false,
                approvals: false,
            },
            Preset::Operator => Self {
                scopes: [
                    Scope::RexRead,
                    Scope::RexLayout,
                    Scope::RexWrite,
                    Scope::RexFiles,
                    Scope::RexSessionAdmin,
                    Scope::RexClient,
                ]
                .into_iter()
                .collect(),
                hosts: HostRule::All,
                sessions: SessionRule::All,
                allow_read_unowned: true,
                approvals: false,
            },
            Preset::Full => Self {
                scopes: Scope::all().into_iter().collect(),
                hosts: HostRule::All,
                sessions: SessionRule::All,
                allow_read_unowned: true,
                approvals: false,
            },
        }
    }

    pub fn has_scope(&self, scope: Scope) -> bool {
        self.scopes.contains(&scope)
    }

    pub fn scope_string(&self) -> String {
        self.scopes
            .iter()
            .copied()
            .map(Scope::as_str)
            .collect::<Vec<_>>()
            .join(" ")
    }
}

/// Identity of the calling harness, OAuth client, or bearer token.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Principal {
    pub id: String,
    pub label: String,
    pub policy: GrantPolicy,
}

impl Principal {
    pub fn local_stdio(preset: Preset) -> Self {
        Self {
            id: "local:stdio".to_owned(),
            label: "local-stdio".to_owned(),
            policy: GrantPolicy::from_preset(preset),
        }
    }
}

/// A single Rex operation being checked against [`GrantPolicy`].
#[derive(Clone, Debug)]
pub struct ActionRequest<'a> {
    pub operation: &'a str,
    pub required_scope: Scope,
    pub is_mutation: bool,
    pub host: &'a str,
    pub session_id: Option<&'a str>,
    pub session_label: Option<&'a str>,
    pub block_id: Option<&'a str>,
}

/// Structured policy denial reason (maps cleanly to OAuth 2.1 `403 insufficient_scope` or MCP tool errors).
#[derive(Clone, Debug, PartialEq, Eq, Error)]
pub enum PolicyDenied {
    #[error("missing required scope `{required}` for operation `{operation}`")]
    MissingScope { operation: String, required: Scope },
    #[error("host `{host}` is not allowed by this grant")]
    HostDenied { host: String },
    #[error("session `{session_id}` is outside this grant's allowed boundary ({reason})")]
    SessionDenied { session_id: String, reason: String },
}

impl PolicyDenied {
    pub fn required_scope(&self) -> Option<Scope> {
        match self {
            PolicyDenied::MissingScope { required, .. } => Some(*required),
            _ => None,
        }
    }
}

type OwnedSessionsMap = BTreeMap<String, BTreeSet<(String, String)>>;

/// Tracks which `(host, session_id)` pairs were created by each principal for `OwnedOnly` enforcement.
#[derive(Clone, Default, Debug)]
pub struct OwnershipRegistry {
    inner: Arc<RwLock<OwnedSessionsMap>>,
}

impl OwnershipRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn record_session(&self, principal_id: &str, host: &str, session_id: &str) {
        if let Ok(mut guard) = self.inner.write() {
            guard
                .entry(principal_id.to_owned())
                .or_default()
                .insert((host.to_owned(), session_id.to_owned()));
        }
    }

    pub fn owns_session(&self, principal_id: &str, host: &str, session_id: &str) -> bool {
        self.inner
            .read()
            .ok()
            .and_then(|guard| {
                guard
                    .get(principal_id)
                    .map(|set| set.contains(&(host.to_owned(), session_id.to_owned())))
            })
            .unwrap_or(false)
    }

    pub fn owned_sessions(&self, principal_id: &str, host: &str) -> Vec<String> {
        self.inner
            .read()
            .ok()
            .and_then(|guard| {
                guard.get(principal_id).map(|set| {
                    set.iter()
                        .filter(|(h, _)| h == host)
                        .map(|(_, s)| s.clone())
                        .collect()
                })
            })
            .unwrap_or_default()
    }
}

/// Evaluates [`ActionRequest`]s against a [`Principal`] and records audit entries.
#[derive(Clone)]
pub struct PolicyEngine {
    ownership: OwnershipRegistry,
    audit: AuditLogger,
}

impl PolicyEngine {
    pub fn new(ownership: OwnershipRegistry, audit: AuditLogger) -> Self {
        Self { ownership, audit }
    }

    pub fn ownership(&self) -> &OwnershipRegistry {
        &self.ownership
    }

    pub fn audit(&self) -> &AuditLogger {
        &self.audit
    }

    pub fn authorize(
        &self,
        principal: &Principal,
        action: &ActionRequest<'_>,
    ) -> Result<(), PolicyDenied> {
        let decision = self.check(principal, action);
        self.audit.record(AuditEntry::from_decision(
            principal,
            action,
            decision.as_ref().err(),
        ));
        decision
    }

    /// Authorizes access to a caller's own registry. Individual objects must still be
    /// checked against their stored host and session before they are exposed.
    pub fn authorize_untargeted(
        &self,
        principal: &Principal,
        operation: &str,
        required_scope: Scope,
    ) -> Result<(), PolicyDenied> {
        let action = ActionRequest {
            operation,
            required_scope,
            is_mutation: false,
            host: "*",
            session_id: None,
            session_label: None,
            block_id: None,
        };
        let decision = Self::check_scope(principal, &action);
        self.audit.record(AuditEntry::from_decision(
            principal,
            &action,
            decision.as_ref().err(),
        ));
        decision
    }

    fn check_scope(principal: &Principal, action: &ActionRequest<'_>) -> Result<(), PolicyDenied> {
        if principal.policy.has_scope(action.required_scope) {
            return Ok(());
        }
        Err(PolicyDenied::MissingScope {
            operation: action.operation.to_owned(),
            required: action.required_scope,
        })
    }

    pub fn check(
        &self,
        principal: &Principal,
        action: &ActionRequest<'_>,
    ) -> Result<(), PolicyDenied> {
        Self::check_scope(principal, action)?;
        if !principal.policy.hosts.allows(action.host) {
            return Err(PolicyDenied::HostDenied {
                host: action.host.to_owned(),
            });
        }
        if let Some(session_id) = action.session_id {
            let rule = &principal.policy.sessions;
            if let Some(prefixes) = rule.prefixes()
                && !action
                    .session_label
                    .is_some_and(|label| prefixes.iter().any(|p| label.starts_with(p)))
            {
                return Err(PolicyDenied::SessionDenied {
                    session_id: session_id.to_owned(),
                    reason: format!("label must match prefixes {prefixes:?}"),
                });
            }
            if rule.requires_ownership()
                && (action.is_mutation || !principal.policy.allow_read_unowned)
                && !self
                    .ownership
                    .owns_session(&principal.id, action.host, session_id)
            {
                return Err(PolicyDenied::SessionDenied {
                    session_id: session_id.to_owned(),
                    reason: "grant is confined to sessions created by this client".to_owned(),
                });
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn readonly_allows_reads_and_blocks_writes() {
        let engine = PolicyEngine::new(OwnershipRegistry::new(), AuditLogger::noop());
        let p = Principal {
            id: "oauth:dots".into(),
            label: "openai-dots".into(),
            policy: GrantPolicy::from_preset(Preset::ReadOnly),
        };
        assert!(
            engine
                .authorize(
                    &p,
                    &ActionRequest {
                        operation: "sessions_view",
                        required_scope: Scope::RexRead,
                        is_mutation: false,
                        host: "local",
                        session_id: Some("session:1"),
                        session_label: None,
                        block_id: None,
                    }
                )
                .is_ok()
        );
        let err = engine
            .authorize(
                &p,
                &ActionRequest {
                    operation: "terminals_writeLine",
                    required_scope: Scope::RexWrite,
                    is_mutation: true,
                    host: "local",
                    session_id: Some("session:1"),
                    session_label: None,
                    block_id: Some("block:1"),
                },
            )
            .unwrap_err();
        assert_eq!(err.required_scope(), Some(Scope::RexWrite));
    }

    #[test]
    fn sandboxed_confines_to_owned_sessions_and_local_host() {
        let ownership = OwnershipRegistry::new();
        let engine = PolicyEngine::new(ownership.clone(), AuditLogger::noop());
        let p = Principal {
            id: "tok:grok".into(),
            label: "grok-bot".into(),
            policy: GrantPolicy::from_preset(Preset::Sandboxed),
        };
        // Cannot touch someone else's session.
        assert!(matches!(
            engine.authorize(
                &p,
                &ActionRequest {
                    operation: "terminals_writeLine",
                    required_scope: Scope::RexWrite,
                    is_mutation: true,
                    host: "local",
                    session_id: Some("session:other"),
                    session_label: None,
                    block_id: None,
                }
            ),
            Err(PolicyDenied::SessionDenied { .. })
        ));
        // Creating a session records ownership, then writes succeed.
        ownership.record_session(&p.id, "local", "session:mine");
        assert!(
            engine
                .authorize(
                    &p,
                    &ActionRequest {
                        operation: "terminals_writeLine",
                        required_scope: Scope::RexWrite,
                        is_mutation: true,
                        host: "local",
                        session_id: Some("session:mine"),
                        session_label: None,
                        block_id: None,
                    }
                )
                .is_ok()
        );
        // Remote host is blocked on default sandboxed preset.
        assert!(matches!(
            engine.authorize(
                &p,
                &ActionRequest {
                    operation: "sessions_list",
                    required_scope: Scope::RexRead,
                    is_mutation: false,
                    host: "buildbox",
                    session_id: None,
                    session_label: None,
                    block_id: None,
                }
            ),
            Err(PolicyDenied::HostDenied { .. })
        ));
    }

    #[test]
    fn prefix_rule_enforces_session_labels() {
        let engine = PolicyEngine::new(OwnershipRegistry::new(), AuditLogger::noop());
        let mut policy = GrantPolicy::from_preset(Preset::Operator);
        policy.sessions = SessionRule::AllowPrefixes {
            prefixes: vec!["agent-".into()],
        };
        let p = Principal {
            id: "oauth:muse".into(),
            label: "meta-muse".into(),
            policy,
        };
        assert!(
            engine
                .authorize(
                    &p,
                    &ActionRequest {
                        operation: "terminals_writeLine",
                        required_scope: Scope::RexWrite,
                        is_mutation: true,
                        host: "local",
                        session_id: Some("session:1"),
                        session_label: Some("agent-ci"),
                        block_id: None,
                    }
                )
                .is_ok()
        );
        assert!(matches!(
            engine.authorize(
                &p,
                &ActionRequest {
                    operation: "terminals_writeLine",
                    required_scope: Scope::RexWrite,
                    is_mutation: true,
                    host: "local",
                    session_id: Some("session:2"),
                    session_label: Some("personal-banking"),
                    block_id: None,
                }
            ),
            Err(PolicyDenied::SessionDenied { .. })
        ));
    }

    #[test]
    fn audit_logger_writes_jsonl_entries() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.jsonl");
        let engine = PolicyEngine::new(OwnershipRegistry::new(), AuditLogger::file(&path).unwrap());
        let p = Principal::local_stdio(Preset::ReadOnly);
        let _ = engine.authorize(
            &p,
            &ActionRequest {
                operation: "server_stop",
                required_scope: Scope::RexServerAdmin,
                is_mutation: true,
                host: "local",
                session_id: None,
                session_label: None,
                block_id: None,
            },
        );
        let content = std::fs::read_to_string(&path).unwrap();
        let line: serde_json::Value = serde_json::from_str(content.trim()).unwrap();
        assert_eq!(line["decision"], "deny");
        assert_eq!(line["operation"], "server_stop");
        assert_eq!(line["required_scope"], "rex:server:admin");
    }
}
