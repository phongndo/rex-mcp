mod database;

use database::Database;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use hmac::{Hmac, Mac};
use rand::RngCore;
use rex_policy::{GrantPolicy, HostRule, Preset, Principal, SessionRule};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use thiserror::Error;
use time::OffsetDateTime;
use uuid::Uuid;

#[derive(Debug, Error)]
pub enum AuthError {
    #[error("storage I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("storage serialization error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("unauthorized: {0}")]
    Unauthorized(String),
    #[error("invalid_request: {0}")]
    InvalidRequest(String),
    #[error("invalid_grant: {0}")]
    InvalidGrant(String),
    #[error("unsupported grant_type `{0}`")]
    UnsupportedGrantType(String),
    #[error("token `{0}` not found")]
    NotFound(String),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TokenKind {
    Bearer,
    OAuthAccess,
    OAuthRefresh,
}

impl TokenKind {
    /// Its name in listings. The auth store keeps serde's own spelling (`o_auth_access`), so
    /// older versions can still read a store a newer one wrote.
    pub fn listed_name(self) -> &'static str {
        match self {
            Self::Bearer => "bearer",
            Self::OAuthAccess => "oauth_access",
            Self::OAuthRefresh => "oauth_refresh",
        }
    }
}

fn serialize_listed_kind<S: serde::Serializer>(kind: &TokenKind, s: S) -> Result<S::Ok, S::Error> {
    s.serialize_str(kind.listed_name())
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct StoredToken {
    id: String,
    label: String,
    token_hash: String,
    principal_id: String,
    #[serde(default)]
    client_id: Option<String>,
    kind: TokenKind,
    policy: GrantPolicy,
    audience: Option<String>,
    created_at_unix: i64,
    expires_at_unix: Option<i64>,
    revoked: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct StoredPairingCode {
    id: String,
    code_hash: String,
    label: Option<String>,
    max_preset: Preset,
    policy: GrantPolicy,
    created_at_unix: i64,
    expires_at_unix: i64,
    consumed: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct OAuthClient {
    pub client_id: String,
    pub client_name: String,
    pub redirect_uris: Vec<String>,
    pub created_at_unix: i64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct StoredAuthCode {
    code_hash: String,
    client_id: String,
    client_name: String,
    redirect_uri: String,
    code_challenge: String,
    resource: Option<String>,
    policy: GrantPolicy,
    expires_at_unix: i64,
    consumed: bool,
}

impl StoredAuthCode {
    fn check_exchange(
        &self,
        client_id: &str,
        redirect_uri: &str,
        code_verifier: &str,
        resource: Option<&str>,
    ) -> Result<(), AuthError> {
        if self.client_id != client_id || self.redirect_uri != redirect_uri {
            return Err(AuthError::InvalidGrant(
                "client_id or redirect_uri mismatch".to_owned(),
            ));
        }
        if !verify_pkce_s256(code_verifier, &self.code_challenge) {
            return Err(AuthError::InvalidGrant(
                "PKCE S256 verification failed".to_owned(),
            ));
        }
        if let (Some(bound), Some(req)) = (self.resource.as_deref(), resource)
            && bound != req
        {
            return Err(AuthError::InvalidGrant(
                "RFC 8707 resource audience mismatch".to_owned(),
            ));
        }

        Ok(())
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct PersistedState {
    #[serde(skip)]
    token_ids: HashMap<String, String>,
    tokens: BTreeMap<String, StoredToken>,
    pairing_codes: BTreeMap<String, StoredPairingCode>,
    clients: BTreeMap<String, OAuthClient>,
    #[serde(default)]
    registration_key: Option<String>,
    auth_codes: BTreeMap<String, StoredAuthCode>,
    #[serde(default)]
    approvals: BTreeMap<String, ApprovalRecord>,
}

impl PersistedState {
    fn pairing_code(&mut self, code: &str) -> Result<&mut StoredPairingCode, AuthError> {
        let hash = sha256_hex(normalize_pairing_code(code).as_bytes());
        let now = now_unix();
        self.pairing_codes
            .values_mut()
            .find(|entry| {
                !entry.consumed && entry.expires_at_unix > now && ct_eq_str(&entry.code_hash, &hash)
            })
            .ok_or_else(|| AuthError::Unauthorized("invalid or expired pairing code".to_owned()))
    }

    fn client_name(&self, client_id: &str, redirect_uri: &str) -> Result<String, AuthError> {
        if let Some(client) = self.clients.get(client_id) {
            if !client.redirect_uris.iter().any(|u| u == redirect_uri) {
                return Err(AuthError::InvalidRequest(
                    "redirect_uri is not registered for this client".to_owned(),
                ));
            }
            return Ok(client.client_name.clone());
        }
        if let Some((payload, signature)) = client_id
            .strip_prefix("dcr_")
            .and_then(|id| id.split_once('.'))
            && payload.len() <= 8192
            && let Some(key) = &self.registration_key
            && let Ok(sig) = URL_SAFE_NO_PAD.decode(signature)
        {
            let mut mac = Hmac::<Sha256>::new_from_slice(key.as_bytes()).expect("HMAC key");
            mac.update(payload.as_bytes());
            if mac.verify_slice(&sig).is_ok()
                && let Ok(bytes) = URL_SAFE_NO_PAD.decode(payload)
                && let Ok(client) = serde_json::from_slice::<OAuthClient>(&bytes)
                && client.redirect_uris.iter().any(|uri| uri == redirect_uri)
            {
                return Ok(client.client_name);
            }
        }
        Err(AuthError::InvalidRequest(format!(
            "unknown OAuth client `{client_id}`"
        )))
    }

    fn insert_auth_code(
        &mut self,
        client_id: String,
        client_name: String,
        redirect_uri: String,
        code_challenge: String,
        resource: Option<String>,
        policy: GrantPolicy,
    ) -> String {
        prune_spent(self, now_unix());
        let raw_code = format!("rex_code_{}", random_b64(32));
        let id = format!("code_{}", Uuid::now_v7());
        let stored = StoredAuthCode {
            code_hash: sha256_hex(raw_code.as_bytes()),
            client_id,
            client_name,
            redirect_uri,
            code_challenge,
            resource,
            policy,
            expires_at_unix: now_unix() + 300,
            consumed: false,
        };
        self.auth_codes.insert(id, stored);
        raw_code
    }

    fn rebuild_token_index(&mut self) {
        self.token_ids = self
            .tokens
            .values()
            .map(|t| (t.token_hash.clone(), t.id.clone()))
            .collect();
    }

    fn insert_token(&mut self, token: StoredToken) {
        self.token_ids
            .insert(token.token_hash.clone(), token.id.clone());
        self.tokens.insert(token.id.clone(), token);
    }
}

/// Intersect the pairing policy with the complete preset selected during consent.
fn consent_policy(cap: &GrantPolicy, preset: Preset) -> GrantPolicy {
    let chosen = GrantPolicy::from_preset(preset);
    let hosts = if chosen.hosts == HostRule::LocalOnly {
        if cap.hosts.allows("local") {
            HostRule::LocalOnly
        } else {
            HostRule::AllowList {
                hosts: Default::default(),
            }
        }
    } else {
        cap.hosts.clone()
    };
    let sessions = if chosen.sessions.requires_ownership() {
        match cap.sessions.prefixes() {
            Some(prefixes) => SessionRule::OwnedWithPrefixes {
                prefixes: prefixes.to_vec(),
            },
            None => SessionRule::OwnedOnly,
        }
    } else {
        cap.sessions.clone()
    };
    GrantPolicy {
        scopes: chosen.scopes.intersection(&cap.scopes).copied().collect(),
        hosts,
        sessions,
        allow_read_unowned: chosen.allow_read_unowned && cap.allow_read_unowned,
        // Consent can only pick a narrower preset; whether denials escalate is the pairing's choice.
        approvals: cap.approvals,
    }
}

impl StoredToken {
    fn oauth_client(&self) -> Option<&str> {
        self.client_id
            .as_deref()
            .or_else(|| self.principal_id.strip_prefix("oauth:"))
    }

    fn grant_id(&self) -> String {
        // Legacy OAuth records contain the client ID and cannot distinguish two grants.
        // Give each existing credential its own identity until its refresh starts a new family.
        if self.principal_id.starts_with("oauth:") {
            format!("legacy:{}", self.id)
        } else {
            self.principal_id.clone()
        }
    }

    fn is_active(&self, now: i64) -> bool {
        !self.revoked && self.expires_at_unix.is_none_or(|expires| expires > now)
    }
}

/// Lifecycle of an approval request.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalStatus {
    Pending,
    Approved,
    Denied,
    /// Approved and already executed; it can never run again.
    Consumed,
}

/// A call a grant's policy denied, waiting for the owner's decision.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ApprovalRecord {
    pub id: String,
    pub principal_id: String,
    pub label: String,
    pub operation: String,
    pub host: String,
    pub session_id: Option<String>,
    pub block_id: Option<String>,
    /// The exact arguments that run if approved.
    pub arguments: serde_json::Value,
    /// Why the policy denied the call.
    pub reason: String,
    pub created_at_unix: i64,
    pub expires_at_unix: i64,
    pub status: ApprovalStatus,
    /// Also grant ownership of the call's session to this grant (until the server restarts).
    #[serde(default)]
    pub remember: bool,
    #[serde(default)]
    pub decided_at_unix: Option<i64>,
}

/// Input to [`AuthStore::request_approval`].
#[derive(Clone, Debug)]
pub struct NewApproval {
    pub principal_id: String,
    pub label: String,
    pub operation: String,
    pub host: String,
    pub session_id: Option<String>,
    pub block_id: Option<String>,
    pub arguments: serde_json::Value,
    pub reason: String,
}

/// What a waiting agent learns when it checks its request.
#[derive(Clone, Debug)]
pub enum ApprovalClaim {
    Pending,
    Denied,
    Expired,
    /// Approved: the caller now holds the only right to run it.
    Approved(Box<ApprovalRecord>),
}

pub const APPROVAL_TTL: Duration = Duration::from_secs(15 * 60);
pub const MAX_PENDING_APPROVALS_PER_GRANT: usize = 8;
pub const MAX_APPROVAL_ARGUMENT_BYTES: usize = 16 * 1024;
/// Decided requests stay listed this long for auditing before they are pruned.
const APPROVAL_RETENTION_SECS: i64 = 24 * 3600;

/// Plaintext token returned exactly once at creation time.
#[derive(Clone, Debug, Serialize)]
pub struct IssuedToken {
    pub id: String,
    pub label: String,
    pub token: String,
    pub policy: GrantPolicy,
    pub expires_at_unix: Option<i64>,
}

/// Summary safe to print in `rex-mcp auth list`.
#[derive(Clone, Debug, Serialize)]
pub struct TokenSummary {
    pub id: String,
    /// What revoking it revokes: its grant, the same for every token refreshed from it, or for
    /// a credential from before grants had IDs, its OAuth client (`oauth:<client>`). Revoking
    /// by this ID works after the token itself is pruned.
    pub grant_id: String,
    pub label: String,
    #[serde(serialize_with = "serialize_listed_kind")]
    pub kind: TokenKind,
    pub scopes: Vec<String>,
    pub audience: Option<String>,
    pub created_at_unix: i64,
    pub expires_at_unix: Option<i64>,
    pub revoked: bool,
}

/// One-time pairing code displayed by `rex-mcp pair`.
#[derive(Clone, Debug, Serialize)]
pub struct IssuedPairingCode {
    pub id: String,
    pub code: String,
    pub max_preset: Preset,
    pub expires_at_unix: i64,
}

#[derive(Clone, Debug, Serialize)]
pub struct OAuthTokenPair {
    pub access_token: String,
    pub refresh_token: String,
    pub token_type: &'static str,
    pub expires_in: u64,
    pub scope: String,
}

#[derive(Clone)]
pub struct AuthStore {
    db: Arc<Database>,
}

/// A verified access credential retained by a background operation. Contains no bearer secret.
#[derive(Clone)]
pub struct VerifiedCredential {
    pub principal: Principal,
    pub expires_at_unix: Option<i64>,
    token_id: String,
    store: AuthStore,
}

impl VerifiedCredential {
    pub async fn is_active(&self) -> bool {
        let id = self.token_id.clone();
        self.store
            .run_blocking(move |store| {
                store.db.read(|state| {
                    Ok(state
                        .tokens
                        .get(&id)
                        .is_some_and(|t| t.is_active(now_unix())))
                })
            })
            .await
            .unwrap_or(false)
    }
}

impl AuthStore {
    pub fn in_memory() -> Self {
        Self {
            db: Arc::new(Database::memory()),
        }
    }

    pub fn open(path: impl AsRef<Path>) -> Result<Self, AuthError> {
        Ok(Self {
            db: Arc::new(Database::open(path.as_ref())?),
        })
    }

    /// Runs a storage operation off the async executor, including any wait for other CLI writers.
    pub async fn run_blocking<T: Send + 'static>(
        &self,
        op: impl FnOnce(&Self) -> Result<T, AuthError> + Send + 'static,
    ) -> Result<T, AuthError> {
        let store = self.clone();
        tokio::task::spawn_blocking(move || op(&store))
            .await
            .map_err(|err| std::io::Error::other(err.to_string()))?
    }

    /// Records a denied call as a pending approval request.
    pub fn request_approval(&self, request: NewApproval) -> Result<ApprovalRecord, AuthError> {
        let size = serde_json::to_vec(&request.arguments)?.len();
        if size > MAX_APPROVAL_ARGUMENT_BYTES {
            return Err(AuthError::InvalidRequest(format!(
                "call arguments are {size} bytes; approvals hold at most {MAX_APPROVAL_ARGUMENT_BYTES}"
            )));
        }
        self.db.update(|state| {
            let now = now_unix();
            prune_approvals(state, now);
            let pending = state
                .approvals
                .values()
                .filter(|a| {
                    a.principal_id == request.principal_id
                        && a.status == ApprovalStatus::Pending
                        && a.expires_at_unix > now
                })
                .count();
            if pending >= MAX_PENDING_APPROVALS_PER_GRANT {
                return Err(AuthError::InvalidRequest(format!(
                    "this grant already has {MAX_PENDING_APPROVALS_PER_GRANT} pending approvals"
                )));
            }
            let mut raw = [0u8; 6];
            rand::rng().fill_bytes(&mut raw);
            let record = ApprovalRecord {
                id: format!("apr_{}", hex::encode(raw)),
                principal_id: request.principal_id,
                label: request.label,
                operation: request.operation,
                host: request.host,
                session_id: request.session_id,
                block_id: request.block_id,
                arguments: request.arguments,
                reason: request.reason,
                created_at_unix: now,
                expires_at_unix: expiry(now, APPROVAL_TTL)?,
                status: ApprovalStatus::Pending,
                remember: false,
                decided_at_unix: None,
            };
            state.approvals.insert(record.id.clone(), record.clone());
            Ok(record)
        })
    }

    /// Lists approval requests, newest first. Without `all`, only pending ones.
    pub fn list_approvals(&self, all: bool) -> Result<Vec<ApprovalRecord>, AuthError> {
        let now = now_unix();
        self.db.read(|state| {
            let mut list: Vec<_> = state
                .approvals
                .values()
                .filter(|a| all || (a.status == ApprovalStatus::Pending && a.expires_at_unix > now))
                .cloned()
                .collect();
            list.sort_by(|a, b| {
                b.created_at_unix
                    .cmp(&a.created_at_unix)
                    .then(b.id.cmp(&a.id))
            });
            Ok(list)
        })
    }

    /// The owner's decision. Only a pending, unexpired request can be decided.
    pub fn decide_approval(
        &self,
        id: &str,
        approve: bool,
        remember: bool,
    ) -> Result<ApprovalRecord, AuthError> {
        self.db.update(|state| {
            let now = now_unix();
            let record = state
                .approvals
                .get_mut(id)
                .ok_or_else(|| AuthError::InvalidRequest(format!("unknown approval {id}")))?;
            if record.status != ApprovalStatus::Pending {
                return Err(AuthError::InvalidRequest(format!(
                    "approval {id} was already decided"
                )));
            }
            if record.expires_at_unix <= now {
                return Err(AuthError::InvalidRequest(format!("approval {id} expired")));
            }
            record.status = if approve {
                ApprovalStatus::Approved
            } else {
                ApprovalStatus::Denied
            };
            record.remember = approve && remember;
            record.decided_at_unix = Some(now);
            Ok(record.clone())
        })
    }

    /// Checks a request on behalf of the grant that made it. An approved request is consumed in
    /// an atomic update, so it can run at most once. Other states are answered from a cached read,
    /// so polling a pending request never rewrites the store.
    pub fn claim_approval(&self, id: &str, principal_id: &str) -> Result<ApprovalClaim, AuthError> {
        let classify = |record: &ApprovalRecord, now: i64| match record.status {
            ApprovalStatus::Pending if record.expires_at_unix <= now => Ok(ApprovalClaim::Expired),
            ApprovalStatus::Pending => Ok(ApprovalClaim::Pending),
            ApprovalStatus::Denied => Ok(ApprovalClaim::Denied),
            ApprovalStatus::Consumed => Err(AuthError::InvalidRequest(format!(
                "approval {id} was already used"
            ))),
            ApprovalStatus::Approved => Ok(ApprovalClaim::Approved(Box::new(record.clone()))),
        };
        let seen = self.db.read(|state| {
            let record = state
                .approvals
                .get(id)
                .filter(|a| a.principal_id == principal_id)
                .ok_or_else(|| AuthError::NotFound(id.to_owned()))?;
            classify(record, now_unix())
        })?;
        if !matches!(seen, ApprovalClaim::Approved(_)) {
            return Ok(seen);
        }
        self.db.update(|state| {
            let record = state
                .approvals
                .get_mut(id)
                .filter(|a| a.principal_id == principal_id)
                .ok_or_else(|| AuthError::NotFound(id.to_owned()))?;
            // Re-check under the lock: another claimer may have consumed it first.
            let claim = classify(record, now_unix())?;
            if matches!(claim, ApprovalClaim::Approved(_)) {
                record.status = ApprovalStatus::Consumed;
            }
            Ok(claim)
        })
    }

    /// Mints a long-lived scoped bearer token for scripts and bots.
    pub fn create_bearer_token(
        &self,
        label: impl Into<String>,
        policy: GrantPolicy,
        audience: Option<String>,
        ttl: Option<Duration>,
    ) -> Result<IssuedToken, AuthError> {
        let label = label.into();
        let id = format!("tok_{}", Uuid::now_v7());
        let raw = format!("rex_tok_{}", random_b64(32));
        let now = now_unix();
        let expires_at_unix = ttl.map(|d| expiry(now, d)).transpose()?;
        let stored = StoredToken {
            id: id.clone(),
            label: label.clone(),
            token_hash: sha256_hex(raw.as_bytes()),
            principal_id: format!("bearer:{id}"),
            client_id: None,
            kind: TokenKind::Bearer,
            policy: policy.clone(),
            audience,
            created_at_unix: now,
            expires_at_unix,
            revoked: false,
        };
        self.db.update(|state| {
            prune_spent(state, now);
            state.insert_token(stored);
            Ok(())
        })?;
        Ok(IssuedToken {
            id,
            label,
            token: raw,
            policy,
            expires_at_unix,
        })
    }

    /// Generates a single-use pairing code for OAuth browser consent.
    pub fn create_pairing_code(
        &self,
        label: Option<String>,
        max_preset: Preset,
        policy: GrantPolicy,
        ttl: Duration,
    ) -> Result<IssuedPairingCode, AuthError> {
        let id = format!("pair_{}", Uuid::now_v7());
        let code = random_pairing_code();
        let now = now_unix();
        let expires_at_unix = expiry(now, ttl)?;
        let stored = StoredPairingCode {
            id: id.clone(),
            code_hash: sha256_hex(normalize_pairing_code(&code).as_bytes()),
            label,
            max_preset,
            policy,
            created_at_unix: now,
            expires_at_unix,
            consumed: false,
        };
        self.db.update(|state| {
            prune_spent(state, now);
            state.pairing_codes.insert(id.clone(), stored);
            Ok(())
        })?;
        Ok(IssuedPairingCode {
            id,
            code,
            max_preset,
            expires_at_unix,
        })
    }

    /// Consumes a valid single-use pairing code and returns its maximum policy & optional label.
    pub fn consume_pairing_code(
        &self,
        code: &str,
    ) -> Result<(Option<String>, GrantPolicy), AuthError> {
        self.db.update(|state| {
            let entry = state.pairing_code(code)?;
            entry.consumed = true;
            Ok((entry.label.clone(), entry.policy.clone()))
        })
    }

    /// Registers an OAuth 2.1 Dynamic Client Registration (RFC 7591) client.
    pub fn register_client(
        &self,
        client_name: String,
        redirect_uris: Vec<String>,
    ) -> Result<OAuthClient, AuthError> {
        validate_metadata(&client_name, &redirect_uris)?;
        // A signed self-contained registration keeps discovery public without storing an
        // unbounded number of unauthenticated client records. Existing records remain valid.
        let key = match self.db.read(|s| Ok(s.registration_key.clone()))? {
            Some(key) => key,
            None => self.db.update(|s| {
                Ok(s.registration_key
                    .get_or_insert_with(|| random_b64(32))
                    .clone())
            })?,
        };
        let mut client = OAuthClient {
            client_id: random_b64(16),
            client_name,
            redirect_uris,
            created_at_unix: now_unix(),
        };
        let data = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&client)?);
        if data.len() > 8192 {
            return Err(AuthError::InvalidRequest(
                "client metadata too large".into(),
            ));
        }
        let mut mac = Hmac::<Sha256>::new_from_slice(key.as_bytes()).expect("HMAC key");
        mac.update(data.as_bytes());
        client.client_id = format!(
            "dcr_{data}.{}",
            URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes())
        );
        Ok(client)
    }

    /// Validates a `client_id` + `redirect_uri` against registered DCR clients.
    pub fn validate_client(
        &self,
        client_id: &str,
        redirect_uri: &str,
    ) -> Result<String, AuthError> {
        self.db.read(|state| {
            validate_redirect_uri(redirect_uri)?;
            state.client_name(client_id, redirect_uri)
        })
    }

    /// Consume the one-time pairing code and persist its narrowed authorization together.
    pub(crate) fn approve_pairing(
        &self,
        pairing_code: &str,
        preset: Preset,
        client: (String, String),
        redirect_uri: String,
        code_challenge: String,
        resource: Option<String>,
    ) -> Result<String, AuthError> {
        self.db.update(|state| {
            let (client_id, name) = client;
            let entry = state.pairing_code(pairing_code)?;
            let policy = consent_policy(&entry.policy, preset);
            entry.consumed = true;
            Ok(state.insert_auth_code(
                client_id,
                name,
                redirect_uri,
                code_challenge,
                resource,
                policy,
            ))
        })
    }

    /// Creates a 5-minute single-use OAuth 2.1 authorization code bound to PKCE S256 & resource.
    pub fn create_auth_code(
        &self,
        client_id: String,
        client_name: String,
        redirect_uri: String,
        code_challenge: String,
        resource: Option<String>,
        policy: GrantPolicy,
    ) -> Result<String, AuthError> {
        self.db.update(|state| {
            Ok(state.insert_auth_code(
                client_id,
                client_name,
                redirect_uri,
                code_challenge,
                resource,
                policy,
            ))
        })
    }

    /// Exchanges an authorization code + PKCE `code_verifier` for an access + refresh token pair.
    pub fn exchange_auth_code(
        &self,
        code: &str,
        client_id: &str,
        redirect_uri: &str,
        code_verifier: &str,
        resource: Option<&str>,
    ) -> Result<OAuthTokenPair, AuthError> {
        let want_hash = sha256_hex(code.as_bytes());
        self.db.read(|state| {
            state
                .auth_codes
                .values()
                .any(|c| !c.consumed && c.expires_at_unix > now_unix() && c.code_hash == want_hash)
                .then_some(())
                .ok_or_else(|| {
                    AuthError::InvalidGrant("authorization code invalid or expired".into())
                })
        })?;
        self.db.update(|guard| {
            let now = now_unix();
            let entry = guard
                .auth_codes
                .values_mut()
                .find(|entry| {
                    !entry.consumed
                        && entry.expires_at_unix > now
                        && ct_eq_str(&entry.code_hash, &want_hash)
                })
                .ok_or_else(|| {
                    AuthError::InvalidGrant("authorization code invalid or expired".to_owned())
                })?;
            entry.consumed = true;
            // An invalid exchange must still commit the single-use code's consumption.
            if let Err(error) =
                entry.check_exchange(client_id, redirect_uri, code_verifier, resource)
            {
                return Ok(Err(error));
            }
            let policy = entry.policy.clone();
            let audience = entry
                .resource
                .clone()
                .or_else(|| resource.map(str::to_owned));
            let label = entry.client_name.clone();
            let principal_id = format!("grant:{}", Uuid::new_v4());
            let pair = mint_oauth_pair(
                guard,
                &principal_id,
                Some(client_id),
                &label,
                policy,
                audience,
            );
            Ok(Ok(pair))
        })?
    }

    /// Exchanges a refresh token for a fresh access + rotated refresh token pair.
    pub fn exchange_refresh_token(
        &self,
        refresh_token: &str,
        resource: Option<&str>,
    ) -> Result<OAuthTokenPair, AuthError> {
        self.rotate_refresh(refresh_token, None, resource)
    }

    pub(crate) fn rotate_refresh(
        &self,
        refresh_token: &str,
        client: Option<&str>,
        resource: Option<&str>,
    ) -> Result<OAuthTokenPair, AuthError> {
        let hash = sha256_hex(refresh_token.as_bytes());
        let invalid = || AuthError::InvalidGrant("refresh token invalid or expired".into());
        let id = self.db.read(|state| {
            state
                .token_ids
                .get(&hash)
                .and_then(|id| state.tokens.get(id))
                .filter(|t| t.kind == TokenKind::OAuthRefresh)
                .map(|t| t.id.clone())
                .ok_or_else(invalid)
        })?;
        self.db.update(|state| {
            let old = state.tokens.get(&id).ok_or_else(invalid)?;
            let bound_client = old
                .oauth_client()
                .or_else(|| {
                    let original = old.principal_id.strip_prefix("legacy:")?;
                    state.tokens.get(original)?.oauth_client()
                })
                .map(str::to_owned);
            if client.is_some_and(|id| Some(id) != bound_client.as_deref())
                || resource
                    .zip(old.audience.as_deref())
                    .is_some_and(|(a, b)| a != b)
            {
                return Err(AuthError::InvalidGrant(
                    "client or resource mismatch".into(),
                ));
            }
            let grant = old.grant_id();
            if old.revoked {
                revoke_family(state, &id)?;
                return Ok(Err(invalid()));
            }
            if !old.is_active(now_unix()) {
                return Err(invalid());
            }
            let label = old.label.clone();
            let policy = old.policy.clone();
            let audience = old.audience.clone().or_else(|| resource.map(str::to_owned));
            state
                .tokens
                .get_mut(&id)
                .expect("validated refresh token")
                .revoked = true;
            Ok(Ok(mint_oauth_pair(
                state,
                &grant,
                bound_client.as_deref(),
                &label,
                policy,
                audience,
            )))
        })?
    }

    /// Verifies a Bearer or OAuth access token and validates optional RFC 8707 audience binding.
    pub fn verify_bearer(
        &self,
        token: &str,
        expected_resource: Option<&str>,
    ) -> Result<Principal, AuthError> {
        Ok(self.verify_credential(token, expected_resource)?.principal)
    }

    pub fn verify_credential(
        &self,
        token: &str,
        expected_resource: Option<&str>,
    ) -> Result<VerifiedCredential, AuthError> {
        let hash = sha256_hex(token.as_bytes());
        self.db.read(|state| {
            let found = state
                .token_ids
                .get(&hash)
                .and_then(|id| state.tokens.get(id))
                .filter(|tok| {
                    matches!(tok.kind, TokenKind::Bearer | TokenKind::OAuthAccess)
                        && tok.is_active(now_unix())
                })
                .ok_or_else(|| {
                    AuthError::Unauthorized("invalid, expired, or revoked token".into())
                })?;

            if let (Some(expected), Some(actual)) = (expected_resource, found.audience.as_deref())
                && expected.trim_end_matches('/') != actual.trim_end_matches('/')
            {
                return Err(AuthError::Unauthorized(
                    "token audience does not match this MCP resource".to_owned(),
                ));
            }

            Ok(VerifiedCredential {
                token_id: found.id.clone(),
                store: self.clone(),
                expires_at_unix: found.expires_at_unix,
                principal: Principal {
                    id: found.grant_id(),
                    label: found.label.clone(),
                    policy: found.policy.clone(),
                },
            })
        })
    }

    pub fn list_tokens(&self) -> Result<Vec<TokenSummary>, AuthError> {
        self.db.read(|state| {
            Ok(state
                .tokens
                .values()
                .map(|t| TokenSummary {
                    id: t.id.clone(),
                    grant_id: revocation_scope(&state.tokens, t),
                    label: t.label.clone(),
                    kind: t.kind,
                    scopes: t
                        .policy
                        .scopes
                        .iter()
                        .map(|s| s.as_str().to_owned())
                        .collect(),
                    audience: t.audience.clone(),
                    created_at_unix: t.created_at_unix,
                    expires_at_unix: t.expires_at_unix,
                    revoked: t.revoked,
                })
                .collect())
        })
    }

    /// Revokes a token and its grant, given the ID of either. A grant's ID stays valid while
    /// its old tokens are pruned.
    pub fn revoke_token(&self, id: &str) -> Result<(), AuthError> {
        self.db.update(|state| {
            let token = match state.tokens.get(id) {
                Some(token) => token.id.clone(),
                None => state
                    .tokens
                    .values()
                    .find(|t| revocation_scope(&state.tokens, t) == id)
                    .map(|t| t.id.clone())
                    .ok_or_else(|| AuthError::NotFound(id.to_owned()))?,
            };
            revoke_family(state, &token)
        })
    }
}

fn prune_approvals(state: &mut PersistedState, now: i64) {
    state.approvals.retain(|_, a| {
        let settled = a.decided_at_unix.unwrap_or(a.expires_at_unix);
        a.status == ApprovalStatus::Pending && a.expires_at_unix > now
            || settled + APPROVAL_RETENTION_SECS > now
    });
}

/// Expired tokens stay listed this long, like decided approvals, before they are pruned.
const SPENT_TOKEN_RETENTION_SECS: i64 = 24 * 3600;

/// Drops credentials that can never be used again: used or expired pairing and authorization
/// codes, and tokens a day past their expiry.
///
/// Refresh tokens are the exception. Presenting a replaced one revokes everything it would
/// revoke (see `revocation_scope`), and a thief who keeps refreshing keeps that scope active,
/// so its rightful holder's old token must still be recognized however old it is. A scope's
/// refresh tokens therefore go together, once none of its tokens is active. The cost is that
/// the store grows by one record per refresh for as long as a grant is in use. Call this after
/// minting, so the grant being refreshed counts as active.
fn prune_spent(state: &mut PersistedState, now: i64) {
    state
        .pairing_codes
        .retain(|_, c| !c.consumed && c.expires_at_unix > now);
    state
        .auth_codes
        .retain(|_, c| !c.consumed && c.expires_at_unix > now);
    let tokens = &state.tokens;
    let active: HashSet<String> = tokens
        .values()
        .filter(|t| t.is_active(now))
        .map(|t| revocation_scope(tokens, t))
        .collect();
    // Compared this way round, an expiry near `i64::MAX` can't overflow.
    let listed_after = now.saturating_sub(SPENT_TOKEN_RETENTION_SECS);
    let spent: Vec<String> = tokens
        .values()
        .filter(|t| {
            let listed = t.expires_at_unix.is_none_or(|e| e > listed_after);
            let replayable =
                t.kind == TokenKind::OAuthRefresh && active.contains(&revocation_scope(tokens, t));
            !listed && !replayable
        })
        .map(|t| t.id.clone())
        .collect();
    if !spent.is_empty() {
        for id in &spent {
            state.tokens.remove(id);
        }
        state.rebuild_token_index();
    }
}

/// The OAuth client of a credential from before grants had IDs, or of one refreshed from such a
/// credential. Such credentials can't be told apart by grant.
fn legacy_client<'a>(
    tokens: &'a BTreeMap<String, StoredToken>,
    token: &'a StoredToken,
) -> Option<&'a str> {
    token.principal_id.strip_prefix("oauth:").or_else(|| {
        tokens
            .get(token.principal_id.strip_prefix("legacy:")?)?
            .principal_id
            .strip_prefix("oauth:")
    })
}

/// What revoking `token` revokes, named: its grant, or for a legacy credential every credential
/// of its OAuth client, the legacy siblings and what was refreshed from them.
fn revocation_scope(tokens: &BTreeMap<String, StoredToken>, token: &StoredToken) -> String {
    match legacy_client(tokens, token) {
        Some(client) => format!("oauth:{client}"),
        None => token.grant_id(),
    }
}

fn revoke_family(state: &mut PersistedState, id: &str) -> Result<(), AuthError> {
    let token = state
        .tokens
        .get(id)
        .ok_or_else(|| AuthError::NotFound(id.to_owned()))?;
    let grant = token.grant_id();
    // Legacy records have no pair identifier. Keep ownership identities isolated, but
    // revoke all ambiguous legacy siblings and their descendants on explicit revocation.
    let mut grants = HashSet::from([grant]);
    if let Some(client) = legacy_client(&state.tokens, token) {
        grants.extend(
            state
                .tokens
                .values()
                .filter(|t| t.principal_id.strip_prefix("oauth:") == Some(client))
                .map(StoredToken::grant_id),
        );
    }
    for token in state
        .tokens
        .values_mut()
        .filter(|t| grants.contains(&t.grant_id()))
    {
        token.revoked = true;
    }
    Ok(())
}

fn expiry(now: i64, ttl: Duration) -> Result<i64, AuthError> {
    i64::try_from(ttl.as_secs())
        .ok()
        .and_then(|s| now.checked_add(s))
        .ok_or_else(|| AuthError::InvalidRequest("TTL too large".into()))
}

pub(crate) fn validate_redirect_uri(uri: &str) -> Result<(), AuthError> {
    if uri.len() <= 2048
        && let Ok(url) = url::Url::parse(uri)
        && url.host().is_some()
        && url.username().is_empty()
        && url.password().is_none()
        && url.fragment().is_none()
        && (url.scheme() == "https"
            || (url.scheme() == "http"
                && matches!(url.host_str(), Some("localhost" | "127.0.0.1" | "[::1]"))))
    {
        return Ok(());
    }
    Err(AuthError::InvalidRequest(
        "redirect_uri must use HTTPS or HTTP loopback".into(),
    ))
}

pub(crate) fn validate_metadata(name: &str, uris: &[String]) -> Result<(), AuthError> {
    if name.trim().is_empty() || name.len() > 256 || uris.is_empty() || uris.len() > 16 {
        return Err(AuthError::InvalidRequest("invalid client metadata".into()));
    }
    uris.iter().try_for_each(|u| validate_redirect_uri(u))
}

fn mint_oauth_pair(
    state: &mut PersistedState,
    principal_id: &str,
    client_id: Option<&str>,
    label: &str,
    policy: GrantPolicy,
    audience: Option<String>,
) -> OAuthTokenPair {
    let now = now_unix();
    let access_ttl = 3600u64;
    let refresh_ttl = 30 * 24 * 3600i64;
    let access_raw = format!("rex_at_{}", random_b64(32));
    let refresh_raw = format!("rex_rt_{}", random_b64(32));
    let access_id = format!("at_{}", Uuid::now_v7());
    let refresh_id = format!("rt_{}", Uuid::now_v7());
    let scope = policy.scope_string();

    state.insert_token(StoredToken {
        id: access_id,
        label: label.to_owned(),
        token_hash: sha256_hex(access_raw.as_bytes()),
        principal_id: principal_id.to_owned(),
        client_id: client_id.map(str::to_owned),
        kind: TokenKind::OAuthAccess,
        policy: policy.clone(),
        audience: audience.clone(),
        created_at_unix: now,
        expires_at_unix: Some(now + access_ttl as i64),
        revoked: false,
    });
    state.insert_token(StoredToken {
        id: refresh_id,
        label: label.to_owned(),
        token_hash: sha256_hex(refresh_raw.as_bytes()),
        principal_id: principal_id.to_owned(),
        client_id: client_id.map(str::to_owned),
        kind: TokenKind::OAuthRefresh,
        policy,
        audience,
        created_at_unix: now,
        expires_at_unix: Some(now + refresh_ttl),
        revoked: false,
    });
    prune_spent(state, now);

    OAuthTokenPair {
        access_token: access_raw,
        refresh_token: refresh_raw,
        token_type: "Bearer",
        expires_in: access_ttl,
        scope,
    }
}

pub fn sha256_hex(input: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(input);
    hex::encode(hasher.finalize())
}

pub fn verify_pkce_s256(verifier: &str, challenge: &str) -> bool {
    if verifier.len() < 43 || verifier.len() > 128 {
        return false;
    }
    let mut hasher = Sha256::new();
    hasher.update(verifier.as_bytes());
    let computed = URL_SAFE_NO_PAD.encode(hasher.finalize());
    ct_eq_str(&computed, challenge)
}

fn ct_eq_str(a: &str, b: &str) -> bool {
    a.len() == b.len() && bool::from(a.as_bytes().ct_eq(b.as_bytes()))
}

fn random_b64(n_bytes: usize) -> String {
    let mut buf = vec![0u8; n_bytes];
    rand::rng().fill_bytes(&mut buf);
    URL_SAFE_NO_PAD.encode(buf)
}

fn random_pairing_code() -> String {
    const ALPHABET: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
    let mut bytes = [0u8; 8];
    rand::rng().fill_bytes(&mut bytes);
    let chars: Vec<char> = bytes
        .iter()
        .map(|b| ALPHABET[(*b as usize) % ALPHABET.len()] as char)
        .collect();
    format!(
        "{}-{}",
        chars[..4].iter().collect::<String>(),
        chars[4..].iter().collect::<String>()
    )
}

fn normalize_pairing_code(code: &str) -> String {
    code.chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_uppercase())
        .collect()
}

fn now_unix() -> i64 {
    OffsetDateTime::now_utc().unix_timestamp()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spent_credentials_are_pruned_once_they_can_never_be_used() {
        let policy = GrantPolicy::from_preset(Preset::ReadOnly);
        let mut state = PersistedState::default();
        let now = now_unix();
        let kept_bearer = StoredToken {
            id: "tok_forever".into(),
            label: "script".into(),
            token_hash: sha256_hex(b"forever"),
            principal_id: "bearer:tok_forever".into(),
            client_id: None,
            kind: TokenKind::Bearer,
            policy: policy.clone(),
            audience: None,
            created_at_unix: now,
            expires_at_unix: None,
            revoked: false,
        };
        state.insert_token(kept_bearer);
        // A legacy record that a newer family is named after, and that family's token.
        let legacy = StoredToken {
            id: "rt_legacy".into(),
            token_hash: sha256_hex(b"legacy"),
            principal_id: "oauth:client".into(),
            kind: TokenKind::OAuthRefresh,
            expires_at_unix: Some(now),
            ..state.tokens["tok_forever"].clone()
        };
        state.insert_token(legacy);
        mint_oauth_pair(
            &mut state,
            "legacy:rt_legacy",
            Some("client"),
            "l",
            policy.clone(),
            None,
        );
        for _ in 0..3 {
            mint_oauth_pair(
                &mut state,
                "grant:a",
                Some("client"),
                "a",
                policy.clone(),
                None,
            );
        }
        state.insert_auth_code(
            "client".into(),
            "a".into(),
            "http://127.0.0.1/cb".into(),
            "challenge".into(),
            None,
            policy.clone(),
        );
        assert_eq!(state.tokens.len(), 2 + 2 * 4);

        // Still usable or replayable: nothing goes.
        prune_spent(&mut state, now + 60);
        assert_eq!(state.tokens.len(), 2 + 2 * 4);
        assert_eq!(state.auth_codes.len(), 1);

        // Past the access tokens' expiry and retention, and the code's: those go.
        prune_spent(&mut state, now + 3600 + SPENT_TOKEN_RETENTION_SECS + 1);
        assert!(state.auth_codes.is_empty());
        assert!(
            state
                .tokens
                .values()
                .all(|t| t.kind != TokenKind::OAuthAccess)
        );

        // While a grant has an active token, its refresh tokens stay, the legacy record its
        // family is named after among them.
        assert!(state.tokens.contains_key("rt_legacy"));
        assert_eq!(state.tokens.len(), 2 + 4);

        // Past the refresh tokens' expiry too: whole grants go, and only the bearer token stays.
        prune_spent(
            &mut state,
            now + 31 * 24 * 3600 + SPENT_TOKEN_RETENTION_SECS,
        );
        let left: Vec<_> = state.tokens.keys().cloned().collect();
        assert_eq!(left, ["tok_forever"]);
        assert_eq!(
            state.token_ids.len(),
            1,
            "the hash index follows the pruning"
        );
    }

    #[test]
    fn an_old_refresh_token_still_revokes_a_grant_that_was_kept_refreshing() {
        let dir = tempfile::tempdir().unwrap();
        let store = AuthStore::open(dir.path().join("auth.json")).unwrap();
        let policy = GrantPolicy::from_preset(Preset::ReadOnly);
        let first = store
            .db
            .update(|state| {
                Ok(mint_oauth_pair(
                    state,
                    "grant:a",
                    Some("client"),
                    "a",
                    policy,
                    None,
                ))
            })
            .unwrap();
        // A thief refreshes with the stolen token, and goes on refreshing.
        let stolen = store
            .exchange_refresh_token(&first.refresh_token, None)
            .unwrap();
        // Forty days on: the first pair long expired, and the thief's current access token
        // expired too, as it is whenever a client refreshes.
        let now = now_unix();
        store
            .db
            .update(|state| {
                let current = state.token_ids[&sha256_hex(stolen.refresh_token.as_bytes())].clone();
                for token in state.tokens.values_mut().filter(|t| t.id != current) {
                    token.created_at_unix = now - 40 * 24 * 3600;
                    token.expires_at_unix = Some(now - 10 * 24 * 3600);
                }
                Ok(())
            })
            .unwrap();
        let latest = store
            .exchange_refresh_token(&stolen.refresh_token, None)
            .unwrap();
        assert!(store.verify_bearer(&latest.access_token, None).is_ok());

        // The rightful client comes back with the token the thief replaced.
        assert!(
            store
                .exchange_refresh_token(&first.refresh_token, None)
                .is_err()
        );
        assert!(
            store.verify_bearer(&latest.access_token, None).is_err(),
            "replaying a replaced refresh token revokes the grant"
        );
    }

    fn legacy_refresh(id: &str, raw: &str, expires_at_unix: i64, revoked: bool) -> StoredToken {
        StoredToken {
            id: id.into(),
            label: "old client".into(),
            token_hash: sha256_hex(raw.as_bytes()),
            principal_id: "oauth:client".into(),
            client_id: None,
            kind: TokenKind::OAuthRefresh,
            policy: GrantPolicy::from_preset(Preset::ReadOnly),
            audience: None,
            created_at_unix: expires_at_unix - 30 * 24 * 3600,
            expires_at_unix: Some(expires_at_unix),
            revoked,
        }
    }

    #[test]
    fn a_refresh_token_replaced_before_grant_ids_still_revokes_its_siblings() {
        let dir = tempfile::tempdir().unwrap();
        let store = AuthStore::open(dir.path().join("auth.json")).unwrap();
        let now = now_unix();
        // Before grants had IDs: an old refresh token, replaced and long expired, and the one
        // that replaced it. Each reads as a grant of its own.
        store
            .db
            .update(|state| {
                state.insert_token(legacy_refresh("rt_old", "old", now - 10 * 24 * 3600, true));
                state.insert_token(legacy_refresh("rt_new", "new", now + 24 * 3600, false));
                Ok(())
            })
            .unwrap();
        // The client goes on refreshing after the upgrade, which prunes.
        let latest = store.exchange_refresh_token("new", None).unwrap();
        assert!(store.verify_bearer(&latest.access_token, None).is_ok());

        assert!(store.exchange_refresh_token("old", None).is_err());
        assert!(
            store.verify_bearer(&latest.access_token, None).is_err(),
            "replaying the old token revokes what its client was given since"
        );
    }

    #[test]
    fn a_legacy_clients_listed_id_still_revokes_it_after_its_access_token_is_pruned() {
        let dir = tempfile::tempdir().unwrap();
        let store = AuthStore::open(dir.path().join("auth.json")).unwrap();
        let now = now_unix();
        store
            .db
            .update(|state| {
                let mut access = legacy_refresh("at_old", "access", now - 3 * 24 * 3600, false);
                access.kind = TokenKind::OAuthAccess;
                state.insert_token(access);
                state.insert_token(legacy_refresh("rt_new", "new", now + 24 * 3600, false));
                Ok(())
            })
            .unwrap();
        let listed = store.list_tokens().unwrap();
        let ids: Vec<_> = listed.iter().map(|t| t.grant_id.as_str()).collect();
        assert_eq!(
            ids,
            ["oauth:client", "oauth:client"],
            "one ID for the whole client"
        );

        // Refreshing prunes the old access token; the listed ID still names the client.
        let latest = store.exchange_refresh_token("new", None).unwrap();
        assert!(
            store
                .list_tokens()
                .unwrap()
                .iter()
                .all(|t| t.id != "at_old")
        );
        store.revoke_token("oauth:client").unwrap();
        assert!(store.verify_bearer(&latest.access_token, None).is_err());
    }

    #[test]
    fn listings_name_oauth_tokens_plainly_while_the_store_keeps_its_spelling() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("auth.json");
        let store = AuthStore::open(&path).unwrap();
        let policy = GrantPolicy::from_preset(Preset::ReadOnly);
        store
            .db
            .update(|state| {
                Ok(mint_oauth_pair(
                    state,
                    "grant:a",
                    Some("client"),
                    "a",
                    policy,
                    None,
                ))
            })
            .unwrap();
        let listed = serde_json::to_value(store.list_tokens().unwrap()).unwrap();
        let mut kinds: Vec<_> = listed
            .as_array()
            .unwrap()
            .iter()
            .map(|t| t["kind"].as_str().unwrap().to_owned())
            .collect();
        kinds.sort();
        assert_eq!(kinds, ["oauth_access", "oauth_refresh"]);
        // What older versions read stays as it was.
        let stored = std::fs::read_to_string(&path).unwrap();
        assert!(stored.contains("\"o_auth_access\"") && stored.contains("\"o_auth_refresh\""));
    }

    #[test]
    fn a_token_expiring_at_the_end_of_time_is_kept() {
        let mut state = PersistedState::default();
        let mut token = legacy_refresh("tok_far", "far", i64::MAX - 1, false);
        token.kind = TokenKind::Bearer;
        token.principal_id = "bearer:tok_far".into();
        state.insert_token(token);
        prune_spent(&mut state, now_unix());
        assert!(state.tokens.contains_key("tok_far"));
    }

    #[test]
    fn a_grant_is_revocable_by_its_id_after_its_first_tokens_are_pruned() {
        let dir = tempfile::tempdir().unwrap();
        let store = AuthStore::open(dir.path().join("auth.json")).unwrap();
        let first = store
            .db
            .update(|state| {
                Ok(mint_oauth_pair(
                    state,
                    "grant:a",
                    Some("client"),
                    "a",
                    GrantPolicy::from_preset(Preset::ReadOnly),
                    None,
                ))
            })
            .unwrap();
        let listed = store.list_tokens().unwrap();
        let access = listed
            .iter()
            .find(|t| t.kind == TokenKind::OAuthAccess)
            .unwrap();
        assert_eq!(access.grant_id, "grant:a");
        let (access_id, grant_id) = (access.id.clone(), access.grant_id.clone());
        // Days later the first access token is pruned while the grant goes on refreshing.
        store
            .db
            .update(|state| {
                state.tokens.get_mut(&access_id).unwrap().expires_at_unix =
                    Some(now_unix() - 3 * 24 * 3600);
                Ok(())
            })
            .unwrap();
        let latest = store
            .exchange_refresh_token(&first.refresh_token, None)
            .unwrap();
        assert!(
            store
                .list_tokens()
                .unwrap()
                .iter()
                .all(|t| t.id != access_id)
        );

        store.revoke_token(&grant_id).unwrap();
        assert!(store.verify_bearer(&latest.access_token, None).is_err());
        assert!(store.revoke_token("grant:nobody").is_err());
    }

    /// Speed check, ignored by default. Run in release mode:
    /// `cargo test --release -p rex-auth --lib -- --ignored --nocapture refresh_cost`
    #[test]
    #[ignore = "speed check; run in release mode"]
    fn refresh_cost_as_a_grant_ages() {
        for replaced in [0usize, 1_000, 10_000] {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("auth.json");
            let store = AuthStore::open(&path).unwrap();
            let policy = GrantPolicy::from_preset(Preset::ReadOnly);
            // A grant in use for a while: one replaced refresh token per refresh so far.
            let mut pair = store
                .db
                .update(|state| {
                    for n in 0..replaced {
                        let mut old = legacy_refresh(
                            &format!("rt_{n}"),
                            &format!("old{n}"),
                            now_unix() + 3600,
                            true,
                        );
                        old.principal_id = "grant:a".into();
                        old.client_id = Some("client".into());
                        state.tokens.insert(old.id.clone(), old);
                    }
                    state.rebuild_token_index();
                    Ok(mint_oauth_pair(
                        state,
                        "grant:a",
                        Some("client"),
                        "a",
                        policy.clone(),
                        None,
                    ))
                })
                .unwrap();
            let bytes = std::fs::metadata(&path).unwrap().len();
            let mut times = Vec::new();
            for _ in 0..21 {
                let start = std::time::Instant::now();
                pair = store
                    .exchange_refresh_token(&pair.refresh_token, None)
                    .unwrap();
                times.push(start.elapsed());
            }
            times.sort();
            let mut state = store.db.read(|state| Ok(state.clone())).unwrap();
            let start = std::time::Instant::now();
            for _ in 0..21 {
                prune_spent(std::hint::black_box(&mut state), now_unix());
            }
            let prune = start.elapsed() / 21;
            println!(
                "{replaced:>6} replaced  {:>6} KiB  refresh {:>8.2} ms  of which prune {:>7.3} ms",
                bytes / 1024,
                times[10].as_secs_f64() * 1e3,
                prune.as_secs_f64() * 1e3,
            );
        }
    }

    #[tokio::test]
    async fn independent_writers_keep_all_grants_and_observe_revocation() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("auth.json");
        let reader = AuthStore::open(&path).unwrap();
        let writers = (0..8)
            .map(|index| {
                let db = AuthStore::open(&path).unwrap();
                std::thread::spawn(move || {
                    db.create_bearer_token(
                        format!("writer-{index}"),
                        GrantPolicy::from_preset(Preset::ReadOnly),
                        None,
                        None,
                    )
                    .unwrap()
                })
            })
            .collect::<Vec<_>>();
        for writer in writers {
            let token = writer.join().unwrap();
            let credential = reader.verify_credential(&token.token, None).unwrap();
            assert!(credential.is_active().await);
            AuthStore::open(&path)
                .unwrap()
                .revoke_token(&token.id)
                .unwrap();
            assert!(!credential.is_active().await);
        }
        assert_eq!(reader.list_tokens().unwrap().len(), 8);
    }

    #[test]
    fn signed_registrations_survive_reopen_and_bind_the_exact_callback() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("auth.json");
        let store = AuthStore::open(&path).unwrap();
        let callback = "http://[::1]:8888/callback";
        let issue = || {
            store
                .register_client("test".into(), vec![callback.into()])
                .unwrap()
        };
        let first = issue();
        let before = std::fs::read(&path).unwrap();
        let second = issue();
        assert_ne!(first.client_id, second.client_id);
        assert_eq!(std::fs::read(&path).unwrap(), before);
        let reopened = AuthStore::open(&path).unwrap();
        assert_eq!(
            reopened
                .validate_client(&first.client_id, callback)
                .unwrap(),
            "test"
        );
        assert!(
            reopened
                .validate_client(&first.client_id, "https://example.org/other")
                .is_err()
        );
        assert!(
            reopened
                .validate_client(&(first.client_id + "x"), callback)
                .is_err()
        );
        assert!(
            store
                .register_client("invalid".into(), vec!["ftp://localhost/callback".into()])
                .is_err()
        );
    }

    #[tokio::test]
    async fn oauth_grants_are_independent_and_survive_refresh() {
        let store = AuthStore::in_memory();
        let verifier = "a".repeat(64);
        let issue = || {
            let code = store
                .create_auth_code(
                    "shared-client".into(),
                    "app".into(),
                    "https://example.org/return".into(),
                    URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes())),
                    None,
                    GrantPolicy::from_preset(Preset::ReadOnly),
                )
                .unwrap();
            store
                .exchange_auth_code(
                    &code,
                    "shared-client",
                    "https://example.org/return",
                    &verifier,
                    None,
                )
                .unwrap()
        };
        let a = issue();
        let b = issue();
        let first = store.verify_credential(&a.access_token, None).unwrap();
        let other = store.verify_credential(&b.access_token, None).unwrap();
        assert_ne!(first.principal.id, other.principal.id);
        assert!(
            store
                .rotate_refresh(&a.refresh_token, Some("different-client"), None)
                .is_err()
        );
        let rotation = store
            .exchange_refresh_token(&a.refresh_token, None)
            .unwrap();
        let rotated = store
            .verify_credential(&rotation.access_token, None)
            .unwrap();
        assert_eq!(first.principal.id, rotated.principal.id);
        store.revoke_token(&first.token_id).unwrap();
        assert!(!rotated.is_active().await);
        assert!(other.is_active().await);
    }

    #[test]
    fn existing_oauth_credentials_with_a_shared_client_id_remain_usable_and_isolated() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("auth.json");
        let store = AuthStore::open(&path).unwrap();
        let issue_legacy = || {
            store
                .db
                .update(|state| {
                    Ok(mint_oauth_pair(
                        state,
                        "oauth:legacy-app",
                        None,
                        "app",
                        GrantPolicy::from_preset(Preset::ReadOnly),
                        None,
                    ))
                })
                .unwrap()
        };
        let first = issue_legacy();
        let second = issue_legacy();
        let daemon = AuthStore::open(path).unwrap();
        let a = daemon.verify_bearer(&first.access_token, None).unwrap();
        let b = daemon.verify_bearer(&second.access_token, None).unwrap();
        assert_ne!(a.id, b.id);
        let rotation = daemon
            .exchange_refresh_token(&first.refresh_token, None)
            .unwrap();
        let refreshed = daemon.verify_bearer(&rotation.access_token, None).unwrap();
        let next = daemon
            .exchange_refresh_token(&rotation.refresh_token, None)
            .unwrap();
        assert_eq!(
            daemon.verify_bearer(&next.access_token, None).unwrap().id,
            refreshed.id
        );
        assert_ne!(refreshed.id, b.id);
        let old = daemon.verify_credential(&first.access_token, None).unwrap();
        daemon.revoke_token(&old.token_id).unwrap();
        assert!(daemon.verify_bearer(&next.access_token, None).is_err());
        assert!(
            daemon
                .exchange_refresh_token(&second.refresh_token, None)
                .is_err()
        );
    }

    #[test]
    fn approvals_are_decided_once_and_consumed_atomically() {
        let store = AuthStore::in_memory();
        let request = || NewApproval {
            principal_id: "grant:a".into(),
            label: "bot".into(),
            operation: "terminals_writeLine".into(),
            host: "local".into(),
            session_id: Some("session:1".into()),
            block_id: Some("block:1".into()),
            arguments: serde_json::json!({"text": "ls"}),
            reason: "PolicyDenied: not owned".into(),
        };
        let record = store.request_approval(request()).unwrap();
        assert!(matches!(
            store.claim_approval(&record.id, "grant:a").unwrap(),
            ApprovalClaim::Pending
        ));
        // Another grant cannot see or claim it.
        assert!(store.claim_approval(&record.id, "grant:b").is_err());
        store.decide_approval(&record.id, true, true).unwrap();
        assert!(store.decide_approval(&record.id, false, false).is_err());
        let ApprovalClaim::Approved(approved) =
            store.claim_approval(&record.id, "grant:a").unwrap()
        else {
            panic!("expected approval");
        };
        assert!(approved.remember);
        assert_eq!(approved.arguments["text"], "ls");
        assert!(store.claim_approval(&record.id, "grant:a").is_err());

        let denied = store.request_approval(request()).unwrap();
        store.decide_approval(&denied.id, false, true).unwrap();
        assert!(matches!(
            store.claim_approval(&denied.id, "grant:a").unwrap(),
            ApprovalClaim::Denied
        ));
        for _ in 0..MAX_PENDING_APPROVALS_PER_GRANT {
            store.request_approval(request()).unwrap();
        }
        assert!(store.request_approval(request()).is_err());
        let mut huge = request();
        huge.principal_id = "grant:c".into();
        huge.arguments = serde_json::json!({"text": "x".repeat(MAX_APPROVAL_ARGUMENT_BYTES)});
        assert!(store.request_approval(huge).is_err());
        assert_eq!(
            store.list_approvals(false).unwrap().len(),
            MAX_PENDING_APPROVALS_PER_GRANT
        );
    }

    #[test]
    fn approvals_cross_processes_and_polling_does_not_rewrite_the_store() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("auth.json");
        let daemon = AuthStore::open(&path).unwrap();
        let cli = AuthStore::open(&path).unwrap();
        let record = daemon
            .request_approval(NewApproval {
                principal_id: "grant:a".into(),
                label: "bot".into(),
                operation: "sessions_destroy".into(),
                host: "local".into(),
                session_id: Some("session:1".into()),
                block_id: None,
                arguments: serde_json::json!({"sessionId": "session:1"}),
                reason: "PolicyDenied".into(),
            })
            .unwrap();
        let written = std::fs::metadata(&path).unwrap().modified().unwrap();
        for _ in 0..3 {
            assert!(matches!(
                daemon.claim_approval(&record.id, "grant:a").unwrap(),
                ApprovalClaim::Pending
            ));
        }
        assert_eq!(
            std::fs::metadata(&path).unwrap().modified().unwrap(),
            written
        );
        assert_eq!(cli.list_approvals(false).unwrap()[0].id, record.id);
        cli.decide_approval(&record.id, true, false).unwrap();
        assert!(matches!(
            daemon.claim_approval(&record.id, "grant:a").unwrap(),
            ApprovalClaim::Approved(_)
        ));
        // A second daemon handle sees it consumed.
        let other = AuthStore::open(&path).unwrap();
        assert!(other.claim_approval(&record.id, "grant:a").is_err());
        assert_eq!(
            cli.list_approvals(true).unwrap()[0].status,
            ApprovalStatus::Consumed
        );
    }

    #[test]
    fn bearer_token_lifecycle_and_audience() {
        let store = AuthStore::in_memory();
        let issued = store
            .create_bearer_token(
                "grok-bot",
                GrantPolicy::from_preset(Preset::Sandboxed),
                Some("https://box.tailnet.ts.net/mcp".into()),
                Some(Duration::from_secs(3600)),
            )
            .unwrap();
        let principal = store
            .verify_bearer(&issued.token, Some("https://box.tailnet.ts.net/mcp"))
            .unwrap();
        assert_eq!(principal.label, "grok-bot");
        // Wrong audience is rejected.
        assert!(
            store
                .verify_bearer(&issued.token, Some("https://other.example/mcp"))
                .is_err()
        );
        // Revocation takes effect immediately.
        store.revoke_token(&issued.id).unwrap();
        assert!(
            store
                .verify_bearer(&issued.token, Some("https://box.tailnet.ts.net/mcp"))
                .is_err()
        );
    }

    #[test]
    fn oauth21_pkce_and_pairing_flow() {
        let store = AuthStore::in_memory();
        let pair = store
            .create_pairing_code(
                Some("dots".into()),
                Preset::Sandboxed,
                GrantPolicy::from_preset(Preset::Sandboxed),
                Duration::from_secs(600),
            )
            .unwrap();
        let (label, policy) = store.consume_pairing_code(&pair.code).unwrap();
        assert_eq!(label.as_deref(), Some("dots"));
        // Single-use pairing code cannot be replayed.
        assert!(store.consume_pairing_code(&pair.code).is_err());

        let client = store
            .register_client(
                "OpenAI Dots".into(),
                vec!["https://chatgpt.com/connector_platform_oauth_redirect".into()],
            )
            .unwrap();
        let verifier = "a".repeat(64);
        let mut h = Sha256::new();
        h.update(verifier.as_bytes());
        let challenge = URL_SAFE_NO_PAD.encode(h.finalize());

        let code = store
            .create_auth_code(
                client.client_id.clone(),
                client.client_name.clone(),
                client.redirect_uris[0].clone(),
                challenge,
                Some("https://box.tailnet.ts.net/mcp".into()),
                policy,
            )
            .unwrap();

        // Wrong PKCE verifier is rejected and consumes the code.
        let bad_code = store
            .create_auth_code(
                client.client_id.clone(),
                client.client_name.clone(),
                client.redirect_uris[0].clone(),
                "wrong".into(),
                Some("https://box.tailnet.ts.net/mcp".into()),
                GrantPolicy::from_preset(Preset::ReadOnly),
            )
            .unwrap();
        assert!(
            store
                .exchange_auth_code(
                    &bad_code,
                    &client.client_id,
                    &client.redirect_uris[0],
                    &verifier,
                    Some("https://box.tailnet.ts.net/mcp"),
                )
                .is_err()
        );

        let tokens = store
            .exchange_auth_code(
                &code,
                &client.client_id,
                &client.redirect_uris[0],
                &verifier,
                Some("https://box.tailnet.ts.net/mcp"),
            )
            .unwrap();
        let principal = store
            .verify_bearer(&tokens.access_token, Some("https://box.tailnet.ts.net/mcp"))
            .unwrap();
        assert_eq!(principal.label, "OpenAI Dots");

        // Refresh rotates tokens cleanly.
        let refreshed = store
            .exchange_refresh_token(
                &tokens.refresh_token,
                Some("https://box.tailnet.ts.net/mcp"),
            )
            .unwrap();
        assert!(
            store
                .verify_bearer(
                    &refreshed.access_token,
                    Some("https://box.tailnet.ts.net/mcp")
                )
                .is_ok()
        );
    }
}
