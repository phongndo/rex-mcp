mod database;

use database::Database;
use std::collections::{BTreeMap, HashMap};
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
    pub label: String,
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

    /// Mints a long-lived scoped Bearer token (e.g. for Grok Bot, scripts, or CI).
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

    /// Generates a 10-minute single-use pairing code (T3 Connect style) for OAuth browser consent.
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

    pub fn revoke_token(&self, id: &str) -> Result<(), AuthError> {
        self.db.update(|state| revoke_family(state, id))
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
    let legacy_client = token.principal_id.strip_prefix("oauth:").or_else(|| {
        grant
            .strip_prefix("legacy:")
            .and_then(|id| state.tokens.get(id))?
            .principal_id
            .strip_prefix("oauth:")
    });
    let mut grants = std::collections::HashSet::from([grant]);
    if let Some(client) = legacy_client {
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
