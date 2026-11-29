use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use rand::RngCore;
use rex_policy::{GrantPolicy, Preset, Principal};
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

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct PersistedState {
    tokens: BTreeMap<String, StoredToken>,
    pairing_codes: BTreeMap<String, StoredPairingCode>,
    clients: BTreeMap<String, OAuthClient>,
    auth_codes: BTreeMap<String, StoredAuthCode>,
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
    path: Option<PathBuf>,
    state: Arc<RwLock<PersistedState>>,
}

impl AuthStore {
    pub fn in_memory() -> Self {
        Self {
            path: None,
            state: Arc::new(RwLock::new(PersistedState::default())),
        }
    }

    pub fn open(path: impl AsRef<Path>) -> Result<Self, AuthError> {
        let path = path.as_ref().to_path_buf();
        let state = if path.exists() {
            let bytes = fs::read(&path)?;
            serde_json::from_slice(&bytes)?
        } else {
            PersistedState::default()
        };
        Ok(Self {
            path: Some(path),
            state: Arc::new(RwLock::new(state)),
        })
    }

    fn persist(&self, state: &PersistedState) -> Result<(), AuthError> {
        let Some(path) = &self.path else {
            return Ok(());
        };
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let tmp = path.with_extension("json.tmp");
        let bytes = serde_json::to_vec_pretty(state)?;
        fs::write(&tmp, bytes)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600));
        }
        fs::rename(&tmp, path)?;
        Ok(())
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
        let expires_at_unix = ttl.map(|d| now + d.as_secs() as i64);
        let stored = StoredToken {
            id: id.clone(),
            label: label.clone(),
            token_hash: sha256_hex(raw.as_bytes()),
            principal_id: format!("bearer:{id}"),
            kind: TokenKind::Bearer,
            policy: policy.clone(),
            audience,
            created_at_unix: now,
            expires_at_unix,
            revoked: false,
        };
        let mut guard = self.state.write().unwrap();
        guard.tokens.insert(id.clone(), stored);
        self.persist(&guard)?;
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
        let expires_at_unix = now + ttl.as_secs() as i64;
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
        let mut guard = self.state.write().unwrap();
        guard.pairing_codes.insert(id.clone(), stored);
        self.persist(&guard)?;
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
        let want_hash = sha256_hex(normalize_pairing_code(code).as_bytes());
        let now = now_unix();
        let mut guard = self.state.write().unwrap();
        let matched_id = guard
            .pairing_codes
            .iter()
            .find(|(_, entry)| {
                !entry.consumed
                    && entry.expires_at_unix > now
                    && ct_eq_str(&entry.code_hash, &want_hash)
            })
            .map(|(id, _)| id.clone())
            .ok_or_else(|| AuthError::Unauthorized("invalid or expired pairing code".to_owned()))?;
        let entry = guard.pairing_codes.get_mut(&matched_id).unwrap();
        entry.consumed = true;
        let result = (entry.label.clone(), entry.policy.clone());
        self.persist(&guard)?;
        Ok(result)
    }

    /// Registers an OAuth 2.1 Dynamic Client Registration (RFC 7591) client.
    pub fn register_client(
        &self,
        client_name: String,
        redirect_uris: Vec<String>,
    ) -> Result<OAuthClient, AuthError> {
        if redirect_uris.is_empty() {
            return Err(AuthError::InvalidRequest(
                "redirect_uris must not be empty".to_owned(),
            ));
        }
        let client = OAuthClient {
            client_id: format!("cli_{}", Uuid::now_v7()),
            client_name,
            redirect_uris,
            created_at_unix: now_unix(),
        };
        let mut guard = self.state.write().unwrap();
        guard
            .clients
            .insert(client.client_id.clone(), client.clone());
        self.persist(&guard)?;
        Ok(client)
    }

    /// Validates a `client_id` + `redirect_uri` against registered DCR clients or CIMD HTTPS URLs.
    pub fn validate_client(
        &self,
        client_id: &str,
        redirect_uri: &str,
    ) -> Result<String, AuthError> {
        let guard = self.state.read().unwrap();
        if let Some(client) = guard.clients.get(client_id) {
            if !client.redirect_uris.iter().any(|u| u == redirect_uri) {
                return Err(AuthError::InvalidRequest(
                    "redirect_uri is not registered for this client".to_owned(),
                ));
            }
            return Ok(client.client_name.clone());
        }
        // CIMD (Client ID Metadata Document): client_id is an https:// URL; allow https or loopback redirects.
        if let Ok(parsed_id) = url::Url::parse(client_id)
            && parsed_id.scheme() == "https"
            && let Ok(parsed_redir) = url::Url::parse(redirect_uri)
            && (parsed_redir.scheme() == "https"
                || matches!(
                    parsed_redir.host_str(),
                    Some("localhost" | "127.0.0.1" | "::1")
                ))
        {
            return Ok(parsed_id.host_str().unwrap_or(client_id).to_owned());
        }
        Err(AuthError::InvalidRequest(format!(
            "unknown OAuth client `{client_id}`"
        )))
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
        let mut guard = self.state.write().unwrap();
        guard.auth_codes.insert(id, stored);
        self.persist(&guard)?;
        Ok(raw_code)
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
        let now = now_unix();
        let mut guard = self.state.write().unwrap();
        let matched_id = guard
            .auth_codes
            .iter()
            .find(|(_, entry)| {
                !entry.consumed
                    && entry.expires_at_unix > now
                    && ct_eq_str(&entry.code_hash, &want_hash)
            })
            .map(|(id, _)| id.clone())
            .ok_or_else(|| {
                AuthError::InvalidGrant("authorization code invalid or expired".to_owned())
            })?;
        let entry = guard.auth_codes.get_mut(&matched_id).unwrap();
        entry.consumed = true;
        if entry.client_id != client_id || entry.redirect_uri != redirect_uri {
            let _ = self.persist(&guard);
            return Err(AuthError::InvalidGrant(
                "client_id or redirect_uri mismatch".to_owned(),
            ));
        }
        if !verify_pkce_s256(code_verifier, &entry.code_challenge) {
            let _ = self.persist(&guard);
            return Err(AuthError::InvalidGrant(
                "PKCE S256 verification failed".to_owned(),
            ));
        }
        if let (Some(bound), Some(req)) = (entry.resource.as_deref(), resource)
            && bound != req
        {
            let _ = self.persist(&guard);
            return Err(AuthError::InvalidGrant(
                "RFC 8707 resource audience mismatch".to_owned(),
            ));
        }

        let policy = entry.policy.clone();
        let audience = entry
            .resource
            .clone()
            .or_else(|| resource.map(str::to_owned));
        let label = entry.client_name.clone();
        let principal_id = format!("oauth:{client_id}");
        let pair = mint_oauth_pair(&mut guard, &principal_id, &label, policy, audience);
        self.persist(&guard)?;
        Ok(pair)
    }

    /// Exchanges a refresh token for a fresh access + rotated refresh token pair.
    pub fn exchange_refresh_token(
        &self,
        refresh_token: &str,
        resource: Option<&str>,
    ) -> Result<OAuthTokenPair, AuthError> {
        let want_hash = sha256_hex(refresh_token.as_bytes());
        let now = now_unix();
        let mut guard = self.state.write().unwrap();
        let matched_id = guard
            .tokens
            .iter()
            .find(|(_, tok)| {
                tok.kind == TokenKind::OAuthRefresh
                    && !tok.revoked
                    && tok.expires_at_unix.is_none_or(|exp| exp > now)
                    && ct_eq_str(&tok.token_hash, &want_hash)
            })
            .map(|(id, _)| id.clone())
            .ok_or_else(|| {
                AuthError::InvalidGrant("refresh token invalid or expired".to_owned())
            })?;
        let old = guard.tokens.get_mut(&matched_id).unwrap();
        old.revoked = true;
        let principal_id = old.principal_id.clone();
        let label = old.label.clone();
        let policy = old.policy.clone();
        let audience = old.audience.clone().or_else(|| resource.map(str::to_owned));
        let pair = mint_oauth_pair(&mut guard, &principal_id, &label, policy, audience);
        self.persist(&guard)?;
        Ok(pair)
    }

    /// Verifies a Bearer or OAuth access token and validates optional RFC 8707 audience binding.
    pub fn verify_bearer(
        &self,
        token: &str,
        expected_resource: Option<&str>,
    ) -> Result<Principal, AuthError> {
        let want_hash = sha256_hex(token.as_bytes());
        let now = now_unix();
        let guard = self.state.read().unwrap();
        let found = guard
            .tokens
            .values()
            .find(|tok| {
                matches!(tok.kind, TokenKind::Bearer | TokenKind::OAuthAccess)
                    && !tok.revoked
                    && tok.expires_at_unix.is_none_or(|exp| exp > now)
                    && ct_eq_str(&tok.token_hash, &want_hash)
            })
            .ok_or_else(|| {
                AuthError::Unauthorized("invalid, expired, or revoked token".to_owned())
            })?;

        if let (Some(expected), Some(actual)) = (expected_resource, found.audience.as_deref())
            && expected.trim_end_matches('/') != actual.trim_end_matches('/')
        {
            return Err(AuthError::Unauthorized(
                "token audience does not match this MCP resource".to_owned(),
            ));
        }

        Ok(Principal {
            id: found.principal_id.clone(),
            label: found.label.clone(),
            policy: found.policy.clone(),
        })
    }

    pub fn list_tokens(&self) -> Vec<TokenSummary> {
        let guard = self.state.read().unwrap();
        guard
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
            .collect()
    }

    pub fn revoke_token(&self, id: &str) -> Result<(), AuthError> {
        let mut guard = self.state.write().unwrap();
        let tok = guard
            .tokens
            .get_mut(id)
            .ok_or_else(|| AuthError::NotFound(id.to_owned()))?;
        tok.revoked = true;
        self.persist(&guard)?;
        Ok(())
    }
}

fn mint_oauth_pair(
    state: &mut PersistedState,
    principal_id: &str,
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

    state.tokens.insert(
        access_id.clone(),
        StoredToken {
            id: access_id,
            label: label.to_owned(),
            token_hash: sha256_hex(access_raw.as_bytes()),
            principal_id: principal_id.to_owned(),
            kind: TokenKind::OAuthAccess,
            policy: policy.clone(),
            audience: audience.clone(),
            created_at_unix: now,
            expires_at_unix: Some(now + access_ttl as i64),
            revoked: false,
        },
    );
    state.tokens.insert(
        refresh_id.clone(),
        StoredToken {
            id: refresh_id,
            label: label.to_owned(),
            token_hash: sha256_hex(refresh_raw.as_bytes()),
            principal_id: principal_id.to_owned(),
            kind: TokenKind::OAuthRefresh,
            policy,
            audience,
            created_at_unix: now,
            expires_at_unix: Some(now + refresh_ttl),
            revoked: false,
        },
    );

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
