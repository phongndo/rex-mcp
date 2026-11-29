use std::str::FromStr;

use axum::extract::{Form, Query, State};
use axum::http::StatusCode;
use axum::response::{Html, IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use rex_policy::{GrantPolicy, Preset, Scope};
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::{AuthError, AuthStore};

#[derive(Clone, Debug)]
pub struct OAuthConfig {
    /// Public base origin, e.g. `https://my-box.tailnet.ts.net` (no trailing slash).
    pub public_base_url: String,
    /// Full MCP resource URL, e.g. `https://my-box.tailnet.ts.net/mcp`.
    pub resource_url: String,
}

impl OAuthConfig {
    pub fn from_public_base(base: &str) -> Self {
        let trimmed = base.trim_end_matches('/').to_owned();
        let resource_url = format!("{trimmed}/mcp");
        Self {
            public_base_url: trimmed,
            resource_url,
        }
    }

    pub fn protected_resource_metadata_url(&self) -> String {
        format!(
            "{}/.well-known/oauth-protected-resource",
            self.public_base_url
        )
    }
}

#[derive(Clone)]
struct OAuthState {
    config: OAuthConfig,
    store: AuthStore,
}

pub fn www_authenticate_unauthorized(config: &OAuthConfig) -> String {
    format!(
        "Bearer resource_metadata=\"{}\"",
        config.protected_resource_metadata_url()
    )
}

pub fn www_authenticate_insufficient_scope(config: &OAuthConfig, scope: Scope) -> String {
    format!(
        "Bearer error=\"insufficient_scope\", scope=\"{}\", resource_metadata=\"{}\"",
        scope.as_str(),
        config.protected_resource_metadata_url()
    )
}

/// Builds the RFC 9728 / RFC 8414 / RFC 7591 / OAuth 2.1 PKCE router mounted beside `/mcp`.
pub fn oauth_router(config: OAuthConfig, store: AuthStore) -> Router {
    let state = OAuthState { config, store };
    Router::new()
        .route(
            "/.well-known/oauth-protected-resource",
            get(protected_resource_metadata),
        )
        .route(
            "/.well-known/oauth-protected-resource/mcp",
            get(protected_resource_metadata),
        )
        .route(
            "/.well-known/oauth-authorization-server",
            get(authorization_server_metadata),
        )
        .route("/oauth/register", post(register_client))
        .route(
            "/oauth/authorize",
            get(authorize_page).post(authorize_submit),
        )
        .route("/oauth/token", post(token_exchange))
        .with_state(state)
}

async fn protected_resource_metadata(State(state): State<OAuthState>) -> Json<serde_json::Value> {
    let scopes: Vec<&str> = Scope::all().into_iter().map(Scope::as_str).collect();
    Json(json!({
        "resource": state.config.resource_url,
        "authorization_servers": [state.config.public_base_url],
        "scopes_supported": scopes,
        "bearer_methods_supported": ["header"],
    }))
}

async fn authorization_server_metadata(State(state): State<OAuthState>) -> Json<serde_json::Value> {
    let base = &state.config.public_base_url;
    let scopes: Vec<&str> = Scope::all().into_iter().map(Scope::as_str).collect();
    Json(json!({
        "issuer": base,
        "authorization_endpoint": format!("{base}/oauth/authorize"),
        "token_endpoint": format!("{base}/oauth/token"),
        "registration_endpoint": format!("{base}/oauth/register"),
        "response_types_supported": ["code"],
        "grant_types_supported": ["authorization_code", "refresh_token"],
        "code_challenge_methods_supported": ["S256"],
        "token_endpoint_auth_methods_supported": ["none"],
        "scopes_supported": scopes,
        "client_id_metadata_document_supported": true,
    }))
}

#[derive(Deserialize)]
struct RegisterRequest {
    #[serde(default)]
    client_name: Option<String>,
    redirect_uris: Vec<String>,
}

#[derive(Serialize)]
struct RegisterResponse {
    client_id: String,
    client_name: String,
    redirect_uris: Vec<String>,
    token_endpoint_auth_method: &'static str,
}

async fn register_client(
    State(state): State<OAuthState>,
    Json(req): Json<RegisterRequest>,
) -> Result<(StatusCode, Json<RegisterResponse>), (StatusCode, Json<serde_json::Value>)> {
    let name = req
        .client_name
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "MCP Client".to_owned());
    let client = state
        .store
        .register_client(name, req.redirect_uris)
        .map_err(oauth_error)?;
    Ok((
        StatusCode::CREATED,
        Json(RegisterResponse {
            client_id: client.client_id,
            client_name: client.client_name,
            redirect_uris: client.redirect_uris,
            token_endpoint_auth_method: "none",
        }),
    ))
}

#[derive(Deserialize)]
struct AuthorizeQuery {
    client_id: String,
    redirect_uri: String,
    response_type: String,
    code_challenge: String,
    code_challenge_method: String,
    #[serde(default)]
    state: Option<String>,
    #[serde(default)]
    resource: Option<String>,
}

async fn authorize_page(
    State(state): State<OAuthState>,
    Query(q): Query<AuthorizeQuery>,
) -> Result<Html<String>, (StatusCode, String)> {
    if q.response_type != "code" || q.code_challenge_method != "S256" {
        return Err((
            StatusCode::BAD_REQUEST,
            "OAuth 2.1 requires response_type=code and code_challenge_method=S256".to_owned(),
        ));
    }
    let client_name = state
        .store
        .validate_client(&q.client_id, &q.redirect_uri)
        .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;

    let html = format!(
        r#"<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><title>Approve rex-mcp Access</title>
<style>body{{font-family:system-ui,sans-serif;max-width:520px;margin:3rem auto;padding:0 1rem;background:#0d1117;color:#e6edf3}}
input,select,button{{width:100%;padding:.65rem;margin:.4rem 0 1rem;border-radius:6px;border:1px solid #30363d;background:#161b22;color:#e6edf3}}
button{{background:#238636;border:none;font-weight:600;cursor:pointer}}code{{background:#161b22;padding:.15rem .35rem;border-radius:4px}}</style>
</head>
<body>
  <h1>Approve <code>rex-mcp</code></h1>
  <p><strong>Client:</strong> {client}</p>
  <p>Run <code>rex-mcp pair</code> on your host to generate a one-time pairing code, then pick the permission level to grant.</p>
  <form method="post" action="/oauth/authorize">
    <input type="hidden" name="client_id" value="{client_id}">
    <input type="hidden" name="redirect_uri" value="{redirect_uri}">
    <input type="hidden" name="code_challenge" value="{code_challenge}">
    <input type="hidden" name="state" value="{oauth_state}">
    <input type="hidden" name="resource" value="{resource}">
    <label>Pairing Code</label>
    <input name="pairing_code" placeholder="XXXX-XXXX" required autocomplete="off">
    <label>Permission Preset (capped by pairing code)</label>
    <select name="preset">
      <option value="readonly" selected>Read-only (inspect sessions &amp; output)</option>
      <option value="sandboxed">Sandboxed (write only in sessions this agent creates)</option>
      <option value="operator">Operator (full workspace &amp; terminal control)</option>
      <option value="full">Full (includes server admin)</option>
    </select>
    <button type="submit">Approve Access</button>
  </form>
</body>
</html>"#,
        client = escape_html(&client_name),
        client_id = escape_html(&q.client_id),
        redirect_uri = escape_html(&q.redirect_uri),
        code_challenge = escape_html(&q.code_challenge),
        oauth_state = escape_html(q.state.as_deref().unwrap_or("")),
        resource = escape_html(q.resource.as_deref().unwrap_or(&state.config.resource_url)),
    );
    Ok(Html(html))
}

#[derive(Deserialize)]
struct AuthorizeForm {
    client_id: String,
    redirect_uri: String,
    code_challenge: String,
    #[serde(default)]
    state: String,
    #[serde(default)]
    resource: String,
    pairing_code: String,
    preset: String,
}

async fn authorize_submit(
    State(state): State<OAuthState>,
    Form(form): Form<AuthorizeForm>,
) -> Response {
    let client_name = match state
        .store
        .validate_client(&form.client_id, &form.redirect_uri)
    {
        Ok(n) => n,
        Err(e) => return (StatusCode::BAD_REQUEST, e.to_string()).into_response(),
    };
    let (_pair_label, cap_policy) = match state.store.consume_pairing_code(&form.pairing_code) {
        Ok(v) => v,
        Err(e) => return (StatusCode::UNAUTHORIZED, e.to_string()).into_response(),
    };

    let chosen_preset = Preset::from_str(&form.preset).unwrap_or(Preset::ReadOnly);
    let chosen_policy = GrantPolicy::from_preset(chosen_preset);
    // Intersect chosen scopes with the pairing code's cap so browser form can only narrow, never escalate.
    let effective = GrantPolicy {
        scopes: chosen_policy
            .scopes
            .intersection(&cap_policy.scopes)
            .copied()
            .collect(),
        hosts: cap_policy.hosts,
        sessions: cap_policy.sessions,
        allow_read_unowned: chosen_policy.allow_read_unowned && cap_policy.allow_read_unowned,
    };

    let resource = if form.resource.is_empty() {
        Some(state.config.resource_url.clone())
    } else {
        Some(form.resource)
    };
    let code = match state.store.create_auth_code(
        form.client_id,
        client_name,
        form.redirect_uri.clone(),
        form.code_challenge,
        resource,
        effective,
    ) {
        Ok(c) => c,
        Err(e) => return (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
    };

    let Ok(mut url) = url::Url::parse(&form.redirect_uri) else {
        return (StatusCode::BAD_REQUEST, "invalid redirect_uri").into_response();
    };
    {
        let mut pairs = url.query_pairs_mut();
        pairs.append_pair("code", &code);
        if !form.state.is_empty() {
            pairs.append_pair("state", &form.state);
        }
    }
    Redirect::to(url.as_str()).into_response()
}

#[derive(Deserialize)]
struct TokenForm {
    grant_type: String,
    #[serde(default)]
    code: Option<String>,
    #[serde(default)]
    client_id: Option<String>,
    #[serde(default)]
    redirect_uri: Option<String>,
    #[serde(default)]
    code_verifier: Option<String>,
    #[serde(default)]
    refresh_token: Option<String>,
    #[serde(default)]
    resource: Option<String>,
}

async fn token_exchange(
    State(state): State<OAuthState>,
    Form(form): Form<TokenForm>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    let pair = match form.grant_type.as_str() {
        "authorization_code" => state
            .store
            .exchange_auth_code(
                form.code.as_deref().unwrap_or(""),
                form.client_id.as_deref().unwrap_or(""),
                form.redirect_uri.as_deref().unwrap_or(""),
                form.code_verifier.as_deref().unwrap_or(""),
                form.resource.as_deref(),
            )
            .map_err(oauth_error)?,
        "refresh_token" => state
            .store
            .exchange_refresh_token(
                form.refresh_token.as_deref().unwrap_or(""),
                form.resource.as_deref(),
            )
            .map_err(oauth_error)?,
        other => {
            return Err((
                StatusCode::BAD_REQUEST,
                Json(json!({
                    "error": "unsupported_grant_type",
                    "error_description": format!("unsupported grant_type `{other}`"),
                })),
            ));
        }
    };
    Ok(Json(serde_json::to_value(pair).unwrap()))
}

fn oauth_error(err: AuthError) -> (StatusCode, Json<serde_json::Value>) {
    let (status, code) = match &err {
        AuthError::InvalidRequest(_) => (StatusCode::BAD_REQUEST, "invalid_request"),
        AuthError::InvalidGrant(_) => (StatusCode::BAD_REQUEST, "invalid_grant"),
        AuthError::Unauthorized(_) => (StatusCode::UNAUTHORIZED, "unauthorized"),
        _ => (StatusCode::INTERNAL_SERVER_ERROR, "server_error"),
    };
    (
        status,
        Json(json!({
            "error": code,
            "error_description": err.to_string(),
        })),
    )
}

fn escape_html(input: &str) -> String {
    input
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}
