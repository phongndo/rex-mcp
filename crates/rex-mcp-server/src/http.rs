use std::net::SocketAddr;
use std::sync::Arc;

use axum::Router;
use axum::extract::{Request, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use rex_auth::{AuthStore, OAuthConfig, oauth_router, www_authenticate_unauthorized};
use rmcp::transport::StreamableHttpServerConfig;
use rmcp::transport::streamable_http_server::session::local::LocalSessionManager;
use rmcp::transport::streamable_http_server::tower::StreamableHttpService;
use tokio_util::sync::CancellationToken;

use crate::RexMcpHandler;

#[derive(Clone)]
struct AuthMiddlewareState {
    store: AuthStore,
    oauth: OAuthConfig,
}

async fn require_bearer_auth(
    State(state): State<AuthMiddlewareState>,
    mut request: Request,
    next: Next,
) -> Response {
    let token = request
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| {
            s.strip_prefix("Bearer ")
                .or_else(|| s.strip_prefix("bearer "))
        });

    let Some(raw) = token else {
        return unauthorized_response(&state.oauth);
    };

    match state
        .store
        .verify_bearer(raw, Some(&state.oauth.resource_url))
    {
        Ok(principal) => {
            request.extensions_mut().insert(principal);
            next.run(request).await
        }
        Err(_) => unauthorized_response(&state.oauth),
    }
}

fn unauthorized_response(oauth: &OAuthConfig) -> Response {
    let mut res = (StatusCode::UNAUTHORIZED, "unauthorized").into_response();
    if let Ok(hv) = HeaderValue::from_str(&www_authenticate_unauthorized(oauth)) {
        res.headers_mut().insert(header::WWW_AUTHENTICATE, hv);
    }
    res
}

/// Builds the complete Streamable HTTP + OAuth 2.1 Axum [`Router`] (reusable in tests).
pub fn build_http_app(
    oauth_config: OAuthConfig,
    auth_store: AuthStore,
    handler: RexMcpHandler,
    ct: CancellationToken,
) -> Router {
    let mut http_cfg = StreamableHttpServerConfig::default().with_cancellation_token(ct);
    if let Ok(parsed) = url::Url::parse(&oauth_config.public_base_url)
        && let Some(host) = parsed.host_str()
    {
        if !http_cfg.allowed_hosts.iter().any(|h| h == host) {
            http_cfg.allowed_hosts.push(host.to_owned());
        }
        if let Some(port) = parsed.port() {
            let authority = format!("{host}:{port}");
            if !http_cfg.allowed_hosts.iter().any(|h| h == &authority) {
                http_cfg.allowed_hosts.push(authority);
            }
        }
    }

    let handler_factory = handler;
    let mcp_service = StreamableHttpService::new(
        move || Ok(handler_factory.clone()),
        Arc::new(LocalSessionManager::default()),
        http_cfg,
    );

    let auth_state = AuthMiddlewareState {
        store: auth_store.clone(),
        oauth: oauth_config.clone(),
    };

    let mcp_router =
        Router::new()
            .route_service("/mcp", mcp_service)
            .layer(middleware::from_fn_with_state(
                auth_state,
                require_bearer_auth,
            ));

    oauth_router(oauth_config, auth_store).merge(mcp_router)
}

/// Starts the authenticated Streamable HTTP + OAuth 2.1 MCP server.
pub async fn serve_http(
    bind: SocketAddr,
    oauth_config: OAuthConfig,
    auth_store: AuthStore,
    handler: RexMcpHandler,
) -> anyhow::Result<()> {
    let ct = CancellationToken::new();
    let webhooks = handler.webhooks().clone();
    let app = build_http_app(oauth_config.clone(), auth_store, handler, ct.child_token());

    tracing::info!(
        %bind,
        resource = %oauth_config.resource_url,
        "rex-mcp Streamable HTTP + OAuth 2.1 server listening"
    );

    let listener = tokio::net::TcpListener::bind(bind).await?;
    axum::serve(listener, app)
        .with_graceful_shutdown(async move {
            let _ = tokio::signal::ctrl_c().await;
            webhooks.shutdown_all().await;
            ct.cancel();
        })
        .await?;
    Ok(())
}
