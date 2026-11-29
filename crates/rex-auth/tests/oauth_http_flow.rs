use std::time::Duration;

use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use http_body_util::BodyExt as _;
use rex_auth::{AuthStore, OAuthConfig, oauth_router};
use rex_policy::{GrantPolicy, Preset, Scope};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tower::ServiceExt as _;

async fn body_json(res: axum::response::Response) -> Value {
    let bytes = res.into_body().collect().await.unwrap().to_bytes();
    serde_json::from_slice(&bytes).unwrap()
}

#[tokio::test]
async fn oauth21_full_http_pkce_pairing_narrowing_and_rotation() {
    let dir = tempfile::tempdir().unwrap();
    let store = AuthStore::open(dir.path().join("auth.json")).unwrap();
    let cfg = OAuthConfig::from_public_base("https://devbox.tailnet.ts.net");
    // The CLI and the daemon open this path independently.
    let app = oauth_router(
        cfg.clone(),
        AuthStore::open(dir.path().join("auth.json")).unwrap(),
    );

    // 1. RFC 9728 Protected Resource Metadata
    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/.well-known/oauth-protected-resource")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let prm = body_json(res).await;
    assert_eq!(prm["resource"], "https://devbox.tailnet.ts.net/mcp");
    assert_eq!(
        prm["authorization_servers"],
        json!(["https://devbox.tailnet.ts.net"])
    );

    // 2. RFC 8414 Authorization Server Metadata
    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/.well-known/oauth-authorization-server")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let asm = body_json(res).await;
    assert_eq!(asm["code_challenge_methods_supported"], json!(["S256"]));
    assert_eq!(asm["client_id_metadata_document_supported"], true);

    // 3. RFC 7591 Dynamic Client Registration
    let reg_body = serde_json::to_vec(&json!({
        "client_name": "OpenAI Dots",
        "redirect_uris": ["https://chatgpt.com/connector/oauth/callback"]
    }))
    .unwrap();
    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/oauth/register")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(reg_body))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::CREATED);
    let reg = body_json(res).await;
    let client_id = reg["client_id"].as_str().unwrap().to_owned();

    // 4. PKCE S256 pair
    let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk-test-verifier-1234";
    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));

    // GET /oauth/authorize rejects plain PKCE
    let bad_auth = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!(
                    "/oauth/authorize?client_id={client_id}&redirect_uri=https%3A%2F%2Fchatgpt.com%2Fconnector%2Foauth%2Fcallback&response_type=code&code_challenge={challenge}&code_challenge_method=plain"
                ))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad_auth.status(), StatusCode::BAD_REQUEST);

    // GET /oauth/authorize renders HTML consent form for S256
    let ok_auth = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!(
                    "/oauth/authorize?client_id={client_id}&redirect_uri=https%3A%2F%2Fchatgpt.com%2Fconnector%2Foauth%2Fcallback&response_type=code&code_challenge={challenge}&code_challenge_method=S256&state=xyz"
                ))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ok_auth.status(), StatusCode::OK);
    let html = String::from_utf8(
        ok_auth
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec(),
    )
    .unwrap();
    assert!(html.contains("OpenAI Dots"));

    // 5. Issue a Sandboxed pairing code, then submit consent form trying to request `full`
    let pair = store
        .create_pairing_code(
            Some("dots".to_owned()),
            Preset::Sandboxed,
            GrantPolicy::from_preset(Preset::Sandboxed),
            Duration::from_secs(600),
        )
        .unwrap();

    let form_body = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("client_id", &client_id)
        .append_pair(
            "redirect_uri",
            "https://chatgpt.com/connector/oauth/callback",
        )
        .append_pair("code_challenge", &challenge)
        .append_pair("state", "xyz")
        .append_pair("resource", &cfg.resource_url)
        .append_pair("pairing_code", &pair.code)
        .append_pair("preset", "full")
        .finish();

    let submit = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/oauth/authorize")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(form_body))
                .unwrap(),
        )
        .await
        .unwrap();
    assert!(submit.status().is_redirection());
    let location = submit
        .headers()
        .get(header::LOCATION)
        .unwrap()
        .to_str()
        .unwrap();
    let parsed_redirect = url::Url::parse(location).unwrap();
    let auth_code = parsed_redirect
        .query_pairs()
        .find(|(k, _)| k == "code")
        .map(|(_, v)| v.into_owned())
        .unwrap();
    let returned_state = parsed_redirect
        .query_pairs()
        .find(|(k, _)| k == "state")
        .map(|(_, v)| v.into_owned())
        .unwrap();
    assert_eq!(returned_state, "xyz");

    // 6. Token exchange with valid PKCE verifier succeeds and respects Sandboxed cap
    let token_form = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("grant_type", "authorization_code")
        .append_pair("code", &auth_code)
        .append_pair("client_id", &client_id)
        .append_pair(
            "redirect_uri",
            "https://chatgpt.com/connector/oauth/callback",
        )
        .append_pair("code_verifier", verifier)
        .append_pair("resource", &cfg.resource_url)
        .finish();

    let token_res = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/oauth/token")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(token_form))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(token_res.status(), StatusCode::OK);
    let tokens = body_json(token_res).await;
    let access_token = tokens["access_token"].as_str().unwrap();
    let refresh_token = tokens["refresh_token"].as_str().unwrap();

    // Principal must be capped to Sandboxed (has RexWrite, NOT RexServerAdmin).
    let principal = store
        .verify_bearer(access_token, Some(&cfg.resource_url))
        .unwrap();
    assert!(principal.policy.has_scope(Scope::RexWrite));
    assert!(!principal.policy.has_scope(Scope::RexServerAdmin));
    assert!(
        store
            .verify_bearer(access_token, Some("https://wrong.example/mcp"))
            .is_err()
    );

    // 7. Refresh token rotation works once and rejects replay
    let refresh_form = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("grant_type", "refresh_token")
        .append_pair("client_id", &client_id)
        .append_pair("refresh_token", refresh_token)
        .append_pair("resource", &cfg.resource_url)
        .finish();

    let rotated = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/oauth/token")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(refresh_form.clone()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(rotated.status(), StatusCode::OK);

    let rotated_body = rotated.into_body().collect().await.unwrap().to_bytes();
    let rotated_tokens: Value = serde_json::from_slice(&rotated_body).unwrap();
    let access = rotated_tokens["access_token"].as_str().unwrap();
    store.verify_bearer(access, None).unwrap();
    let replay = app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/oauth/token")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(refresh_form))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(replay.status(), StatusCode::BAD_REQUEST);
    assert!(store.verify_bearer(access, None).is_err());
}

#[tokio::test]
async fn requested_sandbox_intersects_hosts_ownership_prefixes_and_scopes() {
    use rex_policy::{
        ActionRequest, AuditLogger, HostRule, OwnershipRegistry, PolicyEngine, SessionRule,
    };
    let mut custom = GrantPolicy::from_preset(Preset::ReadOnly);
    custom.hosts = HostRule::AllowList {
        hosts: ["local".to_owned(), "builder".to_owned()].into(),
    };
    custom.sessions = SessionRule::AllowPrefixes {
        prefixes: vec!["work-".into()],
    };
    let mut custom_expected = GrantPolicy::from_preset(Preset::Sandboxed);
    custom_expected.scopes = custom.scopes.clone();
    custom_expected.sessions = SessionRule::OwnedWithPrefixes {
        prefixes: vec!["work-".into()],
    };

    let mut remote_only = GrantPolicy::from_preset(Preset::Operator);
    remote_only.hosts = HostRule::AllowList {
        hosts: ["builder".into()].into(),
    };
    let mut no_hosts = GrantPolicy::from_preset(Preset::Sandboxed);
    no_hosts.hosts = HostRule::AllowList {
        hosts: Default::default(),
    };

    for (cap, expected) in [
        (
            GrantPolicy::from_preset(Preset::Full),
            GrantPolicy::from_preset(Preset::Sandboxed),
        ),
        (
            GrantPolicy::from_preset(Preset::Operator),
            GrantPolicy::from_preset(Preset::Sandboxed),
        ),
        (custom, custom_expected),
        (remote_only, no_hosts),
    ] {
        let store = AuthStore::in_memory();
        let app = oauth_router(
            OAuthConfig::from_public_base("https://rex.example"),
            store.clone(),
        );
        let redirect = "https://client.example/oauth";
        let invalid_redirect = "invalid URI";
        let client = store
            .register_client("app".into(), vec![redirect.into()])
            .unwrap();
        let pair = store
            .create_pairing_code(None, Preset::Full, cap, Duration::from_secs(60))
            .unwrap();
        let verifier = "x".repeat(64);
        let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
        let consent = |return_to: &str| {
            let form = url::form_urlencoded::Serializer::new(String::new())
                .append_pair("client_id", &client.client_id)
                .append_pair("redirect_uri", return_to)
                .append_pair("code_challenge", &challenge)
                .append_pair("pairing_code", &pair.code)
                .append_pair("preset", "sandboxed")
                .finish();
            Request::post("/oauth/authorize")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(form))
                .unwrap()
        };
        assert_eq!(
            app.clone()
                .oneshot(consent(invalid_redirect))
                .await
                .unwrap()
                .status(),
            StatusCode::BAD_REQUEST
        );
        let response = app.clone().oneshot(consent(redirect)).await.unwrap();
        assert_eq!(response.status(), StatusCode::SEE_OTHER);
        let callback =
            url::Url::parse(response.headers()[header::LOCATION].to_str().unwrap()).unwrap();
        let code = callback.query_pairs().find(|(k, _)| k == "code").unwrap().1;
        let tokens = store
            .exchange_auth_code(&code, &client.client_id, redirect, &verifier, None)
            .unwrap();
        let principal = store.verify_bearer(&tokens.access_token, None).unwrap();
        assert_eq!(principal.policy, expected);
        assert_eq!(
            app.oneshot(consent(redirect)).await.unwrap().status(),
            StatusCode::UNAUTHORIZED
        );
        if matches!(
            principal.policy.sessions,
            SessionRule::OwnedWithPrefixes { .. }
        ) {
            let ownership = OwnershipRegistry::new();
            ownership.record_session(&principal.id, "local", "mine");
            let engine = PolicyEngine::new(ownership, AuditLogger::noop());
            let can_read = |sid, label| {
                engine
                    .authorize(
                        &principal,
                        &ActionRequest {
                            operation: "sessions_view",
                            required_scope: Scope::RexRead,
                            is_mutation: false,
                            host: "local",
                            session_id: Some(sid),
                            session_label: Some(label),
                            block_id: None,
                        },
                    )
                    .is_ok()
            };
            assert!(can_read("mine", "work-ci"));
            assert!(!can_read("mine", "personal"));
            assert!(!can_read("other", "work-ci"));
        }
    }
}
