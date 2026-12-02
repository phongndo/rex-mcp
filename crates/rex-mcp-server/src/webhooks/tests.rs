use std::future::pending;

use axum::Router;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::HeaderMap;
use axum::routing::post;
use futures_util::{SinkExt, StreamExt};
use rex_client::{CONTROL_SUBPROTOCOL, RexConfig};
use rex_policy::{AuditLogger, GrantPolicy, OwnershipRegistry, Preset};
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio::task::JoinHandle;
use tokio_tungstenite::accept_hdr_async;
use tokio_tungstenite::tungstenite::Message;

use super::*;

struct Fixtures {
    client: Arc<RexHostClient>,
    url: String,
    commands: mpsc::Sender<Option<Value>>,
    connections: mpsc::Receiver<()>,
    deliveries: mpsc::Receiver<(HeaderMap, Bytes)>,
    tasks: Vec<JoinHandle<()>>,
}

impl Drop for Fixtures {
    fn drop(&mut self) {
        for task in &self.tasks {
            task.abort();
        }
    }
}

impl Fixtures {
    #[allow(
        clippy::result_large_err,
        reason = "tungstenite fixes the handshake callback error type"
    )]
    async fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let client = Arc::new(RexHostClient::new(
            RexConfig::with_address(&format!("ws://{}", listener.local_addr().unwrap())).unwrap(),
        ));
        let (command_tx, mut commands) = mpsc::channel::<Option<Value>>(16);
        let (connected_tx, connections) = mpsc::channel(8);
        let server = tokio::spawn(async move {
            loop {
                let (socket, _) = listener.accept().await.unwrap();
                let mut ws = accept_hdr_async(socket, |_: &_, mut response: tokio_tungstenite::tungstenite::handshake::server::Response| {
                    response.headers_mut().insert("sec-websocket-protocol", CONTROL_SUBPROTOCOL.parse().unwrap());
                    Ok(response)
                }).await.unwrap();
                let hello = ws.next().await.unwrap().unwrap();
                assert_eq!(
                    serde_json::from_str::<Value>(hello.to_text().unwrap()).unwrap()["type"],
                    "hello"
                );
                ws.send(Message::text(
                    json!({"type":"welcome","protocol":CONTROL_SUBPROTOCOL,"api_revision":18})
                        .to_string(),
                ))
                .await
                .unwrap();
                let request = ws.next().await.unwrap().unwrap();
                let request: Value = serde_json::from_str(request.to_text().unwrap()).unwrap();
                assert_eq!(request["method"], "session.attach_all");
                assert_eq!(request["payload"]["event_scope"], "all");
                ws.send(Message::text(json!({"type":"response","seq":4,"id":request["id"],"payload":{"sessions":[
                    {"session_id":"session:work","label":"work-build"},{"session_id":"session:other","label":null}
                ]}}).to_string())).await.unwrap();
                connected_tx.send(()).await.unwrap();
                let mut seq = 4;
                while let Some(Some(ev)) = commands.recv().await {
                    seq += 1;
                    ws.send(Message::text(
                        json!({"type":"event","seq":seq,"payload":ev}).to_string(),
                    ))
                    .await
                    .unwrap();
                }
                let _ = ws.close(None).await;
            }
        });

        async fn receive(
            State(tx): State<mpsc::Sender<(HeaderMap, Bytes)>>,
            headers: HeaderMap,
            body: Bytes,
        ) {
            let stall = headers
                .get("x-rex-event")
                .is_some_and(|value| value == "bell");
            tx.send((headers, body)).await.unwrap();
            if stall {
                pending::<()>().await;
            }
        }
        let receiver = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/hook", receiver.local_addr().unwrap());
        let (tx, deliveries) = mpsc::channel(16);
        let http = tokio::spawn(async move {
            axum::serve(
                receiver,
                Router::new().route("/hook", post(receive)).with_state(tx),
            )
            .await
            .unwrap();
        });
        Self {
            client,
            url,
            commands: command_tx,
            connections,
            deliveries,
            tasks: vec![server, http],
        }
    }

    async fn event(&self, name: &str, sid: &str) {
        self.commands
            .send(Some(json!({"type":"session_event","payload":{
                "session_id":sid,"event":{"type":"block_event","payload":{
                    "name":name,"block_id":"block:1","payload":{"exit_code":0}
                }}
            }})))
            .await
            .unwrap();
    }

    async fn delivery(&mut self) -> (HeaderMap, Bytes) {
        tokio::time::timeout(Duration::from_secs(3), self.deliveries.recv())
            .await
            .unwrap()
            .unwrap()
    }

    fn request(&self) -> SubscribeRequest {
        SubscribeRequest {
            url: self.url.clone(),
            block_id: Some("block:1".into()),
            session_id: None,
            ttl_secs: 60,
            events: vec![],
            once: false,
            secret: None,
        }
    }
}

fn setup() -> (WebhookBroker, Principal, PolicyEngine) {
    let broker = WebhookBroker::new(WebhookConfig {
        allowed_hosts: vec!["127.0.0.1".into()],
        max_per_principal: 1,
        ..Default::default()
    });
    let principal = Principal {
        id: "grant:work".into(),
        label: "test".into(),
        policy: GrantPolicy {
            sessions: SessionRule::AllowPrefixes {
                prefixes: vec!["work-".into()],
            },
            ..GrantPolicy::from_preset(Preset::ReadOnly)
        },
    };
    (
        broker,
        principal,
        PolicyEngine::new(OwnershipRegistry::new(), AuditLogger::noop()),
    )
}

#[tokio::test]
async fn filters_real_wire_events_by_session_label_and_recovers_from_disconnect() {
    let mut f = Fixtures::start().await;
    let (broker, p, policy) = setup();
    let sub = broker
        .subscribe(
            p.clone(),
            policy.clone(),
            f.client.clone(),
            "local".into(),
            f.request(),
        )
        .await
        .unwrap();
    f.connections.recv().await.unwrap();
    let id = &sub.subscription.id;
    assert!(broker.list("another-grant").await.is_empty());
    assert!(broker.unsubscribe("another-grant", id).await.is_err());
    assert!(
        broker
            .subscribe(
                p.clone(),
                policy.clone(),
                f.client.clone(),
                "local".into(),
                f.request()
            )
            .await
            .is_err()
    );

    f.event("child_exited", "session:other").await;
    f.event("program_status_changed", "session:work").await;
    let (headers, body) = f.delivery().await;
    assert_eq!(headers["x-rex-event"], "program_status_changed");
    assert_eq!(
        headers["x-rex-signature-256"],
        sign_webhook_body(&sub.signing_secret, &body)
    );
    assert_eq!(serde_json::from_slice::<Value>(&body).unwrap()["seq"], 6);

    f.commands.send(None).await.unwrap();
    tokio::time::timeout(Duration::from_secs(3), f.connections.recv())
        .await
        .unwrap()
        .unwrap();
    f.commands
        .send(Some(
            json!({"type":"session_event","payload":{"session_id":"session:other",
        "event":{"type":"session_label_changed","payload":{"label":"work-second"}}}}),
        ))
        .await
        .unwrap();
    f.event("child_exited", "session:other").await;
    let (_, body) = f.delivery().await;
    let event = serde_json::from_slice::<Value>(&body).unwrap();
    assert_eq!(event["eventType"], "child_exited");
    assert_eq!(event["event"]["payload"]["session_id"], "session:other");
    assert_eq!(broker.list(&p.id).await[0].interruptions, 1);
    broker.unsubscribe(&p.id, id).await.unwrap();
    assert!(broker.list(&p.id).await.is_empty());
}

#[tokio::test]
async fn cancelling_an_inflight_post_releases_worker_and_quota() {
    let mut f = Fixtures::start().await;
    let (broker, p, policy) = setup();
    let mut request = f.request();
    request.events = vec!["bell".into()];
    let sub = broker
        .subscribe(p.clone(), policy, f.client.clone(), "local".into(), request)
        .await
        .unwrap();
    f.event("bell", "session:work").await;
    f.delivery().await;
    tokio::time::timeout(
        Duration::from_secs(1),
        broker.unsubscribe(&p.id, &sub.subscription.id),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(broker.registry.lock().unwrap().total, 0);
    assert!(broker.registry.lock().unwrap().feeds.is_empty());
    assert_eq!(broker.queue_budget.available_permits(), QUEUE_BYTES);
    assert_eq!(broker.send_budget.available_permits(), QUEUE_BYTES);
    broker.shutdown_all().await;
}

#[tokio::test]
async fn slow_callback_reports_queue_overflow_and_releases_the_memory_after_cancel() {
    let mut f = Fixtures::start().await;
    let (broker, p, policy) = setup();
    let mut request = f.request();
    request.events = vec!["bell".into()];
    let sub = broker
        .subscribe(p.clone(), policy, f.client.clone(), "local".into(), request)
        .await
        .unwrap();
    f.event("bell", "session:work").await;
    f.delivery().await;
    for _ in 0..(QUEUE_DEPTH + 4) {
        f.event("bell", "session:work").await;
    }
    tokio::time::timeout(Duration::from_secs(2), async {
        while broker.list(&p.id).await[0].dropped < 4 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert_eq!(broker.list(&p.id).await[0].dropped, 4);
    broker
        .unsubscribe(&p.id, &sub.subscription.id)
        .await
        .unwrap();
    assert_eq!(broker.queue_budget.available_permits(), QUEUE_BYTES);
}

#[tokio::test]
async fn lease_expires_with_credential_and_a_revoked_grant_cannot_deliver() {
    let mut f = Fixtures::start().await;
    let (broker, p, policy) = setup();
    let auth = rex_auth::AuthStore::in_memory();
    let issued = auth
        .create_bearer_token("bot", p.policy, None, Some(Duration::from_secs(15)))
        .unwrap();
    let credential = auth.verify_credential(&issued.token, None).unwrap();
    let owner = credential.principal.clone();
    let sub = broker
        .subscribe_with_credential(
            owner.clone(),
            policy,
            f.client.clone(),
            "local".into(),
            f.request(),
            Some(credential),
        )
        .await
        .unwrap();
    assert_eq!(
        sub.subscription.expires_at_epoch_sec,
        issued.expires_at_unix.unwrap() as u64
    );
    auth.revoke_token(&issued.id).unwrap();
    f.event("child_exited", "session:work").await;
    tokio::time::timeout(Duration::from_secs(2), async {
        while !broker.list(&owner.id).await.is_empty() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert!(f.deliveries.try_recv().is_err());
}

#[tokio::test]
async fn grant_management_uses_the_stored_host_including_remote_only_grants() {
    use crate::{RexDispatcher, build_catalog};
    use rex_client::{AmbientContext, RexRuntimePool};
    use rex_policy::HostRule;

    let f = Fixtures::start().await;
    let (broker, mut p, policy) = setup();
    p.policy.hosts = HostRule::AllowList {
        hosts: ["builder".to_owned()].into(),
    };
    let sub = broker
        .subscribe(
            p.clone(),
            policy.clone(),
            f.client.clone(),
            "builder".into(),
            f.request(),
        )
        .await
        .unwrap();
    let pool = Arc::new(RexRuntimePool::new(f.client.control().config().clone()));
    let dispatcher = |p: Principal| {
        RexDispatcher::new(
            pool.clone(),
            Arc::new(build_catalog()),
            policy.clone(),
            p,
            AmbientContext::default(),
            broker.clone(),
        )
    };
    let mut narrowed = p.clone();
    narrowed.policy.hosts = HostRule::LocalOnly;
    let denied = dispatcher(narrowed);
    assert_eq!(
        denied.dispatch("webhooks_list", json!({})).await.unwrap()["webhooks"],
        json!([])
    );
    assert!(
        denied
            .dispatch("webhooks_unsubscribe", json!({"id":sub.subscription.id}))
            .await
            .is_err()
    );
    let d = dispatcher(p);
    assert_eq!(
        d.dispatch("webhooks_list", json!({})).await.unwrap()["webhooks"][0]["host"],
        "builder"
    );
    assert!(
        d.dispatch("webhooks_list", json!({"host":"local"}))
            .await
            .is_err()
    );
    assert_eq!(
        d.dispatch("webhooks_unsubscribe", json!({"id":sub.subscription.id}))
            .await
            .unwrap()["unsubscribed"],
        true
    );
}

#[tokio::test]
async fn session_rename_restricts_management_and_delivery_until_access_returns() {
    let mut f = Fixtures::start().await;
    let (broker, p, policy) = setup();
    let mut request = f.request();
    request.session_id = Some("session:work".into());
    let sub = broker
        .subscribe(p.clone(), policy, f.client.clone(), "local".into(), request)
        .await
        .unwrap();
    let rename = |label: &str| {
        Some(
            json!({"type":"session_event","payload":{"session_id":"session:work",
        "event":{"type":"session_label_changed","payload":{"label":label}}}}),
        )
    };
    f.commands.send(rename("personal")).await.unwrap();
    tokio::time::timeout(Duration::from_secs(2), async {
        while !broker.list_for(&p, None).await.is_empty() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert!(
        broker
            .unsubscribe_for(&p, None, &sub.subscription.id)
            .await
            .is_err()
    );
    f.event("child_exited", "session:work").await;
    f.commands.send(rename("work-restored")).await.unwrap();
    f.event("program_status_removed", "session:work").await;
    let (headers, _) = f.delivery().await;
    assert_eq!(headers["x-rex-event"], "program_status_removed");
    assert_eq!(broker.list_for(&p, None).await.len(), 1);
    broker
        .unsubscribe_for(&p, None, &sub.subscription.id)
        .await
        .unwrap();
}

#[tokio::test]
async fn destruction_delivers_the_final_event_then_releases_the_lease() {
    let mut f = Fixtures::start().await;
    let (broker, p, policy) = setup();
    let mut request = f.request();
    request.block_id = None;
    request.session_id = Some("session:work".into());
    request.events = vec!["session_destroyed".into()];
    broker
        .subscribe(p, policy, f.client.clone(), "local".into(), request)
        .await
        .unwrap();
    f.commands
        .send(Some(
            json!({"type":"session_destroyed","payload":{"session_id":"session:work"}}),
        ))
        .await
        .unwrap();
    assert_eq!(f.delivery().await.0["x-rex-event"], "session_destroyed");
    tokio::time::timeout(Duration::from_secs(2), async {
        while broker.registry.lock().unwrap().total != 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn slow_deliveries_leave_post_slots_for_another_grant() {
    let mut f = Fixtures::start().await;
    let broker = WebhookBroker::new(WebhookConfig {
        allowed_hosts: vec!["127.0.0.1".into()],
        ..Default::default()
    });
    let (_, mut principal, policy) = setup();
    let mut slow = f.request();
    slow.events = vec!["bell".into()];
    for _ in 0..5 {
        broker
            .subscribe(
                principal.clone(),
                policy.clone(),
                f.client.clone(),
                "local".into(),
                slow.clone(),
            )
            .await
            .unwrap();
    }
    principal.id = "second".into();
    broker
        .subscribe(
            principal,
            policy,
            f.client.clone(),
            "local".into(),
            f.request(),
        )
        .await
        .unwrap();
    f.event("bell", "session:work").await;
    for _ in 0..4 {
        assert_eq!(f.delivery().await.0["x-rex-event"], "bell");
    }
    assert_eq!(broker.posts.available_permits(), MAX_CONCURRENT_POSTS - 4);
    f.event("child_exited", "session:work").await;
    assert_eq!(f.delivery().await.0["x-rex-event"], "child_exited");
    broker.shutdown_all().await;
}

#[tokio::test]
async fn an_initial_feed_failure_releases_its_registry_entry() {
    let f = Fixtures::start().await;
    let (broker, mut principal, policy) = setup();
    let dir = tempfile::tempdir().unwrap();
    let unavailable =
        RexConfig::with_address(&format!("unix://{}/missing.sock", dir.path().display())).unwrap();
    assert!(
        broker
            .subscribe(
                principal.clone(),
                policy.clone(),
                Arc::new(RexHostClient::new(unavailable)),
                "local".into(),
                f.request()
            )
            .await
            .is_err()
    );
    assert!(broker.registry.lock().unwrap().feeds.is_empty());
    principal.id = "second".into();
    broker
        .subscribe(
            principal,
            policy,
            f.client.clone(),
            "local".into(),
            f.request(),
        )
        .await
        .unwrap();
    broker.shutdown_all().await;
}

/// A lease still registering, for the session `session:work`.
fn lease(cancel: CancellationToken) -> Lease {
    let (_, principal, policy) = setup();
    let (tx, _) = mpsc::channel(1);
    Lease {
        state: LeaseState::Registering(tx),
        bytes: Arc::new(Semaphore::new(1)),
        principal: principal.clone(),
        policy: policy.clone(),
        summary: WebhookSummary {
            id: "hook".into(),
            url: "http://127.0.0.1/hook".into(),
            host: "local".into(),
            session_id: Some("session:work".into()),
            block_id: None,
            events: vec![],
            once: false,
            expires_at_epoch_sec: 0,
            deliveries: 0,
            dropped: 0,
            interruptions: 0,
            failed_deliveries: 0,
        },
        cancel,
        finished: watch::channel(false).1,
    }
}

#[test]
fn a_lease_activates_only_while_registering_and_a_destroyed_session_never_lists_it() {
    // Its session goes while it registers: it is cancelled, not listed, and can't activate.
    let mut registering = lease(CancellationToken::new());
    registering.end_session();
    assert!(registering.cancel.is_cancelled());
    assert!(!registering.registered());
    assert!(registering.activate().is_err());

    // Cancelled any other way while it registered: the same.
    let cancelled = CancellationToken::new();
    let mut late = lease(cancelled.clone());
    cancelled.cancel();
    assert!(late.activate().is_err());
    assert!(late.queue().is_none());

    // Active, then its session goes: it drains, still listed, and receives nothing.
    let mut active = lease(CancellationToken::new());
    active.activate().unwrap();
    assert!(active.queue().is_some());
    active.end_session();
    assert!(active.registered() && active.queue().is_none());
    assert!(!active.cancel.is_cancelled());
    assert!(active.activate().is_err(), "a lease activates once");
}

#[test]
fn a_reconnect_without_the_session_lets_its_leases_deliver_what_was_queued() {
    let mut active = lease(CancellationToken::new());
    active.activate().unwrap();
    let mut draining = lease(CancellationToken::new());
    draining.activate().unwrap();
    draining.end_session();
    let registering = lease(CancellationToken::new());
    let mut feed = Feed {
        cancel: CancellationToken::new(),
        ready: watch::channel(FeedStatus::Connecting).0,
        labels: HashMap::new(),
        leases: HashMap::from([
            ("active".to_owned(), active),
            ("draining".to_owned(), draining),
            ("registering".to_owned(), registering),
        ]),
    };
    // The new connection's snapshot doesn't have the session.
    feed.resync(HashMap::from([("session:other".to_owned(), String::new())]));
    for id in ["active", "draining"] {
        let lease = &feed.leases[id];
        assert!(lease.registered() && lease.queue().is_none(), "{id} drains");
        assert!(!lease.cancel.is_cancelled(), "{id} isn't cut short");
    }
    assert!(!feed.leases["registering"].cancel.is_cancelled());
    assert!(feed.labels.contains_key("session:other"));
}
