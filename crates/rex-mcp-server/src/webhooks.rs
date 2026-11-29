use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use hmac::{Hmac, Mac};
use rex_client::{RexEventMessage, RexHostClient};
use rex_policy::{PolicyEngine, Principal, SessionRule};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::Sha256;
use tokio::sync::Mutex;
use tokio_util::sync::CancellationToken;
use url::Url;
use uuid::Uuid;

type HmacSha256 = Hmac<Sha256>;

pub const DEFAULT_WEBHOOK_TTL_SECS: u64 = 900;
pub const MIN_WEBHOOK_TTL_SECS: u64 = 30;
pub const MAX_WEBHOOK_TTL_SECS: u64 = 3600;
pub const DEFAULT_MAX_WEBHOOKS_PER_PRINCIPAL: usize = 16;
pub const DEFAULT_WEBHOOK_POST_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Clone, Debug)]
pub struct WebhookConfig {
    /// Hostnames or IPs explicitly permitted for non-HTTPS or private/loopback webhook delivery.
    pub allowed_hosts: Vec<String>,
    pub max_per_principal: usize,
    pub max_ttl: Duration,
    pub post_timeout: Duration,
}

impl Default for WebhookConfig {
    fn default() -> Self {
        Self {
            allowed_hosts: Vec::new(),
            max_per_principal: DEFAULT_MAX_WEBHOOKS_PER_PRINCIPAL,
            max_ttl: Duration::from_secs(MAX_WEBHOOK_TTL_SECS),
            post_timeout: DEFAULT_WEBHOOK_POST_TIMEOUT,
        }
    }
}

#[derive(Clone, Debug)]
pub struct SubscribeRequest {
    pub url: String,
    pub events: Vec<String>,
    pub session_id: Option<String>,
    pub block_id: Option<String>,
    pub secret: Option<String>,
    pub ttl_secs: u64,
    pub once: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WebhookSummary {
    pub id: String,
    pub url: String,
    pub host: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub block_id: Option<String>,
    pub events: Vec<String>,
    pub once: bool,
    pub expires_at_epoch_sec: u64,
    pub deliveries: u64,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SubscribeResponse {
    pub subscription: WebhookSummary,
    /// Returned once on creation so the receiver can verify `X-Rex-Signature-256`.
    pub signing_secret: String,
}

struct ActiveSubscription {
    id: String,
    principal_id: String,
    url: String,
    host: String,
    session_id: Option<String>,
    block_id: Option<String>,
    events: Vec<String>,
    once: bool,
    expires_at_epoch_sec: u64,
    deliveries: Arc<AtomicU64>,
    cancel: CancellationToken,
}

impl ActiveSubscription {
    fn summary(&self) -> WebhookSummary {
        WebhookSummary {
            id: self.id.clone(),
            url: self.url.clone(),
            host: self.host.clone(),
            session_id: self.session_id.clone(),
            block_id: self.block_id.clone(),
            events: self.events.clone(),
            once: self.once,
            expires_at_epoch_sec: self.expires_at_epoch_sec,
            deliveries: self.deliveries.load(Ordering::Relaxed),
        }
    }
}

/// Manages time-bounded, HMAC-signed, SSRF-hardened Rex event webhook leases for always-on agents.
#[derive(Clone)]
pub struct WebhookBroker {
    config: Arc<WebhookConfig>,
    http: reqwest::Client,
    subs: Arc<Mutex<HashMap<String, ActiveSubscription>>>,
}

impl Default for WebhookBroker {
    fn default() -> Self {
        Self::new(WebhookConfig::default())
    }
}

impl WebhookBroker {
    pub fn new(config: WebhookConfig) -> Self {
        let http = reqwest::Client::builder()
            .timeout(config.post_timeout)
            .redirect(reqwest::redirect::Policy::none())
            .user_agent(concat!("rex-mcp/", env!("CARGO_PKG_VERSION")))
            .build()
            .expect("reqwest client builds with static TLS config");
        Self {
            config: Arc::new(config),
            http,
            subs: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    /// Registers a new webhook lease and spawns its background Rex event watcher.
    pub async fn subscribe(
        &self,
        principal: Principal,
        policy: PolicyEngine,
        client: Arc<RexHostClient>,
        host: String,
        req: SubscribeRequest,
    ) -> Result<SubscribeResponse, String> {
        let parsed_url = validate_webhook_url(&req.url, &self.config.allowed_hosts)?;
        let host_str = parsed_url
            .host_str()
            .ok_or_else(|| "RexInvalidInput: webhook URL missing host".to_owned())?
            .to_owned();
        let host_explicitly_allowed = is_host_allowlisted(&host_str, &self.config.allowed_hosts);

        let ttl_secs = req.ttl_secs.clamp(
            MIN_WEBHOOK_TTL_SECS,
            self.config.max_ttl.as_secs().max(MIN_WEBHOOK_TTL_SECS),
        );
        let now_sec = epoch_secs();
        let expires_at_epoch_sec = now_sec.saturating_add(ttl_secs);

        let events = if req.events.is_empty() {
            vec![
                "child_exited".to_owned(),
                "program_status".to_owned(),
                "block_closed".to_owned(),
            ]
        } else {
            req.events
        };

        let signing_secret = match req.secret {
            Some(s) if s.len() >= 16 => s,
            Some(_) => {
                return Err(
                    "RexInvalidInput: webhook `secret` must be at least 16 characters".to_owned(),
                );
            }
            None => format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple()),
        };

        // Ensure control connection & session attachment before registering the lease.
        if let Some(ref sid) = req.session_id {
            client
                .control()
                .ensure_attached(sid)
                .await
                .map_err(|e| e.to_string())?;
        } else {
            let _ = client.connect().await.map_err(|e| e.to_string())?;
        }

        let sub_id = format!("wh_{}", Uuid::new_v4().simple());
        let cancel = CancellationToken::new();
        let deliveries = Arc::new(AtomicU64::new(0));

        let active = ActiveSubscription {
            id: sub_id.clone(),
            principal_id: principal.id.clone(),
            url: parsed_url.to_string(),
            host: host.clone(),
            session_id: req.session_id.clone(),
            block_id: req.block_id.clone(),
            events: events.clone(),
            once: req.once,
            expires_at_epoch_sec,
            deliveries: deliveries.clone(),
            cancel: cancel.clone(),
        };
        let summary = active.summary();

        {
            let mut map = self.subs.lock().await;
            prune_expired(&mut map, now_sec);
            let count = map
                .values()
                .filter(|s| s.principal_id == principal.id)
                .count();
            if count >= self.config.max_per_principal {
                return Err(format!(
                    "RexRefused: principal already holds {} active webhooks (limit {})",
                    count, self.config.max_per_principal
                ));
            }
            map.insert(sub_id.clone(), active);
        }

        let broker = self.clone();
        let mut rx = client.control().subscribe_events();
        let lease_duration = Duration::from_secs(ttl_secs);
        let filter_events = events;
        let filter_session = req.session_id;
        let filter_block = req.block_id;
        let once = req.once;
        let delivery_secret = signing_secret.clone();

        tokio::spawn(async move {
            let sleep = tokio::time::sleep(lease_duration);
            tokio::pin!(sleep);
            loop {
                tokio::select! {
                    _ = cancel.cancelled() => break,
                    _ = &mut sleep => break,
                    recv = rx.recv() => {
                        let ev = match recv {
                            Ok(ev) => ev,
                            Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                            Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                        };
                        let Some(matched_type) = match_event(
                            &ev,
                            &filter_events,
                            filter_session.as_deref(),
                            filter_block.as_deref(),
                        ) else {
                            continue;
                        };
                        if !principal_can_observe_event(&principal, &policy, &host, &ev) {
                            continue;
                        }

                        let delivery_id = Uuid::new_v4().to_string();
                        let body = json!({
                            "subscriptionId": sub_id,
                            "deliveryId": delivery_id,
                            "host": host,
                            "eventType": matched_type,
                            "seq": ev.seq,
                            "timestampEpochSec": epoch_secs(),
                            "event": ev.payload,
                        });
                        let raw_body = match serde_json::to_vec(&body) {
                            Ok(b) => b,
                            Err(_) => continue,
                        };

                        if deliver_webhook(
                            &broker.http,
                            &parsed_url,
                            host_explicitly_allowed,
                            &sub_id,
                            &delivery_id,
                            &matched_type,
                            &delivery_secret,
                            raw_body,
                        )
                        .await
                        {
                            deliveries.fetch_add(1, Ordering::Relaxed);
                            if once {
                                break;
                            }
                        }
                    }
                }
            }
            broker.subs.lock().await.remove(&sub_id);
        });

        Ok(SubscribeResponse {
            subscription: summary,
            signing_secret,
        })
    }

    /// Lists active webhook leases belonging only to `principal_id` (secrets are never returned).
    pub async fn list(&self, principal_id: &str) -> Vec<WebhookSummary> {
        let now = epoch_secs();
        let mut map = self.subs.lock().await;
        prune_expired(&mut map, now);
        let mut out: Vec<WebhookSummary> = map
            .values()
            .filter(|s| s.principal_id == principal_id)
            .map(ActiveSubscription::summary)
            .collect();
        out.sort_by(|a, b| a.id.cmp(&b.id));
        out
    }

    /// Cancels and removes a subscription if owned by `principal_id`.
    pub async fn unsubscribe(&self, principal_id: &str, id: &str) -> Result<bool, String> {
        let mut map = self.subs.lock().await;
        let Some(entry) = map.get(id) else {
            return Err(format!("RexNotFound: webhook `{id}` not found"));
        };
        if entry.principal_id != principal_id {
            return Err(format!("RexNotFound: webhook `{id}` not found"));
        }
        if let Some(removed) = map.remove(id) {
            removed.cancel.cancel();
            return Ok(true);
        }
        Ok(false)
    }

    /// Cancels every active webhook watcher cleanly on server shutdown.
    pub async fn shutdown_all(&self) {
        let mut map = self.subs.lock().await;
        for (_, sub) in map.drain() {
            sub.cancel.cancel();
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn deliver_webhook(
    http: &reqwest::Client,
    url: &Url,
    host_explicitly_allowed: bool,
    sub_id: &str,
    delivery_id: &str,
    event_type: &str,
    secret: &str,
    raw_body: Vec<u8>,
) -> bool {
    if !host_explicitly_allowed && !resolved_host_is_public(url).await {
        tracing::warn!(
            subscription = sub_id,
            url = %url,
            "blocked webhook delivery: resolved IP is non-public"
        );
        return false;
    }

    let signature = sign_webhook_body(secret, &raw_body);
    let res = http
        .post(url.clone())
        .header("Content-Type", "application/json")
        .header("X-Rex-Event", event_type)
        .header("X-Rex-Subscription-Id", sub_id)
        .header("X-Rex-Delivery-Id", delivery_id)
        .header("X-Rex-Signature-256", signature)
        .body(raw_body)
        .send()
        .await;

    match res {
        Ok(resp) if resp.status().is_success() => true,
        Ok(resp) => {
            tracing::warn!(
                subscription = sub_id,
                status = %resp.status(),
                "webhook receiver returned non-2xx status"
            );
            false
        }
        Err(err) => {
            tracing::warn!(subscription = sub_id, error = %err, "webhook POST failed");
            false
        }
    }
}

async fn resolved_host_is_public(url: &Url) -> bool {
    let Some(host) = url.host_str() else {
        return false;
    };
    let port = url.port_or_known_default().unwrap_or(443);
    let Ok(addrs) = tokio::net::lookup_host((host, port)).await else {
        return false;
    };
    let mut saw_any = false;
    for addr in addrs {
        saw_any = true;
        if is_blocked_ip(addr.ip()) {
            return false;
        }
    }
    saw_any
}

fn prune_expired(map: &mut HashMap<String, ActiveSubscription>, now_sec: u64) {
    map.retain(|_, sub| {
        if sub.expires_at_epoch_sec <= now_sec {
            sub.cancel.cancel();
            false
        } else {
            true
        }
    });
}

fn epoch_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Computes `sha256=<lowercase-hex>` HMAC-SHA256 over the raw JSON webhook payload.
pub fn sign_webhook_body(secret: &str, body: &[u8]) -> String {
    let mut mac = HmacSha256::new_from_slice(secret.as_bytes())
        .expect("HMAC-SHA256 accepts keys of any length");
    mac.update(body);
    format!("sha256={}", hex::encode(mac.finalize().into_bytes()))
}

/// Validates a webhook target URL against SSRF and scheme rules.
///
/// Requires `https://` and globally routable hosts by default; operators may explicitly opt in
/// specific hosts (such as local dev receivers or Tailscale hosts) via `allowed_hosts`.
pub fn validate_webhook_url(raw: &str, allowed_hosts: &[String]) -> Result<Url, String> {
    let url = Url::parse(raw)
        .map_err(|e| format!("RexInvalidInput: invalid webhook URL `{raw}`: {e}"))?;
    if !url.username().is_empty() || url.password().is_some() {
        return Err("RexInvalidInput: webhook URL must not contain credentials".to_owned());
    }
    let host = url
        .host_str()
        .ok_or_else(|| "RexInvalidInput: webhook URL missing host".to_owned())?;
    let allowlisted = is_host_allowlisted(host, allowed_hosts);

    match url.scheme() {
        "https" => {}
        "http" if allowlisted => {}
        "http" => {
            return Err(
                "RexRefused: webhook URL must use https:// (or be listed in --webhook-allow-hosts)"
                    .to_owned(),
            );
        }
        other => {
            return Err(format!(
                "RexInvalidInput: unsupported webhook scheme `{other}`"
            ));
        }
    }

    if !allowlisted {
        let lower = host.trim_end_matches('.').to_ascii_lowercase();
        if lower == "localhost" || lower.ends_with(".localhost") || lower.ends_with(".local") {
            return Err(format!(
                "RexRefused: webhook host `{host}` is local/private (allow explicitly with --webhook-allow-hosts)"
            ));
        }
        let unbracketed = lower.trim_start_matches('[').trim_end_matches(']');
        if let Ok(ip) = unbracketed.parse::<IpAddr>()
            && is_blocked_ip(ip)
        {
            return Err(format!(
                "RexRefused: webhook IP `{ip}` is non-public (allow explicitly with --webhook-allow-hosts)"
            ));
        }
    }

    Ok(url)
}

fn is_host_allowlisted(host: &str, allowed_hosts: &[String]) -> bool {
    let clean = host
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.');
    allowed_hosts.iter().any(|entry| {
        let e = entry
            .trim()
            .trim_start_matches('[')
            .trim_end_matches(']')
            .trim_end_matches('.');
        !e.is_empty() && e.eq_ignore_ascii_case(clean)
    })
}

/// Returns `true` if `ip` is loopback, private, link-local, CGNAT, multicast, unspecified, or reserved.
pub fn is_blocked_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_blocked_v4(v4),
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_blocked_v4(mapped);
            }
            is_blocked_v6(v6)
        }
    }
}

fn is_blocked_v4(v4: Ipv4Addr) -> bool {
    let o = v4.octets();
    let is_cgnat = o[0] == 100 && (64..=127).contains(&o[1]);
    let is_benchmark = o[0] == 198 && (o[1] == 18 || o[1] == 19);
    v4.is_loopback()
        || v4.is_private()
        || v4.is_link_local()
        || v4.is_unspecified()
        || v4.is_broadcast()
        || v4.is_multicast()
        || v4.is_documentation()
        || is_cgnat
        || is_benchmark
        || o[0] == 0
        || o[0] >= 240
}

fn is_blocked_v6(v6: Ipv6Addr) -> bool {
    let seg0 = v6.segments()[0];
    let is_ula = (seg0 & 0xfe00) == 0xfc00;
    let is_link_local = (seg0 & 0xffc0) == 0xfe80;
    v6.is_loopback() || v6.is_unspecified() || v6.is_multicast() || is_ula || is_link_local
}

fn match_event(
    ev: &RexEventMessage,
    allowed_events: &[String],
    filter_session: Option<&str>,
    filter_block: Option<&str>,
) -> Option<String> {
    let p = &ev.payload;
    let candidates = [
        p.pointer("/payload/name").and_then(Value::as_str),
        p.pointer("/payload/type").and_then(Value::as_str),
        p.get("type").and_then(Value::as_str),
    ];

    let matched_type = if allowed_events.iter().any(|e| e == "*") {
        candidates
            .into_iter()
            .flatten()
            .next()
            .unwrap_or("event")
            .to_owned()
    } else {
        let mut found = None;
        for cand in candidates.into_iter().flatten() {
            if allowed_events.iter().any(|e| e == cand) {
                found = Some(cand.to_owned());
                break;
            }
        }
        found?
    };

    if let Some(want_sid) = filter_session
        && extract_event_session_id(p) != Some(want_sid)
    {
        return None;
    }
    if let Some(want_bid) = filter_block {
        let bid = p
            .get("block_id")
            .or_else(|| p.pointer("/payload/block_id"))
            .and_then(Value::as_str);
        if bid != Some(want_bid) {
            return None;
        }
    }

    Some(matched_type)
}

fn extract_event_session_id(p: &Value) -> Option<&str> {
    p.get("session_id")
        .or_else(|| p.pointer("/payload/session_id"))
        .or_else(|| p.pointer("/payload/session/session_id"))
        .and_then(Value::as_str)
}

fn principal_can_observe_event(
    principal: &Principal,
    policy: &PolicyEngine,
    host: &str,
    ev: &RexEventMessage,
) -> bool {
    if !principal.policy.hosts.allows(host) {
        return false;
    }
    match &principal.policy.sessions {
        SessionRule::All => true,
        SessionRule::AllowPrefixes { prefixes } => {
            let label = ev
                .payload
                .pointer("/payload/session/label")
                .or_else(|| ev.payload.pointer("/payload/label"))
                .and_then(Value::as_str);
            label.is_some_and(|l| prefixes.iter().any(|p| l.starts_with(p)))
        }
        SessionRule::OwnedOnly | SessionRule::OwnedWithPrefixes { .. } => {
            if principal.policy.allow_read_unowned {
                return true;
            }
            let Some(sid) = extract_event_session_id(&ev.payload) else {
                return false;
            };
            policy.ownership().owns_session(&principal.id, host, sid)
        }
    }
}

#[cfg(test)]
mod tests {
    use rex_policy::{AuditLogger, GrantPolicy, OwnershipRegistry, Preset};

    use super::*;

    #[test]
    fn ssrf_rejects_http_loopback_private_and_metadata_urls() {
        let none: Vec<String> = Vec::new();
        for bad in [
            "http://hooks.example.com/rex",
            "https://localhost/hook",
            "https://foo.localhost/hook",
            "https://127.0.0.1/hook",
            "https://169.254.169.254/latest/meta-data",
            "https://10.0.0.5/hook",
            "https://192.168.1.2/hook",
            "https://100.64.0.1/hook",
            "https://[::1]/hook",
            "https://[::ffff:127.0.0.1]/hook",
            "https://user:pass@hooks.example.com/rex",
        ] {
            assert!(
                validate_webhook_url(bad, &none).is_err(),
                "expected {bad} to be rejected"
            );
        }

        assert!(validate_webhook_url("https://hooks.example.com/rex", &none).is_ok());

        let allowed = vec!["127.0.0.1".to_owned(), "bot.tailnet.ts.net".to_owned()];
        assert!(validate_webhook_url("http://127.0.0.1:8787/hook", &allowed).is_ok());
        assert!(validate_webhook_url("https://bot.tailnet.ts.net/hook", &allowed).is_ok());
    }

    #[test]
    fn hmac_signature_is_deterministic_sha256_hex() {
        let sig = sign_webhook_body(
            "super-secret-signing-key",
            br#"{"eventType":"child_exited"}"#,
        );
        assert!(sig.starts_with("sha256="));
        assert_eq!(sig.len(), "sha256=".len() + 64);
        assert_eq!(
            sig,
            sign_webhook_body(
                "super-secret-signing-key",
                br#"{"eventType":"child_exited"}"#
            )
        );
        assert_ne!(
            sig,
            sign_webhook_body(
                "different-secret-signing-key",
                br#"{"eventType":"child_exited"}"#
            )
        );
    }

    #[test]
    fn owned_only_event_filter_blocks_unowned_sessions() {
        let ownership = OwnershipRegistry::new();
        ownership.record_session("oauth:grok", "local", "session:owned-1");
        let policy = PolicyEngine::new(ownership, AuditLogger::noop());

        let mut grant = GrantPolicy::from_preset(Preset::Sandboxed);
        grant.allow_read_unowned = false;
        let grok = Principal {
            id: "oauth:grok".into(),
            label: "grok".into(),
            policy: grant,
        };

        let owned_ev = RexEventMessage {
            seq: 1,
            payload: json!({
                "type": "block_event",
                "payload": {
                    "session_id": "session:owned-1",
                    "block_id": "block:1",
                    "name": "child_exited",
                    "payload": { "exit_code": 0 }
                }
            }),
        };
        let foreign_ev = RexEventMessage {
            seq: 2,
            payload: json!({
                "type": "block_event",
                "payload": {
                    "session_id": "session:other-9",
                    "block_id": "block:9",
                    "name": "child_exited",
                    "payload": { "exit_code": 0 }
                }
            }),
        };

        assert!(principal_can_observe_event(
            &grok, &policy, "local", &owned_ev
        ));
        assert!(!principal_can_observe_event(
            &grok,
            &policy,
            "local",
            &foreign_ev
        ));
    }

    #[tokio::test]
    async fn webhook_list_and_unsubscribe_isolate_principals() {
        let broker = WebhookBroker::default();
        let now = epoch_secs();
        {
            let mut map = broker.subs.lock().await;
            map.insert(
                "wh_a".to_owned(),
                ActiveSubscription {
                    id: "wh_a".to_owned(),
                    principal_id: "oauth:grok".to_owned(),
                    url: "https://grok.example/hook".to_owned(),
                    host: "local".to_owned(),
                    session_id: None,
                    block_id: None,
                    events: vec!["child_exited".to_owned()],
                    once: false,
                    expires_at_epoch_sec: now + 300,
                    deliveries: Arc::new(AtomicU64::new(0)),
                    cancel: CancellationToken::new(),
                },
            );
            map.insert(
                "wh_b".to_owned(),
                ActiveSubscription {
                    id: "wh_b".to_owned(),
                    principal_id: "oauth:dots".to_owned(),
                    url: "https://dots.example/hook".to_owned(),
                    host: "local".to_owned(),
                    session_id: None,
                    block_id: None,
                    events: vec!["child_exited".to_owned()],
                    once: false,
                    expires_at_epoch_sec: now + 300,
                    deliveries: Arc::new(AtomicU64::new(0)),
                    cancel: CancellationToken::new(),
                },
            );
        }

        let grok_list = broker.list("oauth:grok").await;
        assert_eq!(grok_list.len(), 1);
        assert_eq!(grok_list[0].id, "wh_a");

        // Dots cannot unsubscribe Grok's webhook.
        assert!(broker.unsubscribe("oauth:dots", "wh_a").await.is_err());
        assert!(broker.unsubscribe("oauth:grok", "wh_a").await.unwrap());
        assert!(broker.list("oauth:grok").await.is_empty());
    }
}
