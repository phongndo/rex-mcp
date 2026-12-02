use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rex_auth::VerifiedCredential;
use rex_client::{RexControl, RexEventMessage, RexEventView, RexHostClient};
use rex_policy::{PolicyEngine, Principal, SessionRule};
use serde::{Deserialize, Serialize};
use serde_json::value::RawValue;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, broadcast, mpsc, watch};
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;
use url::Url;
use uuid::Uuid;

use crate::webhook_delivery::{build_webhook_client, deliver_webhook};
pub use crate::webhook_delivery::{is_blocked_ip, sign_webhook_body, validate_webhook_url};

pub const DEFAULT_WEBHOOK_TTL_SECS: u64 = 900;
pub const MIN_WEBHOOK_TTL_SECS: u64 = 30;
pub const MAX_WEBHOOK_TTL_SECS: u64 = 3600;
pub const DEFAULT_MAX_WEBHOOKS_PER_PRINCIPAL: usize = 16;
pub const DEFAULT_WEBHOOK_POST_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_LEASES: usize = 256;
const QUEUE_DEPTH: usize = 8;
const MAX_CONCURRENT_POSTS: usize = 16;
const QUEUE_BYTES: usize = 16 * 1024 * 1024;
const MAX_FILTERS: usize = 128;

#[derive(Clone, Debug)]
pub struct WebhookConfig {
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

#[derive(Clone, Debug, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct SubscribeRequest {
    /// HTTPS webhook URL (non-public hosts blocked unless allowlisted by server admin).
    pub url: String,
    /// Event names to forward (default ["child_exited", "program_status_changed", "program_status_removed", "block_closed"], or ["*"]).
    #[serde(default)]
    pub events: Vec<String>,
    /// Optional session filter.
    #[serde(alias = "session_id")]
    pub session_id: Option<String>,
    /// Optional block filter.
    #[serde(alias = "block_id")]
    pub block_id: Option<String>,
    /// Optional HMAC-SHA256 signing secret (auto-generated if omitted).
    #[schemars(length(min = 16))]
    pub secret: Option<String>,
    /// Lease duration in seconds (default 900, max 3600).
    #[serde(rename = "ttlSec", alias = "ttl_sec", default = "default_ttl")]
    #[schemars(range(min = 30, max = 3600))]
    pub ttl_secs: u64,
    /// Auto-unsubscribe after the first successful delivery (default false).
    #[serde(default)]
    pub once: bool,
}

fn default_ttl() -> u64 {
    DEFAULT_WEBHOOK_TTL_SECS
}

#[derive(Clone, Debug, Serialize, Deserialize, schemars::JsonSchema)]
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
    /// Matching events dropped because a delivery queue or its shared byte budget was full.
    #[serde(default)]
    pub dropped: u64,
    /// Times the feed had to resynchronize after a disconnect or receiver overrun.
    #[serde(default)]
    pub interruptions: u64,
    #[serde(default)]
    pub failed_deliveries: u64,
}

#[derive(Clone, Debug, Serialize, schemars::JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct SubscribeResponse {
    pub subscription: WebhookSummary,
    pub signing_secret: String,
}

/// Where a lease is in its life. Cancellation and the worker's end are signals to other tasks,
/// in `Lease::cancel` and `Lease::finished`; the lease leaves the registry when its worker ends.
enum LeaseState {
    /// Subscribed, waiting for the host's event feed and the policy checks. Receives nothing.
    Registering(mpsc::Sender<QueuedEvent>),
    /// Receives matching events into its queue.
    Active(mpsc::Sender<QueuedEvent>),
    /// Its session was destroyed after the final event was queued: the queue is closed, and the
    /// worker drains it and ends.
    Draining,
}

struct Lease {
    state: LeaseState,
    bytes: Arc<Semaphore>,
    principal: Principal,
    policy: PolicyEngine,
    summary: WebhookSummary,
    cancel: CancellationToken,
    finished: watch::Receiver<bool>,
}

impl Lease {
    /// The queue of a lease that receives events.
    fn queue(&self) -> Option<&mpsc::Sender<QueuedEvent>> {
        match &self.state {
            LeaseState::Active(tx) => Some(tx),
            LeaseState::Registering(_) | LeaseState::Draining => None,
        }
    }

    /// Registration finished: the lease is listed and managed, even while it drains.
    fn registered(&self) -> bool {
        !matches!(self.state, LeaseState::Registering(_))
    }

    /// Registration succeeded: start receiving events. Only a lease still registering, and not
    /// cancelled meanwhile (its worker removes it from the registry later, not at once), can.
    fn activate(&mut self) -> Result<(), &'static str> {
        match &self.state {
            LeaseState::Registering(tx) if !self.cancel.is_cancelled() => {
                self.state = LeaseState::Active(tx.clone());
                Ok(())
            }
            _ => Err("RexRefused: webhook registration expired or cancelled"),
        }
    }

    /// Its session is gone: destroyed after the final matching event was queued, or missing
    /// from a new connection's snapshot. An active lease drains its queue and ends, so what was
    /// queued is still delivered; one already draining carries on; one still registering fails,
    /// and is never listed.
    fn end_session(&mut self) {
        match self.state {
            LeaseState::Registering(_) => self.cancel.cancel(),
            LeaseState::Active(_) => self.state = LeaseState::Draining,
            LeaseState::Draining => {}
        }
    }

    fn accepts(&self, ev: &RexEventView<'_>, labels: &HashMap<String, String>) -> Option<&str> {
        let s = &self.summary;
        if self.queue().is_none()
            || s.session_id
                .as_deref()
                .is_some_and(|sid| ev.session_id != Some(sid))
            || s.block_id
                .as_deref()
                .is_some_and(|bid| ev.block_id != Some(bid))
            || !self.can_observe(&self.principal, ev.session_id, labels)
            // Copied text and resume commands can hold secrets: only a grant that may read
            // files receives them.
            || ((crate::dispatch::COPIED_TEXT_EVENTS.contains(&ev.name)
                || crate::dispatch::RESUME_COMMAND_EVENTS.contains(&ev.name))
                && !self.principal.policy.has_scope(rex_policy::Scope::RexFiles))
        {
            return None;
        }
        s.events
            .iter()
            .find(|want| {
                want.as_str() == "*"
                    || [ev.name, ev.event_type, ev.envelope_type].contains(&want.as_str())
                    || (want.as_str() == "program_status"
                        && matches!(ev.name, "program_status_changed" | "program_status_removed"))
            })
            .map(String::as_str)
    }

    fn manageable(
        &self,
        id: &str,
        caller: Option<&Principal>,
        host: Option<&str>,
        labels: &HashMap<String, String>,
    ) -> bool {
        let caller = caller.unwrap_or(&self.principal);
        if self.principal.id != id
            || !caller.policy.hosts.allows(&self.summary.host)
            || host.is_some_and(|h| h != self.summary.host)
        {
            return false;
        }
        match self.summary.session_id.as_deref() {
            Some(sid) if labels.contains_key(sid) => self.can_observe(caller, Some(sid), labels),
            Some(_) if caller.policy == self.principal.policy => true,
            Some(_) => false,
            None => {
                caller.policy.sessions == SessionRule::All
                    || (caller.policy.sessions == self.principal.policy.sessions
                        && (caller.policy.allow_read_unowned
                            || !self.principal.policy.allow_read_unowned))
            }
        }
    }

    fn can_observe(
        &self,
        principal: &Principal,
        session: Option<&str>,
        labels: &HashMap<String, String>,
    ) -> bool {
        let rule = &principal.policy.sessions;
        let matches_label = rule.prefixes().is_none_or(|prefixes| {
            session
                .and_then(|sid| labels.get(sid))
                .is_some_and(|label| prefixes.iter().any(|prefix| label.starts_with(prefix)))
        });
        matches_label
            && (!rule.requires_ownership()
                || principal.policy.allow_read_unowned
                || session.is_some_and(|sid| {
                    self.policy
                        .ownership()
                        .owns_session(&principal.id, &self.summary.host, sid)
                }))
    }
}

struct EventBody {
    raw: Box<RawValue>,
    session_id: Option<String>,
    session_destroyed: bool,
    _budget: OwnedSemaphorePermit,
}

struct QueuedEvent {
    seq: u64,
    _principal_bytes: OwnedSemaphorePermit,
    event_type: String,
    body: Arc<EventBody>,
}

#[derive(Clone)]
enum FeedStatus {
    Connecting,
    Ready,
    Failed(String),
}

struct Feed {
    cancel: CancellationToken,
    ready: watch::Sender<FeedStatus>,
    labels: HashMap<String, String>,
    leases: HashMap<String, Lease>,
}

impl Feed {
    /// Takes a new connection's session snapshot. A registered lease whose session is missing
    /// from it ends as if the session was destroyed. Registering leases check the snapshot
    /// themselves before they activate.
    fn resync(&mut self, labels: HashMap<String, String>) {
        for lease in self.leases.values_mut().filter(|lease| {
            lease.registered()
                && lease
                    .summary
                    .session_id
                    .as_ref()
                    .is_some_and(|id| !labels.contains_key(id))
        }) {
            lease.end_session();
        }
        self.labels = labels;
    }
}

#[derive(Default)]
struct Registry {
    feeds: HashMap<String, Feed>,
    total: usize,
}

#[derive(Clone)]
pub struct WebhookBroker {
    config: Arc<WebhookConfig>,
    http: reqwest::Client,
    registry: Arc<Mutex<Registry>>,
    queue_budget: Arc<Semaphore>,
    send_budget: Arc<Semaphore>,
    posts: Arc<Semaphore>,
    principal_posts: crate::PrincipalLimits,
    principal_bytes: crate::PrincipalLimits,
    shutdown: CancellationToken,
}

impl Default for WebhookBroker {
    fn default() -> Self {
        Self::new(WebhookConfig::default())
    }
}

impl WebhookBroker {
    pub fn new(config: WebhookConfig) -> Self {
        Self {
            http: build_webhook_client(&config),
            config: Arc::new(config),
            registry: Arc::new(Mutex::new(Registry::default())),
            queue_budget: Arc::new(Semaphore::new(QUEUE_BYTES)),
            send_budget: Arc::new(Semaphore::new(QUEUE_BYTES)),
            principal_posts: Default::default(),
            principal_bytes: Default::default(),
            posts: Arc::new(Semaphore::new(MAX_CONCURRENT_POSTS)),
            shutdown: CancellationToken::new(),
        }
    }

    pub async fn subscribe(
        &self,
        principal: Principal,
        policy: PolicyEngine,
        client: Arc<RexHostClient>,
        host: String,
        req: SubscribeRequest,
    ) -> Result<SubscribeResponse, String> {
        self.subscribe_with_credential(principal, policy, client, host, req, None)
            .await
    }

    pub(crate) async fn subscribe_with_credential(
        &self,
        principal: Principal,
        policy: PolicyEngine,
        client: Arc<RexHostClient>,
        host: String,
        req: SubscribeRequest,
        credential: Option<VerifiedCredential>,
    ) -> Result<SubscribeResponse, String> {
        if req.url.len() > 8192
            || req
                .session_id
                .iter()
                .chain(&req.block_id)
                .any(|id| id.is_empty() || id.len() > 256)
        {
            return Err("RexInvalidInput: invalid webhook URL or target length".into());
        }
        let principal = credential
            .as_ref()
            .map(|c| c.principal.clone())
            .unwrap_or(principal);
        let url = validate_webhook_url(&req.url, &self.config.allowed_hosts)?;
        if !principal.policy.hosts.allows(&host) {
            return Err("PolicyDenied: host denied".into());
        }
        let events = if req.events.is_empty() {
            [
                "child_exited",
                "program_status_changed",
                "program_status_removed",
                "block_closed",
            ]
            .map(String::from)
            .to_vec()
        } else {
            req.events
        };
        if events.len() > MAX_FILTERS || events.iter().any(|e| e.is_empty() || e.len() > 256) {
            return Err("RexInvalidInput: invalid webhook event filters".into());
        }
        let secret = match req.secret {
            Some(s) if (16..=4096).contains(&s.len()) => s,
            Some(_) => {
                return Err("RexInvalidInput: webhook secret must contain 16 to 4096 bytes".into());
            }
            None => format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple()),
        };
        let ttl = req
            .ttl_secs
            .clamp(MIN_WEBHOOK_TTL_SECS, MAX_WEBHOOK_TTL_SECS)
            .min(self.config.max_ttl.as_secs());
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default();
        let mut expiry = now + Duration::from_secs(ttl);
        if let Some(exp) = credential.as_ref().and_then(|c| c.expires_at_unix) {
            expiry = expiry.min(Duration::from_secs(exp.max(0) as u64));
        }
        if expiry <= now {
            return Err("PolicyDenied: credential expired".into());
        }
        let deadline = Instant::now() + (expiry - now);
        let id = format!("wh_{}", Uuid::new_v4().simple());
        let summary = WebhookSummary {
            id: id.clone(),
            url: url.to_string(),
            host: host.clone(),
            session_id: req.session_id,
            block_id: req.block_id,
            events,
            once: req.once,
            expires_at_epoch_sec: expiry.as_secs(),
            deliveries: 0,
            dropped: 0,
            interruptions: 0,
            failed_deliveries: 0,
        };
        let post_slots = self.principal_posts.slots(&principal.id, 4);
        let cancel = self.shutdown.child_token();
        let registering = cancel.clone().drop_guard();
        let (tx, rx) = mpsc::channel(QUEUE_DEPTH);
        let (finished_tx, finished) = watch::channel(false);
        let mut ready = {
            let mut reg = self.registry.lock().unwrap();
            if self.shutdown.is_cancelled() {
                return Err("RexRefused: server is stopping".into());
            }
            if reg.total >= MAX_LEASES
                || reg
                    .feeds
                    .values()
                    .flat_map(|f| f.leases.values())
                    .filter(|s| s.principal.id == principal.id)
                    .count()
                    >= self.config.max_per_principal
            {
                return Err("RexRefused: active webhook limit reached".into());
            }
            reg.total += 1;
            let feed = reg.feeds.entry(host.clone()).or_insert_with(|| {
                let feed_cancel = self.shutdown.child_token();
                let (ready, _) = watch::channel(FeedStatus::Connecting);
                let broker = self.clone();
                let host = host.clone();
                let stopped = feed_cancel.clone();
                tokio::spawn(async move {
                    broker.watch_host(host, client, stopped).await;
                });
                Feed {
                    cancel: feed_cancel,
                    ready,
                    labels: HashMap::new(),
                    leases: HashMap::new(),
                }
            });
            feed.leases.insert(
                id.clone(),
                Lease {
                    bytes: self.principal_bytes.slots(&principal.id, QUEUE_BYTES / 2),
                    state: LeaseState::Registering(tx),
                    principal,
                    policy,
                    summary: summary.clone(),
                    cancel: cancel.clone(),
                    finished,
                },
            );
            feed.ready.subscribe()
        };
        let broker = self.clone();
        let worker_id = id.clone();
        let worker_host = host.clone();
        let worker_cancel = cancel.clone();
        let worker_secret = secret.clone();
        let active_credential = credential.clone();
        tokio::spawn(async move {
            tokio::select! {
                biased;
                _ = worker_cancel.cancelled() => (),
                _ = tokio::time::sleep_until(deadline) => (),
                _ = async {
                    let Some(c) = credential.as_ref() else { return std::future::pending().await; };
                    loop {
                        tokio::time::sleep(Duration::from_secs(30)).await;
                        if !c.is_active().await { return; }
                    }
                } => (),
                _ = broker.deliver_events(&worker_host, &worker_id, &url, worker_secret, credential.as_ref(), req.once, post_slots, rx) => (),
            }
            broker.remove(&worker_host, &worker_id);
            finished_tx.send_replace(true);
            worker_cancel.cancel();
        });
        loop {
            let status = ready.borrow_and_update().clone();
            match status {
                FeedStatus::Ready => break,
                FeedStatus::Failed(e) => return Err(e),
                FeedStatus::Connecting => {}
            }
            tokio::select! {
                biased;
                _ = cancel.cancelled() => return Err("RexRefused: webhook registration expired or cancelled".into()),
                res = ready.changed() => if res.is_err() { return Err("RexConnectionLost: event feed closed".into()) },
            }
        }
        if let Some(credential) = &active_credential
            && !credential.is_active().await
        {
            return Err("PolicyDenied: credential is no longer active".into());
        }
        {
            let mut reg = self.registry.lock().unwrap();
            let feed = reg
                .feeds
                .get_mut(&host)
                .ok_or("RexConnectionLost: event feed closed")?;
            let lease = feed.leases.get_mut(&id).ok_or("RexRefused: lease ended")?;
            if let Some(sid) = summary.session_id.as_deref()
                && (!feed.labels.contains_key(sid)
                    || !lease.can_observe(&lease.principal, Some(sid), &feed.labels))
            {
                return Err("PolicyDenied: session unavailable".into());
            }
            if !matches!(*feed.ready.borrow(), FeedStatus::Ready) {
                return Err(
                    "RexConnectionLost: event feed disconnected during registration".into(),
                );
            }
            lease.activate()?;
        }
        registering.disarm();
        Ok(SubscribeResponse {
            subscription: summary,
            signing_secret: secret,
        })
    }

    async fn watch_host(
        &self,
        host: String,
        client: Arc<RexHostClient>,
        cancel: CancellationToken,
    ) {
        let mut established = false;
        let mut backoff = Duration::from_millis(100);
        loop {
            // Each connection has its own sequence, receiver and authoritative session snapshot.
            let control = RexControl::for_event_feed(client.control().config().clone());
            let mut events = control.subscribe_events();
            let result = tokio::select! {
                biased;
                _ = cancel.cancelled() => return,
                res = control.attach_event_feed() => res,
            };
            match result {
                Ok((snapshot_seq, labels)) => {
                    {
                        let mut reg = self.registry.lock().unwrap();
                        if cancel.is_cancelled() {
                            return;
                        }
                        let Some(feed) = reg.feeds.get_mut(&host) else {
                            return;
                        };
                        feed.resync(labels);
                        feed.ready.send_replace(FeedStatus::Ready);
                    }
                    established = true;
                    backoff = Duration::from_millis(100);
                    let disconnected = control.disconnected();
                    tokio::pin!(disconnected);
                    loop {
                        tokio::select! {
                            biased;
                            _ = cancel.cancelled() => return,
                            result = events.recv() => match result {
                                Ok(ev) if ev.seq > snapshot_seq => self.route(&host, &cancel, ev),
                                Ok(_) => (),
                                Err(broadcast::error::RecvError::Closed | broadcast::error::RecvError::Lagged(_)) => break,
                            },
                            _ = &mut disconnected => break,
                        }
                    }
                    let mut reg = self.registry.lock().unwrap();
                    if cancel.is_cancelled() {
                        return;
                    }
                    if let Some(feed) = reg.feeds.get_mut(&host) {
                        feed.labels.clear();
                        feed.ready.send_replace(FeedStatus::Connecting);
                        for lease in feed.leases.values_mut() {
                            lease.summary.interruptions += 1;
                        }
                    }
                }
                Err(err) if !established => {
                    let mut reg = self.registry.lock().unwrap();
                    if !cancel.is_cancelled()
                        && let Some(feed) = reg.feeds.remove(&host)
                    {
                        reg.total -= feed.leases.len();
                        feed.ready.send_replace(FeedStatus::Failed(err.to_string()));
                    }
                    return;
                }
                Err(_) => {}
            }
            tokio::select! { _ = cancel.cancelled() => return, _ = tokio::time::sleep(backoff) => () }
            backoff = (backoff * 2).min(Duration::from_secs(5));
        }
    }

    fn route(&self, host: &str, feed_cancel: &CancellationToken, event: RexEventMessage) {
        let Some(ev) = event.view() else {
            return;
        };
        let targets = {
            let mut reg = self.registry.lock().unwrap();
            if feed_cancel.is_cancelled() {
                return;
            }
            let Some(feed) = reg.feeds.get_mut(host) else {
                return;
            };
            if let Some(sid) = ev.session_id {
                let label = match ev.event_type {
                    "session_created" => ev.fields.pointer("/session/label"),
                    "session_label_changed" => ev.fields.get("label"),
                    _ => None,
                };
                if let Some(label) = label {
                    feed.labels.insert(
                        sid.to_owned(),
                        label.as_str().unwrap_or_default().to_owned(),
                    );
                }
            }
            let targets: Vec<_> = feed
                .leases
                .values_mut()
                .filter_map(|lease| {
                    let matched = lease.accepts(&ev, &feed.labels)?;
                    if lease.queue()?.capacity() == 0 {
                        lease.summary.dropped += 1;
                        return None;
                    }
                    let name = if matches!(matched, "*" | "program_status") {
                        ev.name
                    } else {
                        matched
                    };
                    Some((lease.summary.id.clone(), name.to_owned()))
                })
                .collect();
            if ev.event_type == "session_destroyed"
                && let Some(sid) = ev.session_id
            {
                feed.labels.remove(sid);
            }
            targets
        };
        let destroyed = (ev.event_type == "session_destroyed")
            .then_some(ev.session_id)
            .flatten();
        if targets.is_empty() && destroyed.is_none() {
            return;
        }
        // Serialize once for all matching leases, outside the registry lock.
        let shared = serde_json::value::to_raw_value(&event.payload)
            .ok()
            .and_then(|raw| {
                let len = u32::try_from(raw.get().len()).ok()?;
                let budget = self.queue_budget.clone().try_acquire_many_owned(len).ok()?;
                Some(Arc::new(EventBody {
                    raw,
                    session_id: ev.session_id.map(str::to_owned),
                    session_destroyed: ev.event_type == "session_destroyed",
                    _budget: budget,
                }))
            });
        let mut reg = self.registry.lock().unwrap();
        let Some(feed) = reg.feeds.get_mut(host) else {
            return;
        };
        for (id, event_type) in targets {
            let Some(lease) = feed.leases.get_mut(&id) else {
                continue;
            };
            if let Some(body) = &shared
                && let Ok(principal_bytes) = lease
                    .bytes
                    .clone()
                    .try_acquire_many_owned(body.raw.get().len() as u32)
                && let Some(tx) = lease.queue()
                && tx
                    .try_send(QueuedEvent {
                        seq: event.seq,
                        event_type,
                        body: body.clone(),
                        _principal_bytes: principal_bytes,
                    })
                    .is_ok()
            {
                continue;
            }
            lease.summary.dropped += 1;
        }
        if let Some(sid) = destroyed {
            for lease in feed
                .leases
                .values_mut()
                .filter(|l| l.summary.session_id.as_deref() == Some(sid))
            {
                lease.end_session();
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn deliver_events(
        &self,
        host: &str,
        id: &str,
        url: &Url,
        secret: String,
        credential: Option<&VerifiedCredential>,
        once: bool,
        principal_posts: Arc<Semaphore>,
        mut events: mpsc::Receiver<QueuedEvent>,
    ) {
        #[derive(Serialize)]
        #[serde(rename_all = "camelCase")]
        struct Delivery<'a> {
            subscription_id: &'a str,
            delivery_id: &'a str,
            host: &'a str,
            event_type: &'a str,
            seq: u64,
            timestamp_epoch_sec: u64,
            event: &'a RawValue,
        }
        while let Some(ev) = events.recv().await {
            // A fanout shares its queued body. Account separately for each in-flight HTTP copy.
            let _principal_slot = principal_posts
                .acquire()
                .await
                .expect("principal slots open");
            if let Some(c) = &credential
                && !c.is_active().await
            {
                return;
            }
            // A queued event can outlive a rename or connection loss. Recheck current
            // permissions before sending. A destruction event was authorized using
            // the final label immediately before the session left the snapshot.
            let observable = || {
                let reg = self.registry.lock().unwrap();
                reg.feeds.get(host).is_some_and(|feed| {
                    feed.leases.get(id).is_some_and(|lease| {
                        ev.body.session_destroyed
                            || (lease.can_observe(
                                &lease.principal,
                                ev.body.session_id.as_deref(),
                                &feed.labels,
                            ) && (lease.principal.policy.sessions.prefixes().is_none()
                                || matches!(*feed.ready.borrow(), FeedStatus::Ready)))
                    })
                })
            };
            if !observable() {
                continue;
            }
            let size = ev.body.raw.get().len() as u32;
            let (bytes_slot, post_slot) = (
                self.send_budget.try_acquire_many(size),
                self.posts.try_acquire(),
            );
            let (_sent_bytes, _slot) = match (bytes_slot, post_slot) {
                (Ok(bytes), Ok(post)) => (bytes, post),
                (bytes, post) => {
                    drop((bytes, post));
                    let bytes = self
                        .send_budget
                        .acquire_many(size)
                        .await
                        .expect("send budget open");
                    let post = self.posts.acquire().await.expect("post slots open");
                    if let Some(c) = credential
                        && !c.is_active().await
                    {
                        return;
                    }
                    if !observable() {
                        continue;
                    }
                    (bytes, post)
                }
            };
            let delivery_id = Uuid::new_v4().to_string();
            let body = Delivery {
                subscription_id: id,
                delivery_id: &delivery_id,
                host,
                event_type: &ev.event_type,
                seq: ev.seq,
                timestamp_epoch_sec: SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_secs(),
                event: &ev.body.raw,
            };
            let Ok(bytes) = serde_json::to_vec(&body) else {
                continue;
            };
            let event_type = ev.event_type;
            drop(ev.body);
            let ok = deliver_webhook(
                &self.http,
                url,
                id,
                &delivery_id,
                &event_type,
                &secret,
                bytes,
            )
            .await;
            let mut reg = self.registry.lock().unwrap();
            let Some(lease) = reg.feeds.get_mut(host).and_then(|f| f.leases.get_mut(id)) else {
                return;
            };
            if ok {
                lease.summary.deliveries += 1;
            } else {
                lease.summary.failed_deliveries += 1;
            }
            if ok && once {
                return;
            }
        }
    }

    fn remove(&self, host: &str, id: &str) {
        let mut reg = self.registry.lock().unwrap();
        if let Some(feed) = reg.feeds.get_mut(host)
            && feed.leases.remove(id).is_some()
        {
            if feed.leases.is_empty() {
                feed.cancel.cancel();
                reg.feeds.remove(host);
            }
            reg.total -= 1;
        }
    }

    pub async fn list(&self, principal_id: &str) -> Vec<WebhookSummary> {
        self.list_matching(principal_id, None, None)
    }

    pub(crate) async fn list_for(
        &self,
        caller: &Principal,
        host: Option<&str>,
    ) -> Vec<WebhookSummary> {
        self.list_matching(&caller.id, Some(caller), host)
    }

    fn list_matching(
        &self,
        id: &str,
        caller: Option<&Principal>,
        host: Option<&str>,
    ) -> Vec<WebhookSummary> {
        let reg = self.registry.lock().unwrap();
        let mut out: Vec<_> = reg
            .feeds
            .values()
            .flat_map(|feed| {
                feed.leases
                    .values()
                    .filter(|lease| {
                        lease.registered()
                            && !lease.cancel.is_cancelled()
                            && lease.manageable(id, caller, host, &feed.labels)
                    })
                    .map(|lease| lease.summary.clone())
            })
            .collect();
        drop(reg);
        out.sort_unstable_by(|a, b| a.id.cmp(&b.id));
        out
    }

    pub async fn unsubscribe(&self, principal_id: &str, id: &str) -> Result<bool, String> {
        self.unsubscribe_matching(principal_id, None, None, id)
            .await
    }

    pub(crate) async fn unsubscribe_for(
        &self,
        caller: &Principal,
        host: Option<&str>,
        id: &str,
    ) -> Result<bool, String> {
        self.unsubscribe_matching(&caller.id, Some(caller), host, id)
            .await
    }

    async fn unsubscribe_matching(
        &self,
        principal_id: &str,
        caller: Option<&Principal>,
        host: Option<&str>,
        id: &str,
    ) -> Result<bool, String> {
        let mut finished = {
            let reg = self.registry.lock().unwrap();
            let lease = reg
                .feeds
                .values()
                .find_map(|feed| {
                    feed.leases
                        .get(id)
                        .filter(|lease| lease.manageable(principal_id, caller, host, &feed.labels))
                })
                .ok_or_else(|| format!("RexNotFound: webhook `{id}` not found"))?;
            lease.cancel.cancel();
            lease.finished.clone()
        };
        let _ = finished.wait_for(|complete| *complete).await;
        Ok(true)
    }

    pub async fn shutdown_all(&self) {
        self.shutdown.cancel();
        let workers: Vec<_> = self
            .registry
            .lock()
            .unwrap()
            .feeds
            .values()
            .flat_map(|f| f.leases.values())
            .map(|l| l.finished.clone())
            .collect();
        for mut finished in workers {
            let _ = finished.wait_for(|complete| *complete).await;
        }
    }
}

#[cfg(test)]
mod tests;
