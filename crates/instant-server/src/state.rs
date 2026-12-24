use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;

use dashmap::DashMap;
use instant_core::attr::AttrMap;
use instant_core::topics::QueryTopics;
use serde_json::Value;
use sqlx::PgPool;
use tokio::sync::{mpsc, Mutex};
use uuid::Uuid;

#[derive(Clone)]
pub struct Config {
    pub database_url: String,
    pub port: u16,
    /// Public base URL of this server (for oauth redirects, file urls).
    pub base_url: String,
    /// Secret for signing storage URLs. Taken from SERVER_SECRET, or — when
    /// unset — resolved at boot to a random secret persisted in Postgres
    /// (service::load_or_generate_secret), so there is no guessable default.
    pub secret: String,
    /// Postgres pool sizing (`PG_POOL_MAX` / `PG_POOL_MIN`).
    pub pg_pool_max: u32,
    pub pg_pool_min: u32,
    /// Max concurrent query recomputations per app refresh batch
    /// (`INSTANT_REFRESH_CONCURRENCY`); bounded so one busy app can't drain
    /// the pool for everyone else.
    pub refresh_concurrency: usize,
    /// Test-only jitter (`INSTANT_CHAOS_DELAY_MS`, default 0 = off): a random
    /// pause of up to this many ms at points where a concurrent tx can
    /// interleave with add-query or a refresh (AppState::chaos_pause), so the
    /// race fuzz layer can hit windows that are otherwise microseconds wide.
    pub chaos_delay_ms: u64,
    /// Outgoing messages a session may have queued before it is treated as a
    /// dead/slow consumer and disconnected (`INSTANT_MAX_QUEUED_MESSAGES`).
    pub max_queued_messages: usize,
    /// Rows an indexing job rewrites per step (`INSTANT_INDEXING_BATCH_SIZE`,
    /// legacy batch-size 1000); the job is released between steps.
    pub indexing_batch_size: usize,
    /// How often each node looks for unowned indexing jobs
    /// (`INSTANT_INDEXING_SWEEP_SECS`).
    pub indexing_sweep_secs: u64,
    /// A processing job with no progress for this long is treated as
    /// orphaned by a dead node and reclaimed (`INSTANT_INDEXING_STALE_SECS`).
    pub indexing_stale_secs: u64,
    /// The self-hosted operator (`INSTANT_SUPERUSER_EMAIL`, legacy
    /// config/superuser-email): `GET /dash/check-admin` passes for them.
    pub superuser_email: Option<String>,
    /// Dashboard signup policy (`INSTANT_DASHBOARD_SIGNUP_MODE`: open |
    /// restricted | closed; legacy flags/dashboard-signup-mode) and the
    /// allow-list for `restricted` (`INSTANT_DASHBOARD_ALLOWED_EMAILS`,
    /// comma-separated).
    pub dashboard_signup_mode: String,
    pub dashboard_allowed_emails: Vec<String>,
    /// Legacy `flags/paid-features-free?`: when false (the self-hosted legacy
    /// default) app/org members added after the free-teams cutoff need a paid
    /// plan, which does not exist here, so they get legacy's
    /// insufficient-plan error and don't see the app (`INSTANT_PAID_FEATURES_FREE`).
    pub paid_features_free: bool,
    /// Where the platform OAuth consent screen lives (`INSTANT_DASHBOARD_URL`,
    /// legacy config/dashboard-origin; default the dev dashboard).
    pub dashboard_origin: String,
    /// The dashboard's Google login (`GET /dash/oauth/start` ...): legacy
    /// `config/get-google-oauth-client` reads
    /// `INSTANT_DASHBOARD_GOOGLE_OAUTH_CLIENT_ID` / `_SECRET`, which must be
    /// set together. Unset means the login redirects with an empty client id,
    /// as legacy does without a configured client.
    pub google_oauth_client_id: Option<String>,
    pub google_oauth_client_secret: Option<String>,
    /// Google's endpoints, overridable for tests
    /// (`INSTANT_DASHBOARD_GOOGLE_OAUTH_AUTH_URL` / `_TOKEN_URL`).
    pub google_oauth_auth_url: String,
    pub google_oauth_token_url: String,
    /// Per-app size cap in bytes: triples plus `$files` sizes, as tracked in
    /// `triples_size_aggregate` (`INSTANT_APP_SIZE_LIMIT_MB`; unset = no cap).
    /// An app over it can only delete (usage.rs).
    pub app_size_limit_bytes: Option<i64>,
    /// How often sizes are rolled up and the cap re-checked
    /// (`INSTANT_SIZE_COLLECT_SECS`, legacy collects every 5 minutes).
    pub size_collect_secs: u64,
    /// Apps one dashboard user may own, directly or through their orgs
    /// (`INSTANT_MAX_APPS_PER_USER`; unset = no cap).
    pub max_apps_per_user: Option<i64>,
    /// Unauthenticated `POST /dash/apps/ephemeral` (`INSTANT_EPHEMERAL_APPS`,
    /// default on like legacy; public deployments turn it off).
    pub ephemeral_apps: bool,
    /// Marked-deleted apps and attrs are purged after this grace period
    /// (`INSTANT_HARD_DELETE_GRACE_HOURS`, legacy 2 days), checked every
    /// `INSTANT_HARD_DELETE_SWEEP_SECS`.
    pub hard_delete_grace_hours: u64,
    pub hard_delete_sweep_secs: u64,
    /// How long a `$files` deletion waits before `app_files_to_sweep` releases
    /// it to the storage sweeper (`INSTANT_STORAGE_SWEEP_GRACE_HOURS`, legacy
    /// 32 days) and how often the sweeper runs (`INSTANT_STORAGE_SWEEP_SECS`).
    pub storage_sweep_grace_hours: u64,
    pub storage_sweep_secs: u64,
    /// Lets OIDC discovery / token / userinfo / JWKS fetches reach private
    /// addresses (`INSTANT_OAUTH_ALLOW_PRIVATE`): test providers on
    /// localhost only, never in production.
    pub oauth_allow_private: bool,
    /// How nodes hear about each other's writes (`INSTANT_BUS`). `false`, the
    /// default (`postgres`): Postgres `LISTEN/NOTIFY`, any number of nodes.
    /// `true` (`local`): messages stay inside this process, for a deployment
    /// that is exactly one node behind a pooler without `LISTEN/NOTIFY`
    /// (Cloudflare Hyperdrive, PgBouncer in transaction mode). A second node
    /// on the same database would not see this one's writes.
    pub bus_local: bool,
}

fn env_num<T: std::str::FromStr>(name: &str, default: T) -> T {
    std::env::var(name)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

impl Config {
    pub fn from_env() -> Self {
        let port = env_num("PORT", 8888u16);
        Config {
            database_url: std::env::var("DATABASE_URL")
                .unwrap_or_else(|_| "postgres://instant:instant@localhost:5432/instant".into()),
            port,
            base_url: std::env::var("BASE_URL")
                .unwrap_or_else(|_| format!("http://localhost:{port}")),
            // Empty means "not configured"; main() fills it in from Postgres.
            secret: std::env::var("SERVER_SECRET").unwrap_or_default(),
            pg_pool_max: env_num("PG_POOL_MAX", 20u32).max(2),
            pg_pool_min: env_num("PG_POOL_MIN", 2u32),
            refresh_concurrency: env_num("INSTANT_REFRESH_CONCURRENCY", 8usize).max(1),
            chaos_delay_ms: env_num("INSTANT_CHAOS_DELAY_MS", 0u64),
            max_queued_messages: env_num("INSTANT_MAX_QUEUED_MESSAGES", 10_000usize).max(100),
            indexing_batch_size: env_num("INSTANT_INDEXING_BATCH_SIZE", 1000usize).max(1),
            indexing_sweep_secs: env_num("INSTANT_INDEXING_SWEEP_SECS", 60u64).max(1),
            indexing_stale_secs: env_num("INSTANT_INDEXING_STALE_SECS", 600u64).max(30),
            superuser_email: std::env::var("INSTANT_SUPERUSER_EMAIL")
                .ok()
                .map(|s| s.trim().to_lowercase())
                .filter(|s| !s.is_empty()),
            dashboard_signup_mode: std::env::var("INSTANT_DASHBOARD_SIGNUP_MODE")
                .unwrap_or_else(|_| "open".into())
                .trim()
                .to_lowercase(),
            dashboard_allowed_emails: std::env::var("INSTANT_DASHBOARD_ALLOWED_EMAILS")
                .unwrap_or_default()
                .split(',')
                .map(|s| s.trim().to_lowercase())
                .filter(|s| !s.is_empty())
                .collect(),
            paid_features_free: matches!(
                std::env::var("INSTANT_PAID_FEATURES_FREE").as_deref(),
                Ok("1") | Ok("true") | Ok("on")
            ),
            dashboard_origin: std::env::var("INSTANT_DASHBOARD_URL")
                .ok()
                .map(|s| s.trim().trim_end_matches('/').to_string())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "http://localhost:3000".into()),
            google_oauth_client_id: env_nonblank("INSTANT_DASHBOARD_GOOGLE_OAUTH_CLIENT_ID"),
            google_oauth_client_secret: env_nonblank(
                "INSTANT_DASHBOARD_GOOGLE_OAUTH_CLIENT_SECRET",
            ),
            google_oauth_auth_url: env_nonblank("INSTANT_DASHBOARD_GOOGLE_OAUTH_AUTH_URL")
                .unwrap_or_else(|| "https://accounts.google.com/o/oauth2/v2/auth".into()),
            google_oauth_token_url: env_nonblank("INSTANT_DASHBOARD_GOOGLE_OAUTH_TOKEN_URL")
                .unwrap_or_else(|| "https://oauth2.googleapis.com/token".into()),
            app_size_limit_bytes: env_nonblank("INSTANT_APP_SIZE_LIMIT_MB")
                .and_then(|v| v.parse::<i64>().ok())
                .filter(|mb| *mb > 0)
                .map(|mb| mb * 1024 * 1024),
            size_collect_secs: env_num("INSTANT_SIZE_COLLECT_SECS", 60u64).max(1),
            max_apps_per_user: env_nonblank("INSTANT_MAX_APPS_PER_USER")
                .and_then(|v| v.parse::<i64>().ok())
                .filter(|n| *n > 0),
            ephemeral_apps: !matches!(
                std::env::var("INSTANT_EPHEMERAL_APPS").as_deref(),
                Ok("0") | Ok("false") | Ok("off")
            ),
            hard_delete_grace_hours: env_num("INSTANT_HARD_DELETE_GRACE_HOURS", 48u64),
            hard_delete_sweep_secs: env_num("INSTANT_HARD_DELETE_SWEEP_SECS", 3600u64).max(1),
            storage_sweep_grace_hours: env_num("INSTANT_STORAGE_SWEEP_GRACE_HOURS", 768u64),
            storage_sweep_secs: env_num("INSTANT_STORAGE_SWEEP_SECS", 3600u64).max(1),
            oauth_allow_private: matches!(
                std::env::var("INSTANT_OAUTH_ALLOW_PRIVATE").as_deref(),
                Ok("1") | Ok("true") | Ok("on")
            ),
            bus_local: matches!(
                std::env::var("INSTANT_BUS")
                    .unwrap_or_default()
                    .trim()
                    .to_lowercase()
                    .as_str(),
                "local"
            ),
        }
    }
}

pub(crate) fn env_nonblank(name: &str) -> Option<String> {
    std::env::var(name)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

/// Authenticated user attached to a session.
#[derive(Debug, Clone)]
pub struct SessionUser {
    pub id: Uuid,
    pub email: Option<String>,
}

#[derive(Debug, Default)]
pub struct SessionState {
    pub app_id: Option<Uuid>,
    pub user: Option<SessionUser>,
    pub admin: bool,
    /// canonical-q-string -> query json
    pub queries: HashMap<String, QueryEntry>,
    pub rooms: HashSet<String>,
    /// rule params attached via queries ($$ruleParams)
    pub versions: Option<Value>,
    /// client accepts patch-presence (core > 0.17.5)
    pub supports_patch_presence: bool,
    /// client accepts refresh-ok without attrs when unchanged (core > 0.20.4)
    pub supports_skip_attrs: bool,
    /// hash of the last attrs array the client received (init-ok or a
    /// refresh-ok carrying attrs), for attrs-changed detection (all clients)
    pub attrs_hash: Option<u64>,
    /// set for SSE-transport sessions; validates /runtime/sse pushes
    pub sse_token: Option<Uuid>,
    /// legacy `:session/inference?` (admin SSE sessions, `inference?` in the
    /// request body): singular links in tree-shaped results
    pub inference: bool,
    /// active sync-table subscriptions: sub id -> state
    pub sync_subs: HashMap<Uuid, SyncSub>,
    /// stream ids this session is the writer for
    pub writing_streams: HashSet<Uuid>,
    /// `request.ip` / `request.origin` from the upgrade request (legacy
    /// socket-ip / socket-origin, reactive/store.clj:497-508); every op on
    /// the socket, refreshes included, evaluates rules with these
    pub ip: Option<String>,
    pub origin: Option<String>,
}

#[derive(Debug, Clone)]
pub struct SyncSub {
    /// the synced namespace (kept for logging; pushes use `attr_ids`)
    #[allow(dead_code)]
    pub etype: String,
    pub last_tx: i64,
    /// the etype's cardinality-one attrs when the subscription started (or
    /// was resynced): legacy derives the sub's topics then and keeps them
    /// for the session's lifetime, so an attr added later is not synced
    /// until a resync
    pub attr_ids: Vec<Uuid>,
}

#[derive(Debug, Clone)]
pub struct QueryEntry {
    pub q: Value,
    /// hash of the last result sent, for refresh spam suppression
    pub result_hash: u64,
    /// invalidation topics of the last result (instant_core::topics); None
    /// means "unknown — recompute on every tx"
    pub topics: Option<Arc<QueryTopics>>,
    /// legacy `:instaql-query/return-type`: `tree` (admin SSE subscribeQuery,
    /// object tree + result-meta) instead of the default join-rows
    pub tree: bool,
}

/// One outgoing message: a JSON value, or a frame already serialized (the
/// refresh fan-out serializes each shared result once and hands every
/// subscriber the bytes).
pub enum Outgoing {
    Json(Value),
    Raw(String),
}

impl Outgoing {
    pub fn into_string(self) -> String {
        match self {
            Outgoing::Json(v) => v.to_string(),
            Outgoing::Raw(s) => s,
        }
    }
}

pub struct Session {
    pub id: Uuid,
    pub tx: mpsc::UnboundedSender<Outgoing>,
    pub state: Mutex<SessionState>,
    /// client accepts JSON-array frames (core > 0.22.75); read by the ws writer
    pub batch_messages: AtomicBool,
    /// messages queued for the transport writer but not yet written
    pub queued: AtomicUsize,
    /// queue cap; exceeding it flags the session as overflowed
    pub max_queued: usize,
    /// set once the outgoing queue overflowed — the transport closes the
    /// session instead of buffering without bound
    pub overflowed: AtomicBool,
    /// per-session op lanes (legacy group keys)
    pub scheduler: crate::scheduler::Scheduler,
    /// serializes sync-table pushes: each refresh batch spawns one, and two
    /// overlapping ones would both send the txes after the same `last_tx`
    pub sync_push: Mutex<()>,
}

impl Session {
    pub fn new(id: Uuid, tx: mpsc::UnboundedSender<Outgoing>, max_queued: usize) -> Session {
        Session {
            id,
            tx,
            state: Default::default(),
            batch_messages: Default::default(),
            queued: AtomicUsize::new(0),
            max_queued,
            overflowed: AtomicBool::new(false),
            scheduler: Default::default(),
            sync_push: Mutex::new(()),
        }
    }

    pub fn send(&self, mut msg: Value) {
        // Legacy stamps every outgoing event with a trace-id (rs/send-event!).
        if let Value::Object(m) = &mut msg {
            m.entry("trace-id").or_insert_with(|| new_trace_id().into());
        }
        self.enqueue(Outgoing::Json(msg));
    }

    /// Queue an already-serialized frame (must carry its own trace-id).
    pub fn send_raw(&self, frame: String) {
        self.enqueue(Outgoing::Raw(frame));
    }

    fn enqueue(&self, msg: Outgoing) {
        if self.overflowed.load(Ordering::Relaxed) {
            return;
        }
        if self.queued.load(Ordering::Relaxed) >= self.max_queued {
            // Slow/dead consumer: stop feeding it. The transport task sees
            // the flag and closes the connection; the client reconnects and
            // re-registers its queries, which is cheaper than unbounded
            // buffering on the server.
            self.overflowed.store(true, Ordering::Relaxed);
            crate::metrics::METRICS.ws_sessions_overflowed_total.inc();
            return;
        }
        self.queued.fetch_add(1, Ordering::Relaxed);
        crate::metrics::METRICS.ws_messages_sent_total.inc();
        if self.tx.send(msg).is_err() {
            self.queued.fetch_sub(1, Ordering::Relaxed);
        }
    }

    /// Called by the transport after taking a message off the queue.
    pub fn dequeued(&self, n: usize) {
        self.queued.fetch_sub(n, Ordering::Relaxed);
    }
}

/// Random 32-hex-char trace id, matching the OTel-style ids legacy emits.
pub fn new_trace_id() -> String {
    let id = Uuid::new_v4();
    id.simple().to_string()
}

/// Cached add-query result. Reconnect storms register the same handful of
/// queries from thousands of sessions within seconds; sessions sharing an
/// (app, query, auth) at the same tx watermark share one computation.
pub struct QueryCacheEntry {
    /// the instaql-result, serialized once
    pub ws_json: Arc<Box<serde_json::value::RawValue>>,
    pub hash: u64,
    pub topics: Arc<QueryTopics>,
    /// app tx watermark (max tx id) read before the query ran
    pub tx_id: i64,
    pub attr_gen: u64,
    pub created: std::time::Instant,
}

/// (app, query, admin?, user, request.ip, request.origin, rules hash):
/// rules may read `request.ip` / `request.origin`, so results are only
/// shared between sessions with the same request facts, and a rules change
/// (which commits no tx) keys new entries.
pub type QueryCacheKey = (
    Uuid,
    String,
    bool,
    Option<Uuid>,
    Option<String>,
    Option<String>,
    u64,
);

/// Entries older than this are never served (bounds the staleness of results
/// computed under permission rules that changed without a transaction).
pub const QUERY_CACHE_TTL: std::time::Duration = std::time::Duration::from_secs(5);

/// Cached attr catalog for one app (service::load_attrs).
pub struct AttrCacheEntry {
    pub attrs: Arc<AttrMap>,
    pub loaded_at: std::time::Instant,
}

pub struct AppState {
    /// this state's own Arc, for work that must outlive the request that
    /// started it ([`AppState::shared`])
    me: std::sync::Weak<AppState>,
    pub cfg: Config,
    pub email: crate::email::EmailConfig,
    pub pool: PgPool,
    pub node_id: Uuid,
    /// `INSTANT_BUS=local`: where publishers put (channel, payload) and the
    /// receiving end until invalidator::run takes it. Both None with the
    /// default Postgres bus.
    pub bus_tx: Option<mpsc::UnboundedSender<(String, Value)>>,
    pub bus_rx: std::sync::Mutex<Option<mpsc::UnboundedReceiver<(String, Value)>>>,
    pub sessions: DashMap<Uuid, Arc<Session>>,
    /// app id -> session ids on this node
    pub app_sessions: DashMap<Uuid, HashSet<Uuid>>,
    /// (app id, room id) -> session ids on this node
    pub room_sessions: DashMap<(Uuid, String), HashSet<Uuid>>,
    /// oauth discovery/JWKS cache
    pub oauth_cache: DashMap<String, (Value, std::time::Instant)>,
    /// last presence snapshot per (app, room) and when it was last read in
    /// full from Postgres — deltas from NOTIFY payloads are applied on top
    pub room_snapshots: DashMap<(Uuid, String), (Value, std::time::Instant)>,
    /// add-query result cache (QueryCacheEntry)
    pub query_cache: DashMap<QueryCacheKey, QueryCacheEntry>,
    /// live stream subscribers on this node: (app, stream) -> (session, subscribe event id)
    pub stream_subs: DashMap<(Uuid, Uuid), HashSet<(Uuid, String)>>,
    /// per live stream reader on this node, keyed by (session, subscribe
    /// event id): live appends that arrive while its catch-up snapshot is
    /// being read are parked and replayed after it (Stream.ts:565-570 treats
    /// a gap as a corrupted stream), and afterwards it records how far the
    /// reader has been sent, so a NOTIFY for an append the snapshot already
    /// carried is dropped instead of re-sent (see `streams::StreamReader`)
    pub stream_readers: DashMap<(Uuid, String), crate::streams::StreamReader>,
    /// node-local count of completed stream appends: orders a zero-byte
    /// append against a reader's catch-up snapshot, where byte offsets can't
    pub stream_append_seq: AtomicU64,
    /// per-app token buckets (issue #1)
    pub limiters: crate::rate_limit::Limiters,
    /// per-app attr catalog cache (issue #11), invalidated on attrs_changed
    /// tx notifications
    pub attr_cache: DashMap<Uuid, AttrCacheEntry>,
    /// per-app invalidation generation for the attr cache
    pub attr_gen: DashMap<Uuid, u64>,
    /// per-app pending refresh work (invalidator::RefreshQueue)
    pub refresh_queues: DashMap<Uuid, Arc<crate::invalidator::RefreshQueue>>,
    /// per-app `apps.status` cache for the read gate, refreshed by the
    /// `instant_app_status` NOTIFY (and a TTL as the safety net)
    pub app_status_cache: DashMap<Uuid, (String, std::time::Instant)>,
    /// the Ed25519 key that signs webhook deliveries and payload JWTs
    /// (webhooks::load_or_generate_key at boot)
    pub webhook_key: std::sync::OnceLock<crate::webhooks::WebhookKey>,
    /// wakes this node's webhook delivery loop after events are queued
    pub webhook_notify: tokio::sync::Notify,
    /// per-app active webhooks read on the transaction path
    /// (webhooks::active_webhooks), evicted by the `instant_webhooks` NOTIFY
    /// and a TTL
    pub webhook_cache: DashMap<Uuid, (std::time::Instant, Arc<Vec<crate::webhooks::Webhook>>)>,
    /// apps over `app_size_limit_bytes` as of the last size check (usage.rs)
    pub over_size_limit: dashmap::DashSet<Uuid>,
}

impl AppState {
    /// A random pause of up to `INSTANT_CHAOS_DELAY_MS` (no-op when 0):
    /// test-only jitter at interleaving points (see Config::chaos_delay_ms).
    pub async fn chaos_pause(&self) {
        let max = self.cfg.chaos_delay_ms;
        if max == 0 {
            return;
        }
        let ms = rand::Rng::gen_range(&mut rand::thread_rng(), 0..=max);
        tokio::time::sleep(std::time::Duration::from_millis(ms)).await;
    }

    pub fn new(cfg: Config, pool: PgPool) -> Arc<Self> {
        Self::with_email(cfg, pool, crate::email::EmailConfig::from_env())
    }

    pub fn with_email(cfg: Config, pool: PgPool, email: crate::email::EmailConfig) -> Arc<Self> {
        let (bus_tx, bus_rx) = if cfg.bus_local {
            let (tx, rx) = mpsc::unbounded_channel();
            (Some(tx), Some(rx))
        } else {
            (None, None)
        };
        Arc::new_cyclic(|me| AppState {
            me: me.clone(),
            cfg,
            email,
            pool,
            node_id: Uuid::new_v4(),
            bus_tx,
            bus_rx: std::sync::Mutex::new(bus_rx),
            sessions: DashMap::new(),
            app_sessions: DashMap::new(),
            room_sessions: DashMap::new(),
            oauth_cache: DashMap::new(),
            room_snapshots: DashMap::new(),
            query_cache: DashMap::new(),
            stream_subs: DashMap::new(),
            stream_readers: DashMap::new(),
            stream_append_seq: AtomicU64::new(0),
            limiters: crate::rate_limit::Limiters::from_env(),
            attr_cache: DashMap::new(),
            attr_gen: DashMap::new(),
            refresh_queues: DashMap::new(),
            app_status_cache: DashMap::new(),
            webhook_key: std::sync::OnceLock::new(),
            webhook_notify: tokio::sync::Notify::new(),
            webhook_cache: DashMap::new(),
            over_size_limit: dashmap::DashSet::new(),
        })
    }

    /// An owned handle to this state, for a task spawned from a borrow of it.
    pub fn shared(&self) -> Arc<AppState> {
        // `with_email` is the only constructor, so a live `&self` is inside its Arc
        self.me.upgrade().expect("AppState lives in an Arc")
    }

    /// Publish on the local bus; false when this node uses the Postgres bus
    /// and the caller must NOTIFY instead.
    pub fn publish_local(&self, channel: &str, payload: Value) -> bool {
        match &self.bus_tx {
            Some(tx) => {
                let _ = tx.send((channel.to_string(), payload));
                true
            }
            None => false,
        }
    }

    /// Stand-in for the row triggers that NOTIFY `instant_rules`,
    /// `instant_app_status` and `instant_webhooks`: with the local bus nobody
    /// listens to those, so the routes that write the rows publish the same
    /// message here. A no-op with the Postgres bus, where the trigger does it.
    pub fn publish_row_change(&self, channel: &str, payload: Value) {
        self.publish_local(channel, payload);
    }

    pub fn new_session(&self, id: Uuid, tx: mpsc::UnboundedSender<Outgoing>) -> Arc<Session> {
        let session = Arc::new(Session::new(id, tx, self.cfg.max_queued_messages));
        self.sessions.insert(id, session.clone());
        crate::metrics::METRICS.ws_connections_total.inc();
        session
    }

    pub fn register_app_session(&self, app_id: Uuid, session_id: Uuid) {
        self.app_sessions
            .entry(app_id)
            .or_default()
            .insert(session_id);
    }

    pub fn drop_session(&self, session_id: Uuid) {
        if let Some((_, session)) = self.sessions.remove(&session_id) {
            session.scheduler.close();
            drop(session);
        }
        self.app_sessions.retain(|_, set| {
            set.remove(&session_id);
            !set.is_empty()
        });
        self.room_sessions.iter_mut().for_each(|mut e| {
            e.value_mut().remove(&session_id);
        });
    }

    pub fn sessions_for_app(&self, app_id: Uuid) -> Vec<Arc<Session>> {
        self.app_sessions
            .get(&app_id)
            .map(|set| {
                set.iter()
                    .filter_map(|sid| self.sessions.get(sid).map(|s| s.clone()))
                    .collect()
            })
            .unwrap_or_default()
    }

    pub fn sessions_for_room(&self, app_id: Uuid, room_id: &str) -> Vec<Arc<Session>> {
        self.room_sessions
            .get(&(app_id, room_id.to_string()))
            .map(|set| {
                set.iter()
                    .filter_map(|sid| self.sessions.get(sid).map(|s| s.clone()))
                    .collect()
            })
            .unwrap_or_default()
    }
}

static RUNTIME: std::sync::OnceLock<tokio::runtime::Handle> = std::sync::OnceLock::new();

/// Remember the runtime the server runs on (call once, from inside it).
pub fn remember_runtime() {
    let _ = RUNTIME.set(tokio::runtime::Handle::current());
}

/// `tokio::spawn` for `Drop` impls. A value can be dropped outside the
/// runtime: in a Cloudflare Worker the JavaScript side drops a response
/// stream when the client goes away, and a plain `tokio::spawn` there panics
/// (which aborts the whole wasm instance).
pub fn spawn_from_drop<F>(fut: F)
where
    F: std::future::Future<Output = ()> + Send + 'static,
{
    match tokio::runtime::Handle::try_current() {
        Ok(handle) => {
            handle.spawn(fut);
        }
        Err(_) => {
            if let Some(handle) = RUNTIME.get() {
                handle.spawn(fut);
            }
        }
    }
}

/// Stable hash for refresh spam suppression.
pub fn value_hash(v: &Value) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut h = std::collections::hash_map::DefaultHasher::new();
    v.to_string().hash(&mut h);
    h.finish()
}
