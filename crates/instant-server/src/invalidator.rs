//! LISTEN/NOTIFY driven invalidation + room/broadcast fan-out. Any node can
//! serve any session; coordination happens entirely through Postgres.
//!
//! Refresh pipeline (issue #11 / #4): tx notifications are queued per app and
//! drained by one worker per app, so a burst of transactions becomes a single
//! refresh batch (`processed-tx-id` = the newest tx in the batch). A batch
//! loads the tx's triple changes once, matches them against every registered
//! query's topics, recomputes only the matching queries — once per distinct
//! (query, auth) across all sessions — and pushes refresh-ok to each session
//! whose result hash changed.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::future::Future;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use futures::StreamExt;
use instant_core::error::InstantError;
use instant_core::perms::Rules;
use instant_core::topics::{QueryTopics, TxChange, TxTopics};
use serde::Serialize;
use serde_json::value::RawValue;
use serde_json::{json, Value};
use sqlx::postgres::PgListener;
use sqlx::Row;
use uuid::Uuid;

use crate::metrics::METRICS;
use crate::service::{self, PermsCtx};
use crate::state::{value_hash, AppState, Session};

pub async fn run(state: Arc<AppState>) {
    // INSTANT_BUS=local: this node is the only one, so the publishers hand
    // their messages straight to this loop and Postgres never sees a
    // LISTEN or NOTIFY (poolers such as Cloudflare Hyperdrive support neither).
    let local_rx = state
        .bus_rx
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .take();
    if let Some(mut rx) = local_rx {
        while let Some((channel, payload)) = rx.recv().await {
            dispatch(&state, &channel, payload).await;
        }
        return;
    }
    loop {
        match listen_once(&state).await {
            Ok(()) => {}
            Err(e) => {
                tracing::error!("invalidator listener error: {e}; reconnecting in 1s");
                tokio::time::sleep(std::time::Duration::from_secs(1)).await;
            }
        }
    }
}

async fn listen_once(state: &Arc<AppState>) -> Result<(), sqlx::Error> {
    let mut listener = PgListener::connect_with(&state.pool).await?;
    listener
        .listen_all([
            "instant_tx",
            "instant_room",
            "instant_broadcast",
            "instant_stream",
            "instant_app_status",
            "instant_rules",
            "instant_webhooks",
        ])
        .await?;
    loop {
        let notification = listener.recv().await?;
        let payload: Value = match serde_json::from_str(notification.payload()) {
            Ok(v) => v,
            Err(_) => continue,
        };
        let payload = match service::resolve_spill(state, payload).await {
            Some(p) => p,
            None => continue,
        };
        dispatch(state, notification.channel(), payload).await;
    }
}

/// Apply one bus message to this node's sessions and caches. Messages are
/// applied one at a time, in the order they were published.
async fn dispatch(state: &Arc<AppState>, channel: &str, payload: Value) {
    match channel {
        "instant_tx" => {
            let (Some(app_id), Some(tx_id)) = (
                payload
                    .get("app_id")
                    .and_then(|v| v.as_str())
                    .and_then(|s| Uuid::parse_str(s).ok()),
                payload.get("tx_id").and_then(|v| v.as_i64()),
            ) else {
                return;
            };
            let attrs_changed = payload
                .get("attrs_changed")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            // older nodes (rolling deploy) omit the key: treat every
            // catalog change as a schema change like they did
            let schema_changed = payload
                .get("schema_changed")
                .and_then(|v| v.as_bool())
                .unwrap_or(attrs_changed);
            // older nodes (rolling deploy) omit the key: they refreshed
            // every query on any schema change
            let requery_all = payload
                .get("requery_all")
                .and_then(|v| v.as_bool())
                .unwrap_or(schema_changed);
            let files_changed = payload
                .get("files_changed")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let changed_attrs: Vec<Uuid> = payload
                .get("changed_attrs")
                .and_then(|v| v.as_array())
                .map(|a| {
                    a.iter()
                        .filter_map(|v| v.as_str().and_then(|s| Uuid::parse_str(s).ok()))
                        .collect()
                })
                .unwrap_or_default();
            if let Some(ts) = payload.get("ts").and_then(|v| v.as_i64()) {
                let lag_ms = chrono::Utc::now().timestamp_millis() - ts;
                METRICS
                    .notify_lag_seconds
                    .observe(lag_ms.max(0) as f64 / 1000.0);
            }
            if attrs_changed {
                service::invalidate_attrs(state, app_id);
            }
            if std::env::var_os("INSTANT_TRACE_REFRESH").is_some() {
                tracing::info!(
                    target: "refresh_trace",
                    %app_id, tx_id, attrs_changed, schema_changed, requery_all,
                    files_changed, changed_attrs = ?changed_attrs,
                    "tx received"
                );
            }
            enqueue_tx(
                state,
                app_id,
                tx_id,
                schema_changed,
                requery_all,
                files_changed,
                changed_attrs,
            );
        }
        "instant_room" => {
            let (Some(app_id), Some(room_id)) = (
                payload
                    .get("app_id")
                    .and_then(|v| v.as_str())
                    .and_then(|s| Uuid::parse_str(s).ok()),
                payload
                    .get("room_id")
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_string()),
            ) else {
                return;
            };
            let delta = payload.get("delta").cloned();
            // Room notifications are applied in commit order. Processing
            // them inline keeps a stale full snapshot from an earlier
            // event from overwriting a newer presence update (concurrent
            // joins were losing peers when each event was spawned).
            crate::presence::broadcast_room_refresh(state, app_id, &room_id, delta.as_ref()).await;
        }
        "instant_broadcast" => {
            let (Some(app_id), Some(room_id)) = (
                payload
                    .get("app_id")
                    .and_then(|v| v.as_str())
                    .and_then(|s| Uuid::parse_str(s).ok()),
                payload
                    .get("room_id")
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_string()),
            ) else {
                return;
            };
            let peer_id = payload
                .get("peer_id")
                .and_then(|v| v.as_str())
                .and_then(|s| Uuid::parse_str(s).ok());
            let msg = json!({
                "op": "server-broadcast",
                "room-id": room_id,
                "topic": payload.get("topic").cloned().unwrap_or(Value::Null),
                "data": {
                    "peer-id": peer_id,
                    "user": payload.get("user").cloned().unwrap_or(Value::Null),
                    "data": payload.get("data").cloned().unwrap_or(Value::Null),
                },
            });
            for s in state.sessions_for_room(app_id, &room_id) {
                if Some(s.id) != peer_id {
                    s.send(msg.clone());
                }
            }
        }
        "instant_stream" => {
            crate::streams::deliver_append(state, &payload).await;
        }
        "instant_rules" => {
            let Some(app_id) = payload
                .get("app_id")
                .and_then(|v| v.as_str())
                .and_then(|s| Uuid::parse_str(s).ok())
            else {
                return;
            };
            state.query_cache.retain(|k, _| k.0 != app_id);
        }
        "instant_webhooks" => {
            if let Some(app_id) = payload
                .get("app_id")
                .and_then(|v| v.as_str())
                .and_then(|s| Uuid::parse_str(s).ok())
            {
                crate::webhooks::invalidate_cache(state, app_id);
            }
        }
        "instant_app_status" => {
            let (Some(app_id), Some(status)) = (
                payload
                    .get("app_id")
                    .and_then(|v| v.as_str())
                    .and_then(|s| Uuid::parse_str(s).ok()),
                payload.get("status").and_then(|v| v.as_str()),
            ) else {
                return;
            };
            service::set_app_status(state, app_id, status.to_string());
            // legacy frame: {op, status} (+ trace-id), no version gating
            // (cache_evict.clj:74-83; Reactor.js:899-920)
            let msg = json!({"op": "app-status-changed", "status": status});
            for s in state.sessions_for_app(app_id) {
                s.send(msg.clone());
            }
        }
        _ => {}
    }
}

// ---------------------------------------------------------------------------
// Per-app refresh queue

/// Transactions waiting for the next refresh batch of one app.
#[derive(Default)]
pub struct RefreshQueue {
    pending: Mutex<Pending>,
}

#[derive(Default)]
struct Pending {
    tx_ids: BTreeSet<i64>,
    /// a pending tx requires refreshing every session (attr insert / delete,
    /// ident change)
    schema_changed: bool,
    /// a pending tx stales every query (a blob attr restored)
    requery_all: bool,
    /// a pending tx changed a `$files` row
    files_changed: bool,
    /// attrs whose rows a pending tx changed (attr-wildcard topics)
    changed_attrs: HashSet<Uuid>,
    /// queries to recompute whatever the batch's topics say, by session id:
    /// registered by an add-query that a tx may have raced (enqueue_recheck)
    recheck: HashMap<Uuid, HashSet<String>>,
    /// newest tx id a recheck was requested at
    recheck_tx_id: i64,
    /// when the oldest pending tx was enqueued (for batch latency)
    since: Option<Instant>,
    /// a worker task is draining this queue
    running: bool,
}

impl RefreshQueue {
    pub fn pending_len(&self) -> usize {
        self.pending.lock().map(|p| p.tx_ids.len()).unwrap_or(0)
    }

    /// Mark the queue as having work; true when the caller must start the
    /// worker.
    fn claim_worker(p: &mut Pending) -> bool {
        p.since.get_or_insert_with(Instant::now);
        !std::mem::replace(&mut p.running, true)
    }
}

fn spawn_worker(state: &Arc<AppState>, app_id: Uuid, queue: Arc<RefreshQueue>) {
    let state = state.clone();
    tokio::spawn(async move {
        refresh_worker(state, app_id, queue).await;
    });
}

/// Queue a tx for refresh; starts the app's worker if none is running.
pub fn enqueue_tx(
    state: &Arc<AppState>,
    app_id: Uuid,
    tx_id: i64,
    schema_changed: bool,
    requery_all: bool,
    files_changed: bool,
    changed_attrs: Vec<Uuid>,
) {
    let queue = state.refresh_queues.entry(app_id).or_default().clone();
    let start_worker = {
        let mut p = queue.pending.lock().unwrap_or_else(|e| e.into_inner());
        p.tx_ids.insert(tx_id);
        p.schema_changed |= schema_changed;
        p.requery_all |= requery_all;
        p.files_changed |= files_changed;
        p.changed_attrs.extend(changed_attrs);
        RefreshQueue::claim_worker(&mut p)
    };
    if start_worker {
        spawn_worker(state, app_id, queue);
    }
}

/// Queue a recomputation of one session's query as of `tx_id`, whatever
/// the batch's topics. add-query registers a query after computing it, so
/// a tx committing in between can be matched against the session's queries
/// before this one is there; rechecking it on the app's refresh worker
/// keeps its refresh-ok frames in order with every other refresh.
pub fn enqueue_recheck(
    state: &Arc<AppState>,
    app_id: Uuid,
    session_id: Uuid,
    query_key: String,
    tx_id: i64,
) {
    let queue = state.refresh_queues.entry(app_id).or_default().clone();
    let start_worker = {
        let mut p = queue.pending.lock().unwrap_or_else(|e| e.into_inner());
        p.recheck.entry(session_id).or_default().insert(query_key);
        p.recheck_tx_id = p.recheck_tx_id.max(tx_id);
        RefreshQueue::claim_worker(&mut p)
    };
    if start_worker {
        spawn_worker(state, app_id, queue);
    }
}

async fn refresh_worker(state: Arc<AppState>, app_id: Uuid, queue: Arc<RefreshQueue>) {
    loop {
        let batch = {
            let mut p = queue.pending.lock().unwrap_or_else(|e| e.into_inner());
            if p.tx_ids.is_empty() && p.recheck.is_empty() {
                p.running = false;
                break;
            }
            let tx_ids: Vec<i64> = std::mem::take(&mut p.tx_ids).into_iter().collect();
            let batch = Batch {
                latest: tx_ids
                    .iter()
                    .copied()
                    .max()
                    .unwrap_or(0)
                    .max(std::mem::take(&mut p.recheck_tx_id)),
                tx_ids,
                schema_changed: std::mem::take(&mut p.schema_changed),
                requery_all: std::mem::take(&mut p.requery_all),
                files_changed: std::mem::take(&mut p.files_changed),
                changed_attrs: std::mem::take(&mut p.changed_attrs),
                recheck: std::mem::take(&mut p.recheck),
            };
            let since = p.since.take().unwrap_or_else(Instant::now);
            (batch, since)
        };
        let (batch, since) = batch;
        METRICS.refresh_batches_total.inc();
        METRICS.refresh_txs_total.add(batch.tx_ids.len() as u64);
        refresh_batch(&state, app_id, &batch).await;
        METRICS.refresh_batch_seconds.observe_since(since);
    }
}

/// Load the triple changes of a set of transactions as tx topics. Unknown
/// changes (query error, nothing logged, catalog change) degrade to a
/// catch-all so no query is ever wrongly skipped.
/// Topics of a batch of txs: the captured triple changes plus a wildcard
/// per changed attr row (legacy topics-for-attr-upsert). A batch with
/// neither is unknown (nothing was captured) and refreshes every query.
async fn load_tx_topics(
    state: &AppState,
    app_id: Uuid,
    tx_ids: &[i64],
    changed_attrs: &HashSet<Uuid>,
) -> TxTopics {
    let rows = sqlx::query(
        "SELECT entity_id, attr_id, value FROM rust_tx_changes
         WHERE app_id = $1 AND tx_id = ANY($2)",
    )
    .bind(app_id)
    .bind(tx_ids)
    .fetch_all(&state.pool)
    .await;
    let triples = match rows {
        Ok(rows) if !rows.is_empty() => TxTopics::from_changes(rows.iter().map(|r| TxChange {
            e: r.get("entity_id"),
            a: r.get("attr_id"),
            v: r.get("value"),
        })),
        // no logged change: the tx rewrote values unchanged (the capture
        // trigger skips those) or only touched attr rows. Legacy's topics
        // for an unchanged rewrite match only queries on that very triple,
        // whose results can't have moved, so nothing goes stale; staling
        // every query instead would recompute them and charge `rateLimit`
        // view buckets legacy never charges.
        Ok(_) => TxTopics::default(),
        Err(e) => {
            tracing::warn!("refresh: failed to load tx changes: {e}");
            return TxTopics::catch_all();
        }
    };
    triples.with_attr_wildcards(changed_attrs.iter().copied())
}

/// One drained refresh queue: the txs to refresh for plus the queries
/// rechecked regardless of topics.
pub struct Batch {
    pub tx_ids: Vec<i64>,
    /// processed-tx-id of the batch: the newest tx or recheck
    pub latest: i64,
    pub schema_changed: bool,
    pub requery_all: bool,
    pub files_changed: bool,
    pub changed_attrs: HashSet<Uuid>,
    pub recheck: HashMap<Uuid, HashSet<String>>,
}

/// One (query, auth) recomputation shared by every session registering it.
struct Job {
    q: Value,
    perms: PermsCtx,
    /// tree return-type (admin SSE subscribeQuery) and the session's
    /// `inference?`, which shape the frame
    tree: bool,
    inference: bool,
    /// (session index, query key) pairs waiting on this job
    subscribers: Vec<(usize, String)>,
}

/// (query key, admin?, user id, ip, origin, tree?, inference?, session):
/// sessions sharing this see identical frames. The session slot is only
/// filled when the app's rules call `rateLimit`: legacy recomputes per
/// session, so each session's refresh charges the buckets.
type JobKey = (
    String,
    bool,
    Option<Uuid>,
    Option<String>,
    Option<String>,
    bool,
    bool,
    Option<usize>,
);
/// Subscribers of a job and its outcome.
type JobOutcome = (
    Vec<(usize, String)>,
    Result<JobResult, instant_core::error::InstantError>,
);

struct JobResult {
    /// the instaql-result, serialized once for every subscriber
    ws_json: Box<RawValue>,
    /// page-info / aggregate for tree results, null for join-rows
    result_meta: Value,
    hash: u64,
    topics: Arc<QueryTopics>,
    duration_ms: u64,
}

/// refresh-ok on the wire; the result is spliced in as raw bytes. Key set
/// mirrors legacy recompute-instaql-query! (session.clj:459-465).
#[derive(Serialize)]
struct RefreshOkWire<'a> {
    op: &'static str,
    #[serde(rename = "processed-tx-id")]
    processed_tx_id: i64,
    #[serde(rename = "processed-isn")]
    processed_isn: &'a Value,
    computations: Vec<ComputationWire<'a>>,
    /// legacy omits attrs for core > 0.20.4 unless they changed
    /// (session.clj:503-533 skip-attrs gating)
    #[serde(skip_serializing_if = "Option::is_none")]
    attrs: Option<&'a Value>,
    #[serde(rename = "trace-id")]
    trace_id: String,
}

#[derive(Serialize)]
struct ComputationWire<'a> {
    #[serde(rename = "instaql-query")]
    instaql_query: &'a Value,
    #[serde(rename = "instaql-query-hash")]
    instaql_query_hash: u32,
    #[serde(rename = "instaql-result")]
    instaql_result: &'a RawValue,
    /// only populated for the tree return-type
    #[serde(rename = "result-meta")]
    result_meta: &'a Value,
    #[serde(rename = "result-changed?")]
    result_changed: bool,
    #[serde(rename = "duration-ms")]
    duration_ms: u64,
    /// whether a refined topic program was compiled (never — coarse topics)
    #[serde(rename = "instaql-topic?")]
    instaql_topic: bool,
}

/// Whether the attrs a session last received (`prev`, the hash of the wire
/// attrs array) differ from the catalog's current ones. A session that never
/// had its attrs tracked (`None`) is never "moved": it has no baseline.
fn attrs_moved(prev: Option<u64>, now: u64) -> bool {
    prev.is_some_and(|h| h != now)
}

/// How a refresh delivers attrs to one session.
#[derive(Debug, PartialEq, Eq)]
struct AttrsDelivery {
    /// send a refresh-ok even when no computation changed
    send_attrs: bool,
    /// the refresh-ok carries `attrs`
    include_attrs: bool,
}

/// Legacy handle-refresh! (session.clj:500-533), gated on the client's
/// @instantdb/core version at init:
///   - a skip-attrs client (core > 0.20.4) gets a refresh-ok when a
///     computation changed or the attrs moved, and `attrs` only in the
///     latter case;
///   - any other client (<= 0.20.4, no / unparseable version, admin SSE
///     sessions) gets `attrs` on every refresh-ok, and legacy sends one every
///     time the session is refreshed. Every session's last delivered attrs are
///     tracked here, so such a client gets the refresh-ok whenever its attrs
///     moved (an attrs-row update without a schema change: a flag flip, a new
///     inferred type) or the schema changed (legacy refreshes every session
///     then), but not the empty, attrs-unchanged refresh-ok legacy sends for a
///     merely stale query (docs/PARITY.md deliberate divergence).
fn attrs_delivery(
    skip_attrs: bool,
    prev: Option<u64>,
    now: u64,
    schema_changed: bool,
) -> AttrsDelivery {
    let moved = attrs_moved(prev, now);
    if skip_attrs {
        AttrsDelivery {
            send_attrs: moved,
            include_attrs: moved,
        }
    } else {
        AttrsDelivery {
            send_attrs: moved || schema_changed,
            include_attrs: true,
        }
    }
}

/// Snapshot of one session's registered queries taken under its lock.
struct SessionPlan {
    session: Arc<Session>,
    skip_attrs: bool,
    prev_attrs_hash: Option<u64>,
    /// keys of the queries that need recomputing
    stale: Vec<String>,
}

/// A stale query of one session, before recomputations are shared.
struct StaleQuery {
    plan: usize,
    key: String,
    q: Value,
    perms: PermsCtx,
    tree: bool,
    inference: bool,
}

/// Pauses before each retry of a refresh step that failed because the
/// database went away: six attempts over 10s, on top of the time the pool
/// itself waits for a connection. A failed step otherwise loses the refresh,
/// and a failed recomputation ends live updates for its query
/// ([`refresh_failed`]).
const TRANSIENT_RETRY_DELAYS: [Duration; 5] = [
    Duration::from_millis(100),
    Duration::from_millis(400),
    Duration::from_millis(1500),
    Duration::from_millis(3000),
    Duration::from_millis(5000),
];

/// Run one step of a refresh, again after each of `delays` for as long as it
/// fails with a transient database error and `wanted` (some session is still
/// there to receive the result). Any other error is returned at once.
async fn retry_transient<T, F, Fut>(
    delays: &[Duration],
    wanted: impl Fn() -> bool,
    mut step: F,
) -> Result<T, InstantError>
where
    F: FnMut() -> Fut,
    Fut: Future<Output = Result<T, InstantError>>,
{
    for delay in delays {
        match step().await {
            Err(e) if e.transient && wanted() => {
                tracing::debug!("refresh step failed, retrying in {delay:?}: {e}");
                tokio::time::sleep(*delay).await;
                // every session may have closed during the pause
                if !wanted() {
                    return Err(e);
                }
            }
            done => return done,
        }
    }
    step().await
}

/// Refresh every local session of an app for a batch of transactions.
#[tracing::instrument(level = "debug", skip_all, fields(app_id = %app_id, txs = batch.tx_ids.len()))]
pub async fn refresh_batch(state: &Arc<AppState>, app_id: Uuid, batch: &Batch) {
    let Batch {
        tx_ids,
        latest,
        schema_changed,
        requery_all,
        files_changed,
        changed_attrs,
        recheck,
    } = batch;
    let (latest, schema_changed, requery_all) = (*latest, *schema_changed, *requery_all);
    let sessions = state.sessions_for_app(app_id);
    if sessions.is_empty() {
        return;
    }
    let connected = |s: &Session| state.sessions.contains_key(&s.id);
    let attrs = match retry_transient(
        &TRANSIENT_RETRY_DELAYS,
        || sessions.iter().any(|s| connected(s)),
        || service::load_attrs(state, app_id),
    )
    .await
    {
        Ok(a) => a,
        Err(e) => {
            tracing::error!("refresh: failed to load attrs: {e}");
            return;
        }
    };
    // Legacy stales only the queries whose topics a change matches — attr
    // rows included (topics-for-attr-changes) — and recomputes only stale
    // queries (store.clj get-stale-instaql-queries). A schema change
    // additionally reaches every session (invalidator.clj:225-231), so they
    // learn the new attrs, but it does not recompute their queries; only
    // restoring a blob attr stales every query (topics-for-attr-upsert's
    // `[#{:ea} _ _ _]`).
    let tx_topics = if requery_all {
        TxTopics::catch_all()
    } else if tx_ids.is_empty() && changed_attrs.is_empty() {
        // rechecks only
        TxTopics::default()
    } else {
        load_tx_topics(state, app_id, tx_ids, changed_attrs).await
    };

    // 1. snapshot queries under each session lock; decide what to recompute
    let mut plans: Vec<SessionPlan> = Vec::with_capacity(sessions.len());
    let mut stale_queries: Vec<StaleQuery> = vec![];
    for session in sessions {
        let mut st = session.state.lock().await;
        if st.app_id != Some(app_id) {
            continue;
        }
        if schema_changed {
            // Legacy's entity-fetch topic `[#{:ea} #{eid} _ _]` wildcards the
            // attr, so an attr added by this schema change is already covered
            // for queries registered before it existed. Our topic carries an
            // explicit attr set: extend it now, before matching this batch, so
            // the first values written after add-attr stale the query.
            for entry in st.queries.values_mut() {
                let Some(topics) = &entry.topics else {
                    continue;
                };
                let mut updated = (**topics).clone();
                updated.extend_entity_fetch_attrs(&attrs);
                entry.topics = Some(Arc::new(updated));
            }
        }
        if !st.sync_subs.is_empty() {
            // sync tables: independent per session, fire and forget (only
            // the few sessions that subscribed — not a task per session)
            let state = state.clone();
            let session = session.clone();
            tokio::spawn(async move {
                crate::sync_table::push_updates(&state, &session, app_id, latest).await;
            });
        }
        let perms = PermsCtx {
            admin: st.admin,
            user_id: st.user.as_ref().map(|u| u.id),
            user_map: None,
            rule_params: None,
            ip: st.ip.clone(),
            origin: st.origin.clone(),
            show_cel_errors: false,
        };
        let mut stale = vec![];
        let rechecked = recheck.get(&session.id);
        for (key, entry) in &st.queries {
            let matched = rechecked.is_some_and(|keys| keys.contains(key))
                || (*files_changed && key.contains("$files"))
                || match &entry.topics {
                    Some(t) => tx_topics.matches(t),
                    None => true,
                };
            if !matched {
                METRICS.refresh_queries_skipped_total.inc();
                continue;
            }
            stale_queries.push(StaleQuery {
                plan: plans.len(),
                key: key.clone(),
                q: entry.q.clone(),
                perms: perms.clone(),
                tree: entry.tree,
                inference: st.inference,
            });
            stale.push(key.clone());
        }
        // legacy only runs handle-refresh! for sockets the invalidator
        // picked (a stale query, or every socket on a schema change); a
        // session with nothing stale gets no frame, not even an attrs-only
        // refresh-ok when the attrs hash moved (session.clj:467-530)
        if std::env::var_os("INSTANT_TRACE_REFRESH").is_some() {
            let files: Vec<&String> = stale.iter().filter(|k| k.contains("$files")).collect();
            tracing::info!(
                target: "refresh_trace",
                %app_id, session = %session.id, admin = st.admin,
                tx_ids = ?tx_ids, files_changed, stale = stale.len(), files = ?files,
                "refresh session"
            );
        }
        if stale.is_empty() && !schema_changed {
            continue;
        }
        let skip_attrs = st.supports_skip_attrs;
        let prev_attrs_hash = st.attrs_hash;
        drop(st);
        plans.push(SessionPlan {
            session,
            skip_attrs,
            prev_attrs_hash,
            stale,
        });
    }

    let wire_attrs = attrs.to_wire_visible();
    let attrs_hash = value_hash(&wire_attrs);
    let needs_attrs_only = plans
        .iter()
        .any(|p| attrs_moved(p.prev_attrs_hash, attrs_hash));
    if stale_queries.is_empty() && !needs_attrs_only && !schema_changed {
        return;
    }

    // 2. rules once per batch (non-admin sessions only)
    let rules = if stale_queries.iter().any(|q| !q.perms.admin) {
        let loaded = retry_transient(
            &TRANSIENT_RETRY_DELAYS,
            || plans.iter().any(|p| connected(&p.session)),
            || async {
                let mut conn = state.pool.acquire().await?;
                Rules::load(&mut conn, app_id).await
            },
        )
        .await;
        match loaded {
            Ok(r) => Some(r),
            Err(e) => {
                tracing::warn!("refresh: failed to load rules: {e}");
                return;
            }
        }
    } else {
        None
    };
    let per_session_jobs = rules.as_ref().is_some_and(|r| r.uses_rate_limits());

    // 3. share recomputations between sessions that would see the same
    //    frames; rules may read request.ip / request.origin, so only
    //    sessions with the same request facts share one
    let mut jobs: HashMap<JobKey, Job> = HashMap::new();
    for sq in stale_queries {
        let job_key = (
            sq.key.clone(),
            sq.perms.admin,
            sq.perms.user_id,
            sq.perms.ip.clone(),
            sq.perms.origin.clone(),
            sq.tree,
            sq.inference,
            (per_session_jobs && !sq.perms.admin).then_some(sq.plan),
        );
        match jobs.get_mut(&job_key) {
            Some(job) => {
                METRICS.refresh_queries_deduped_total.inc();
                job.subscribers.push((sq.plan, sq.key));
            }
            None => {
                jobs.insert(
                    job_key,
                    Job {
                        q: sq.q,
                        perms: sq.perms,
                        tree: sq.tree,
                        inference: sq.inference,
                        subscribers: vec![(sq.plan, sq.key)],
                    },
                );
            }
        }
    }

    // 4. run distinct recomputations with bounded concurrency
    let concurrency = state.cfg.refresh_concurrency;
    let results: Vec<JobOutcome> = futures::stream::iter(jobs.into_values())
        .map(|job| {
            let state = state.clone();
            let attrs = attrs.clone();
            let rules = rules.as_ref();
            let plans = &plans;
            async move {
                METRICS.refresh_queries_computed_total.inc();
                let started = Instant::now();
                // Legacy unsubscribes the query on any error, and the client
                // does not resubscribe, so a Postgres restart would end its
                // live updates (docs/PARITY.md deliberate divergence).
                let out = retry_transient(
                    &TRANSIENT_RETRY_DELAYS,
                    || {
                        job.subscribers
                            .iter()
                            .any(|(idx, _)| connected(&plans[*idx].session))
                    },
                    || {
                        service::run_refresh_query_full(
                            &state, app_id, &attrs, &job.perms, &job.q, rules,
                        )
                    },
                )
                .await;
                let result = match out {
                    Ok(out) => {
                        let (wire, result_meta, hash) = crate::ws::format_query_result(
                            &out.result,
                            &attrs,
                            &job.q,
                            job.tree,
                            job.inference,
                        );
                        let ws_json = RawValue::from_string(wire.to_string())
                            .expect("serde_json output is valid JSON");
                        Ok(JobResult {
                            ws_json,
                            result_meta,
                            hash,
                            topics: Arc::new(out.topics),
                            duration_ms: started.elapsed().as_millis() as u64,
                        })
                    }
                    Err(e) => {
                        if std::env::var_os("INSTANT_TRACE_REFRESH").is_some() {
                            tracing::info!(
                                target: "refresh_trace",
                                %app_id, query = %job.q, error = %e,
                                "refresh query failed"
                            );
                        }
                        tracing::debug!("refresh query failed: {e}");
                        METRICS.refresh_queries_failed_total.inc();
                        Err(e)
                    }
                };
                (job.subscribers, result)
            }
        })
        .buffer_unordered(concurrency)
        .collect()
        .await;

    // 5. per session: collect changed computations, update entries, send
    let mut per_session: Vec<Vec<(String, Arc<JobResult>)>> =
        (0..plans.len()).map(|_| vec![]).collect();
    let mut failed: Vec<Vec<(String, Arc<instant_core::error::InstantError>)>> =
        (0..plans.len()).map(|_| vec![]).collect();
    for (subscribers, result) in results {
        match result {
            Ok(result) => {
                let result = Arc::new(result);
                for (idx, key) in subscribers {
                    per_session[idx].push((key, result.clone()));
                }
            }
            Err(e) => {
                let e = Arc::new(e);
                for (idx, key) in subscribers {
                    failed[idx].push((key, e.clone()));
                }
            }
        }
    }
    state.chaos_pause().await;
    let processed_isn = service::current_isn(state).await;
    for ((plan, outcomes), failures) in plans.into_iter().zip(per_session).zip(failed) {
        if !failures.is_empty() {
            refresh_failed(&plan, &outcomes, &failures, latest, &processed_isn).await;
            continue;
        }
        let AttrsDelivery {
            send_attrs,
            include_attrs,
        } = attrs_delivery(
            plan.skip_attrs,
            plan.prev_attrs_hash,
            attrs_hash,
            schema_changed,
        );
        if outcomes.is_empty() && !send_attrs {
            continue;
        }
        let frame = {
            let mut st = plan.session.state.lock().await;
            if st.app_id != Some(app_id) {
                continue;
            }
            // Changed means "differs from what the client last received":
            // the entry's hash now, under the lock every sender of this
            // session's query frames holds. The hash snapshotted in step 1 can
            // be stale by now (add-query re-registered the query meanwhile).
            let mut changed: Vec<&(String, Arc<JobResult>)> = vec![];
            for item in &outcomes {
                let (key, r) = item;
                // the client may have removed the query meanwhile
                let Some(entry) = st.queries.get_mut(key) else {
                    continue;
                };
                // topics track the latest (pre-perms) result even when
                // the visible result did not change
                entry.topics = Some(r.topics.clone());
                if entry.result_hash != r.hash {
                    entry.result_hash = r.hash;
                    METRICS.refresh_queries_changed_total.inc();
                    changed.push(item);
                }
            }
            if changed.is_empty() && !send_attrs {
                continue;
            }
            if include_attrs && st.attrs_hash.is_some() {
                st.attrs_hash = Some(attrs_hash);
            }
            // key set mirrors legacy recompute-instaql-query!
            // (session.clj:459-465); result-meta is only populated for the
            // tree return-type; instaql-topic? reports whether a refined
            // topic program was compiled (never — we use coarse topics).
            let wire: Vec<ComputationWire> = changed
                .iter()
                .filter_map(|(key, r)| {
                    let entry = st.queries.get(key)?;
                    Some(ComputationWire {
                        instaql_query: &entry.q,
                        instaql_query_hash: value_hash(&entry.q) as u32,
                        instaql_result: &r.ws_json,
                        result_meta: &r.result_meta,
                        result_changed: true,
                        duration_ms: r.duration_ms,
                        instaql_topic: false,
                    })
                })
                .collect();
            let msg = RefreshOkWire {
                op: "refresh-ok",
                processed_tx_id: latest,
                processed_isn: &processed_isn,
                computations: wire,
                attrs: include_attrs.then_some(&wire_attrs),
                trace_id: crate::state::new_trace_id(),
            };
            match serde_json::to_string(&msg) {
                Ok(s) => s,
                Err(e) => {
                    tracing::error!("refresh-ok serialization failed: {e}");
                    continue;
                }
            }
        };
        if std::env::var_os("INSTANT_TRACE_REFRESH").is_some() {
            let keys: Vec<&String> = outcomes
                .iter()
                .map(|(k, _)| k)
                .filter(|k| k.contains("$files"))
                .collect();
            tracing::info!(
                target: "refresh_trace",
                %app_id, session = %plan.session.id, recomputed = outcomes.len(), files = ?keys,
                "refresh send"
            );
        }
        METRICS.refresh_ok_sent_total.inc();
        plan.session.send_raw(frame);
    }
}

/// A session whose refresh hit a failing recomputation, the way legacy's
/// handle-refresh! fails: its recomputations run in one `pmap`, so one
/// throwing query fails the whole refresh. Every recomputation that did
/// finish has already recorded its result (query.clj
/// instaql-query-reactive! -> add-instaql-query!), the failing query was
/// unsubscribed (its catch -> rs/remove-query!), no refresh-ok goes out and
/// the attrs hash stays put; the exception reaches the client as an `error`
/// frame whose original-event is the refresh event
/// (session.clj handle-instant-exception / handle-error!). A transient
/// database error only gets here once [`retry_transient`] gave up on it.
async fn refresh_failed(
    plan: &SessionPlan,
    outcomes: &[(String, Arc<JobResult>)],
    failures: &[(String, Arc<instant_core::error::InstantError>)],
    latest: i64,
    processed_isn: &Value,
) {
    let frame = {
        let mut st = plan.session.state.lock().await;
        for (key, r) in outcomes {
            if let Some(entry) = st.queries.get_mut(key) {
                entry.result_hash = r.hash;
                entry.topics = Some(r.topics.clone());
            }
        }
        let queries: Vec<Value> = plan
            .stale
            .iter()
            .filter_map(|k| st.queries.get(k).map(|e| e.q.clone()))
            .collect();
        for (key, _) in failures {
            st.queries.remove(key);
        }
        let original = json!({
            "op": "refresh",
            "session-id": plan.session.id,
            "tx-id": latest,
            "processed-tx-id": latest,
            "processed-isn": processed_isn,
            "instaql-queries": queries,
        });
        crate::ws::err_msg(&original, &failures[0].1)
    };
    METRICS.refresh_errors_sent_total.inc();
    plan.session.send(frame);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn skip_attrs_clients_get_attrs_only_when_they_moved() {
        // unchanged: no attrs-only frame, and a computation frame omits attrs
        assert_eq!(
            attrs_delivery(true, Some(1), 1, true),
            AttrsDelivery {
                send_attrs: false,
                include_attrs: false
            }
        );
        assert_eq!(
            attrs_delivery(true, Some(1), 2, false),
            AttrsDelivery {
                send_attrs: true,
                include_attrs: true
            }
        );
    }

    #[test]
    fn other_clients_always_carry_attrs_and_get_attrs_only_changes() {
        // an attrs-row update without a schema change (flag flip, inferred
        // type): legacy's refresh-ok carries the new attrs to a <= 0.20.4
        // client whose query was stale, even with no computation changed
        assert_eq!(
            attrs_delivery(false, Some(1), 2, false),
            AttrsDelivery {
                send_attrs: true,
                include_attrs: true
            }
        );
        // a schema change refreshes every session
        assert_eq!(
            attrs_delivery(false, Some(1), 1, true),
            AttrsDelivery {
                send_attrs: true,
                include_attrs: true
            }
        );
        // a merely stale query with unchanged attrs: no empty refresh-ok
        // (deliberate divergence), but a computation frame still has attrs
        assert_eq!(
            attrs_delivery(false, Some(1), 1, false),
            AttrsDelivery {
                send_attrs: false,
                include_attrs: true
            }
        );
        // an untracked session never counts as moved
        assert!(!attrs_moved(None, 1));
    }

    // -- transient database errors (retry_transient) -----------------------

    use std::sync::atomic::{AtomicUsize, Ordering};

    use crate::state::{Config, Outgoing, QueryEntry};
    use crate::test_support::{bootstrapped_state, items_app, transact, Items};
    use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
    use tokio::net::{TcpListener, TcpStream};
    use tokio::sync::{mpsc, watch};

    fn db_gone() -> InstantError {
        sqlx::Error::Io(std::io::ErrorKind::UnexpectedEof.into()).into()
    }

    const QUICK: [Duration; 3] = [Duration::from_millis(1); 3];

    /// Run a step that fails with `error` its first `failures` times; the
    /// outcome and how often it ran.
    async fn run_failing(
        failures: usize,
        error: InstantError,
        wanted: impl Fn() -> bool,
    ) -> (Result<(), InstantError>, usize) {
        let runs = AtomicUsize::new(0);
        let out = retry_transient(&QUICK, wanted, || async {
            if runs.fetch_add(1, Ordering::Relaxed) < failures {
                Err(error.clone())
            } else {
                Ok(())
            }
        })
        .await;
        (out, runs.into_inner())
    }

    #[tokio::test]
    async fn a_transient_error_is_retried_until_the_step_succeeds() {
        let (out, runs) = run_failing(2, db_gone(), || true).await;
        assert!(out.is_ok());
        assert_eq!(runs, 3);
    }

    #[tokio::test]
    async fn retries_are_bounded_and_return_the_last_error() {
        let (out, runs) = run_failing(usize::MAX, db_gone(), || true).await;
        assert!(out.unwrap_err().transient);
        assert_eq!(runs, QUICK.len() + 1);

        // the real schedule backs off, and never adds more than 10s
        assert!(TRANSIENT_RETRY_DELAYS.windows(2).all(|w| w[0] < w[1]));
        assert!(TRANSIENT_RETRY_DELAYS.iter().sum::<Duration>() <= Duration::from_secs(10));
    }

    #[tokio::test]
    async fn other_errors_are_not_retried() {
        for e in [
            InstantError::validation_failed("query", "bad", json!([])),
            InstantError::query_timeout(),
            InstantError::internal("a bug"),
        ] {
            let (out, runs) = run_failing(usize::MAX, e.clone(), || true).await;
            assert_eq!(out.unwrap_err().error_type, e.error_type);
            assert_eq!(runs, 1, "{}", e.error_type);
        }
    }

    #[tokio::test]
    async fn retries_stop_once_nobody_waits_for_the_result() {
        let (out, runs) = run_failing(usize::MAX, db_gone(), || false).await;
        assert!(out.is_err());
        assert_eq!(runs, 1);
    }

    /// Postgres as seen through a TCP proxy a test can take down: every open
    /// connection drops and new ones are closed at once, for this pool only.
    struct FlakyDb {
        up: watch::Sender<bool>,
        /// connections refused while down
        refused: Arc<AtomicUsize>,
    }

    impl FlakyDb {
        async fn start() -> (FlakyDb, Arc<AppState>) {
            let options: PgConnectOptions = Config::from_env()
                .database_url
                .parse()
                .expect("DATABASE_URL");
            let target = (options.get_host().to_string(), options.get_port());
            let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
            let port = listener.local_addr().expect("addr").port();
            let (up, up_rx) = watch::channel(true);
            let refused = Arc::new(AtomicUsize::new(0));
            let counter = refused.clone();
            tokio::spawn(async move {
                while let Ok((mut client, _)) = listener.accept().await {
                    let mut up = up_rx.clone();
                    if !*up.borrow() {
                        counter.fetch_add(1, Ordering::Relaxed);
                        continue;
                    }
                    let target = target.clone();
                    tokio::spawn(async move {
                        let mut server = TcpStream::connect(target).await.expect("postgres");
                        tokio::select! {
                            _ = tokio::io::copy_bidirectional(&mut client, &mut server) => {}
                            _ = up.wait_for(|up| !up) => {}
                        }
                    });
                }
            });
            let pool = PgPoolOptions::new()
                .max_connections(4)
                .connect_with(options.host("127.0.0.1").port(port))
                .await
                .expect("connect through the proxy");
            (
                FlakyDb { up, refused },
                AppState::new(Config::from_env(), pool),
            )
        }

        fn set_up(&self, up: bool) {
            self.up.send_replace(up);
        }

        /// Wait until a refresh is retrying. One that isn't retried is
        /// refused at most three times (the change log, the failing step and
        /// the ISN of its `error` frame).
        async fn retrying(&self) {
            tokio::time::timeout(Duration::from_secs(20), async {
                while self.refused.load(Ordering::Relaxed) < 4 {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            })
            .await
            .expect("the refresh was not retried during the outage");
        }
    }

    type Frames = mpsc::UnboundedReceiver<Outgoing>;

    /// A connected session subscribed to `queries`.
    async fn subscribe(
        state: &AppState,
        app_id: Uuid,
        admin: bool,
        queries: &[Value],
    ) -> (Arc<Session>, Frames) {
        let (tx, rx) = mpsc::unbounded_channel();
        let session = state.new_session(Uuid::new_v4(), tx);
        state.register_app_session(app_id, session.id);
        let mut st = session.state.lock().await;
        st.app_id = Some(app_id);
        st.admin = admin;
        st.supports_skip_attrs = true;
        for q in queries {
            st.queries.insert(
                q.to_string(),
                QueryEntry {
                    q: q.clone(),
                    result_hash: 0,
                    topics: None,
                    tree: false,
                },
            );
        }
        drop(st);
        (session, rx)
    }

    async fn next_frame(frames: &mut Frames) -> Value {
        let frame = tokio::time::timeout(Duration::from_secs(30), frames.recv())
            .await
            .expect("no frame within 30s")
            .expect("session closed");
        serde_json::from_str(&frame.into_string()).expect("json frame")
    }

    async fn set_rank(db: &AppState, app_id: Uuid, items: &Items, id: Uuid, rank: i64) -> i64 {
        let steps = json!([
            ["add-triple", id, items.id, id],
            ["add-triple", id, items.rank, rank]
        ]);
        transact(db, app_id, steps).await
    }

    fn enqueue(state: &Arc<AppState>, app_id: Uuid, tx_id: i64) {
        enqueue_tx(state, app_id, tx_id, false, false, false, vec![]);
    }

    async fn worker_done(state: &AppState, app_id: Uuid) {
        let queue = state.refresh_queues.get(&app_id).expect("queue").clone();
        tokio::time::timeout(Duration::from_secs(30), async {
            while queue.pending.lock().unwrap().running {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("the refresh worker is still running");
    }

    /// An outage in the middle of a refresh, over before the retries are.
    /// `warm`: the attrs are cached, so the recomputation itself is the first
    /// step to fail; otherwise loading the attrs is.
    async fn survives_outage(admin: bool, warm: bool) {
        let db = bootstrapped_state().await;
        let (app_id, items) = items_app(&db).await;
        let (proxy, state) = FlakyDb::start().await;
        let q = json!({"items": {}});
        let (session, mut frames) =
            subscribe(&state, app_id, admin, std::slice::from_ref(&q)).await;
        if warm {
            service::load_attrs(&state, app_id).await.expect("attrs");
        }
        let id = Uuid::new_v4();

        proxy.set_up(false);
        let tx_id = set_rank(&db, app_id, &items, id, 41).await;
        enqueue(&state, app_id, tx_id);
        proxy.retrying().await;
        proxy.set_up(true);

        // the change made during the outage arrives, with no error before it
        let frame = next_frame(&mut frames).await;
        assert_eq!(frame["op"], "refresh-ok", "{frame}");
        assert_eq!(frame["processed-tx-id"], tx_id);
        assert_eq!(frame["computations"][0]["instaql-query"], q);
        assert!(frame.to_string().contains(&id.to_string()), "{frame}");
        let keys: Vec<String> = session.state.lock().await.queries.keys().cloned().collect();
        assert_eq!(keys, [q.to_string()]);

        // and the subscription keeps receiving later ones
        let tx_id = set_rank(&db, app_id, &items, id, 42).await;
        enqueue(&state, app_id, tx_id);
        let frame = next_frame(&mut frames).await;
        assert_eq!(frame["op"], "refresh-ok", "{frame}");
        assert_eq!(frame["processed-tx-id"], tx_id);
        worker_done(&state, app_id).await;
        assert!(frames.try_recv().is_err());
    }

    #[tokio::test]
    async fn a_subscription_survives_an_outage_during_recomputation() {
        survives_outage(true, true).await;
    }

    #[tokio::test]
    async fn a_subscription_survives_an_outage_while_loading_attrs() {
        survives_outage(true, false).await;
    }

    #[tokio::test]
    async fn a_subscription_survives_an_outage_while_loading_rules() {
        survives_outage(false, true).await;
    }

    /// Postgres reports a restart to an open connection as a database error
    /// of its own (57P01), not as an I/O error.
    #[tokio::test]
    async fn a_terminated_backend_is_transient() {
        let db = bootstrapped_state().await;
        let e = sqlx::query("SELECT pg_terminate_backend(pg_backend_pid())")
            .execute(&db.pool)
            .await
            .unwrap_err();
        let e = InstantError::from(e);
        assert_eq!(e.message, "SQL Exception: admin-shutdown");
        assert!(e.transient);
    }

    /// An outage that outlasts the retries ends like any failed refresh: one
    /// `error` frame, the query unsubscribed, the worker finished.
    #[tokio::test]
    async fn an_outage_longer_than_the_retries_unsubscribes() {
        let db = bootstrapped_state().await;
        let (app_id, items) = items_app(&db).await;
        let (proxy, state) = FlakyDb::start().await;
        let (session, mut frames) = subscribe(&state, app_id, true, &[json!({"items": {}})]).await;
        service::load_attrs(&state, app_id).await.expect("attrs");

        proxy.set_up(false);
        let tx_id = set_rank(&db, app_id, &items, Uuid::new_v4(), 1).await;
        enqueue(&state, app_id, tx_id);
        proxy.retrying().await;
        let frame = next_frame(&mut frames).await;
        assert_eq!(frame["op"], "error", "{frame}");
        assert_eq!(frame["original-event"]["op"], "refresh");
        assert!(frame.get("transient").is_none());
        worker_done(&state, app_id).await;
        assert!(session.state.lock().await.queries.is_empty());
        assert!(frames.try_recv().is_err());
    }

    /// A query that can't succeed (ordering by an attr without an index)
    /// fails at once and takes only itself down.
    #[tokio::test]
    async fn an_invalid_query_still_unsubscribes_without_a_retry() {
        let state = bootstrapped_state().await;
        let (app_id, items) = items_app(&state).await;
        let good = json!({"items": {}});
        let bad = json!({"items": {"$": {"order": {"rank": "asc"}}}});
        let (session, mut frames) =
            subscribe(&state, app_id, true, &[good.clone(), bad.clone()]).await;

        let tx_id = set_rank(&state, app_id, &items, Uuid::new_v4(), 1).await;
        let started = Instant::now();
        enqueue(&state, app_id, tx_id);
        let frame = next_frame(&mut frames).await;
        assert!(started.elapsed() < Duration::from_secs(5));
        assert_eq!(frame["op"], "error", "{frame}");
        assert_eq!(frame["type"], "validation-failed", "{frame}");
        worker_done(&state, app_id).await;
        let keys: Vec<String> = session.state.lock().await.queries.keys().cloned().collect();
        assert_eq!(keys, [good.to_string()]);
    }

    /// A session that closes during an outage is let go after the current
    /// pause, not held for the rest of the schedule.
    #[tokio::test]
    async fn a_session_closed_during_an_outage_ends_the_retries() {
        let db = bootstrapped_state().await;
        let (app_id, items) = items_app(&db).await;
        let (proxy, state) = FlakyDb::start().await;
        let (session, frames) = subscribe(&state, app_id, true, &[json!({"items": {}})]).await;
        service::load_attrs(&state, app_id).await.expect("attrs");

        proxy.set_up(false);
        let tx_id = set_rank(&db, app_id, &items, Uuid::new_v4(), 1).await;
        enqueue(&state, app_id, tx_id);
        proxy.retrying().await;
        let started = Instant::now();
        state.drop_session(session.id);
        drop(frames);
        let session = {
            let weak = Arc::downgrade(&session);
            drop(session);
            weak
        };
        worker_done(&state, app_id).await;
        assert!(started.elapsed() < Duration::from_secs(5));
        assert!(session.upgrade().is_none(), "the closed session leaked");
        assert!(state.sessions_for_app(app_id).is_empty());
    }
}
