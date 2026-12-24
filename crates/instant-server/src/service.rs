//! Shared query/transact services used by the ws session and HTTP routes.

use std::sync::Arc;

use instant_core::attr::AttrMap;
use instant_core::error::{InstantError, Result};
use instant_core::instaql::{self, QueryCtx, QueryResult};
use instant_core::perms::Rules;
use instant_core::topics::QueryTopics;
use instant_core::tx::{self, TxOptions, TxReport};
use serde_json::{json, Value};
use sqlx::Row;
use uuid::Uuid;

use crate::server_triggers::TriggerSet;
use crate::state::AppState;

pub struct AppRow {
    pub id: Uuid,
    pub title: String,
    pub status: String,
}

pub async fn get_app(state: &AppState, app_id: Uuid) -> Result<AppRow> {
    let row = sqlx::query(
        "SELECT id, title, status FROM apps WHERE id = $1 AND deletion_marked_at IS NULL",
    )
    .bind(app_id)
    .fetch_optional(&state.pool)
    .await
    .map_err(InstantError::from)?
    // legacy app-model/get-by-id! (model/app.clj:107-110)
    .ok_or_else(|| InstantError::record_not_found_args("app", json!({"id": app_id})))?;
    Ok(AppRow {
        id: row.get("id"),
        title: row.get("title"),
        status: row.get("status"),
    })
}

/// App status cache safety net (a missed `instant_app_status` NOTIFY heals
/// within this window).
const APP_STATUS_CACHE_TTL: std::time::Duration = std::time::Duration::from_secs(30);

/// Current `apps.status`, from the per-app cache. Legacy caches the whole
/// app row and evicts it from the WAL feed; here the `apps` trigger's NOTIFY
/// updates the cache (see `ensure_server_tables` / invalidator).
pub async fn app_status(state: &AppState, app_id: Uuid) -> Result<String> {
    if let Some(entry) = state.app_status_cache.get(&app_id) {
        if entry.1.elapsed() < APP_STATUS_CACHE_TTL {
            return Ok(entry.0.clone());
        }
    }
    let status = get_app(state, app_id).await?.status;
    set_app_status(state, app_id, status.clone());
    Ok(status)
}

pub fn set_app_status(state: &AppState, app_id: Uuid, status: String) {
    state
        .app_status_cache
        .insert(app_id, (status, std::time::Instant::now()));
}

/// Write `apps.status` and tell the app's sessions. With the Postgres bus the
/// `rust_app_status_trigger` row trigger announces a real change; with the
/// local bus (`INSTANT_BUS=local`) this publishes the same message, and like
/// the trigger only when the status actually changed.
pub async fn write_app_status(state: &AppState, app_id: Uuid, status: &str) -> Result<()> {
    let before: Option<String> = if state.cfg.bus_local {
        sqlx::query("SELECT status::text AS status FROM apps WHERE id = $1")
            .bind(app_id)
            .fetch_optional(&state.pool)
            .await?
            .map(|r| r.get("status"))
    } else {
        None
    };
    sqlx::query("UPDATE apps SET status = $1 WHERE id = $2")
        .bind(status)
        .bind(app_id)
        .execute(&state.pool)
        .await?;
    set_app_status(state, app_id, status.to_string());
    if before.as_deref().is_some_and(|b| b != status) {
        state.publish_row_change(
            "instant_app_status",
            json!({"app_id": app_id, "status": status}),
        );
    }
    Ok(())
}

/// A route wrote the app's `rules` row. With the Postgres bus the
/// `rust_rules_trigger` row trigger tells every node; with the local bus this
/// publishes the same message (see AppState::publish_row_change).
pub fn rules_written(state: &AppState, app_id: Uuid) {
    state.publish_row_change("instant_rules", json!({"app_id": app_id}));
}

/// Legacy `assert-read-allowed!` (instaql.clj:1817): queries against a
/// disabled app fail with `app-disabled`.
pub async fn assert_read_allowed(state: &AppState, app_id: Uuid) -> Result<()> {
    let status = app_status(state, app_id).await?;
    match tx::read_gate_error(&status) {
        Some(e) => Err(e),
        None => Ok(()),
    }
}

/// Attr cache safety net: entries older than this are reloaded even without
/// an invalidation, so a missed NOTIFY (listener reconnect) self-heals.
const ATTR_CACHE_TTL: std::time::Duration = std::time::Duration::from_secs(60);

/// App attr catalog, served from the per-app cache (issue #11). Every query,
/// transact and refresh used to hit Postgres for this; now only the first
/// load per app and reloads after an `attrs_changed` transaction do.
///
/// Concurrency: a load that started before an invalidation must not be
/// cached after it (it may have read the pre-change catalog), so each entry
/// records the invalidation generation observed before its SELECT and is
/// only installed if that generation is still current.
pub async fn load_attrs(state: &AppState, app_id: Uuid) -> Result<Arc<AttrMap>> {
    if let Some(entry) = state.attr_cache.get(&app_id) {
        if entry.loaded_at.elapsed() < ATTR_CACHE_TTL {
            crate::metrics::METRICS.attr_cache_hits_total.inc();
            return Ok(entry.attrs.clone());
        }
    }
    crate::metrics::METRICS.attr_cache_misses_total.inc();
    let generation = attr_generation(state, app_id);
    let attrs = Arc::new(instant_core::attr::get_by_app_id(&state.pool, app_id).await?);
    if attr_generation(state, app_id) == generation {
        state.attr_cache.insert(
            app_id,
            crate::state::AttrCacheEntry {
                attrs: attrs.clone(),
                loaded_at: std::time::Instant::now(),
            },
        );
    }
    Ok(attrs)
}

pub fn attr_generation(state: &AppState, app_id: Uuid) -> u64 {
    state.attr_gen.get(&app_id).map(|g| *g).unwrap_or(0)
}

/// Drop the cached catalog for an app (its attrs changed, locally or on
/// another node).
pub fn invalidate_attrs(state: &AppState, app_id: Uuid) {
    *state.attr_gen.entry(app_id).or_insert(0) += 1;
    state.attr_cache.remove(&app_id);
}

/// What an add-query reads before it runs: the app's permission rules (when
/// the session is not admin) and the watermark the result is tagged with,
/// the app's newest tx id and the current ISN. A node on the local bus may
/// be far from its database, every statement a network round trip, so there
/// all three come from one statement; otherwise they are the three reads
/// they always were, in the same order.
pub async fn query_preamble(
    state: &AppState,
    app_id: Uuid,
    need_rules: bool,
) -> Result<(Option<Rules>, i64, Value)> {
    if state.cfg.bus_local {
        let row = sqlx::query(
            "SELECT coalesce(max(id), 0) AS n,
                    '0/' || pg_current_wal_lsn()::text AS isn,
                    (SELECT code FROM rules WHERE app_id = $1) AS code
               FROM transactions WHERE app_id = $1",
        )
        .bind(app_id)
        .fetch_one(&state.pool)
        .await;
        // pg_current_wal_lsn can be refused (a standby, a restricted role);
        // the separate reads below tolerate that
        if let Ok(row) = row {
            let rules = need_rules.then(|| Rules {
                code: row.get::<Option<Value>, _>("code").unwrap_or(Value::Null),
            });
            return Ok((rules, row.get("n"), Value::String(row.get("isn"))));
        }
    }
    let rules = if need_rules {
        let mut conn = state.pool.acquire().await.map_err(InstantError::from)?;
        Some(Rules::load(&mut conn, app_id).await?)
    } else {
        None
    };
    let tx_id = max_tx_id(state, app_id).await?;
    Ok((rules, tx_id, current_isn(state).await))
}

/// A repeatable-read, read-only transaction: one snapshot for a query and
/// the permission checks that follow it. On the local bus the isolation
/// level rides on the BEGIN, saving a round trip.
pub async fn begin_snapshot(state: &AppState) -> Result<sqlx::PgTransaction<'static>> {
    if state.cfg.bus_local {
        return state
            .pool
            .begin_with("BEGIN ISOLATION LEVEL REPEATABLE READ, READ ONLY")
            .await
            .map_err(InstantError::from);
    }
    let mut tx = state.pool.begin().await.map_err(InstantError::from)?;
    sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
        .execute(&mut *tx)
        .await
        .map_err(InstantError::from)?;
    Ok(tx)
}

pub async fn max_tx_id(state: &AppState, app_id: Uuid) -> Result<i64> {
    let row = sqlx::query("SELECT coalesce(max(id), 0) AS n FROM transactions WHERE app_id = $1")
        .bind(app_id)
        .fetch_one(&state.pool)
        .await
        .map_err(InstantError::from)?;
    Ok(row.get("n"))
}

/// Current ISN in the legacy wire format `"{slotNumHex}/{pgLSN}"` (see
/// LEGACY server instant/isn.clj — slot-num is a failover counter, always 0
/// here; the LSN part is the Postgres WAL position). Clients never read it,
/// but legacy attaches it to transact-ok / add-query-ok / refresh-ok, and the
/// monotonicity invariant (refresh isn >= transact isn) holds because the WAL
/// LSN only grows.
pub async fn current_isn(state: &AppState) -> Value {
    match sqlx::query("SELECT '0/' || pg_current_wal_lsn()::text AS isn")
        .fetch_one(&state.pool)
        .await
    {
        Ok(row) => Value::String(row.get("isn")),
        Err(_) => Value::Null,
    }
}

/// Auth context for permission checks.
#[derive(Debug, Clone, Default)]
pub struct PermsCtx {
    pub admin: bool,
    pub user_id: Option<Uuid>,
    pub user_map: Option<Value>,
    pub rule_params: Option<Value>,
    /// `request.ip` / `request.origin` for rules (legacy `*request-info*`):
    /// the ws upgrade's or HTTP request's headers
    pub ip: Option<String>,
    pub origin: Option<String>,
    /// legacy `show-cel-errors?`: set on the perms-check sandbox routes
    pub show_cel_errors: bool,
}

impl PermsCtx {
    /// The rule-evaluation request context, with the pool for rate limits.
    pub fn request_ctx(&self, state: &AppState) -> instant_core::perms::RequestCtx {
        instant_core::perms::RequestCtx {
            ip: self.ip.clone(),
            origin: self.origin.clone(),
            pool: Some(state.pool.clone()),
            show_cel_errors: self.show_cel_errors,
        }
    }

    pub fn auth_ctx(&self, state: &AppState) -> instant_core::perms::AuthCtx {
        instant_core::perms::AuthCtx {
            user_id: self.user_id,
            user_map: self.user_map.clone(),
            request: self.request_ctx(state),
        }
    }
}

pub async fn run_query(
    state: &AppState,
    app_id: Uuid,
    attrs: &AttrMap,
    perms: &PermsCtx,
    q: &Value,
) -> Result<QueryResult> {
    Ok(run_query_full(state, app_id, attrs, perms, q, None)
        .await?
        .result)
}

/// A query result plus the invalidation topics derived from it.
pub struct QueryOutcome {
    pub result: QueryResult,
    pub topics: QueryTopics,
}

/// Runs a query and derives its invalidation topics (instant_core::topics).
/// `rules` lets a refresh batch load the app's rules once instead of once
/// per query; None loads them here for non-admin contexts.
#[tracing::instrument(level = "debug", skip_all, fields(app_id = %app_id))]
pub async fn run_query_full(
    state: &AppState,
    app_id: Uuid,
    attrs: &AttrMap,
    perms: &PermsCtx,
    q: &Value,
    rules: Option<&Rules>,
) -> Result<QueryOutcome> {
    run_query_full_with_options(
        state,
        app_id,
        attrs,
        perms,
        q,
        rules,
        instaql::QueryOptions::default(),
    )
    .await
}

/// Refresh-path variant of [`run_query_full`]: an id-less entity reached
/// only through a link/where path is not admitted to a registered session.
/// Legacy's where patterns stand alone, so a link step alone can create such
/// an entity and a full query sees it, but a session only learns about new
/// entities through the id attr's invalidation topic. Keeping those nested
/// where rows would leave the subscription stale forever. Direct scalar
/// matches stay: an update that races a delete can legitimately leave
/// `[e, v, value]`, and the session must track it (fuzz-race).
#[allow(clippy::too_many_arguments)]
pub async fn run_refresh_query_full(
    state: &AppState,
    app_id: Uuid,
    attrs: &AttrMap,
    perms: &PermsCtx,
    q: &Value,
    rules: Option<&Rules>,
) -> Result<QueryOutcome> {
    run_query_full_with_options(
        state,
        app_id,
        attrs,
        perms,
        q,
        rules,
        instaql::QueryOptions {
            include_idless: true,
            idless_scalar_only: true,
        },
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn run_query_full_with_options(
    state: &AppState,
    app_id: Uuid,
    attrs: &AttrMap,
    perms: &PermsCtx,
    q: &Value,
    rules: Option<&Rules>,
    opts: instaql::QueryOptions,
) -> Result<QueryOutcome> {
    let started = std::time::Instant::now();
    let rule_params = q.get("$$ruleParams").cloned();
    let ctx = QueryCtx {
        app_id,
        attrs,
        admin: perms.admin,
    };
    // One repeatable-read snapshot for the datalog query and the permission
    // checks that follow it. They are separate statements (and the entity
    // fetch re-reads an entity the view rule needs), so a delete committing
    // between them would leave the result holding an entity whose row is gone;
    // the view rule would then evaluate against a null path and fail the whole
    // refresh. A refresh racing a `$files` delete could remove the
    // subscription this way (fuzz-storage seed 202).
    let mut tx = begin_snapshot(state).await?;
    let mut result = instaql::query_with_options(&mut tx, &ctx, q, opts).await?;
    // Topics come from the pre-permissions result: an entity hidden by a
    // view rule is still tracked, so a write that makes it visible refreshes.
    let parsed_forms = instaql::parse_query(q).ok();
    let mut topics = match &parsed_forms {
        Some(forms) => instant_core::topics::query_topics(attrs, forms, &result),
        None => QueryTopics::catch_all(),
    };
    if !perms.admin {
        let loaded;
        let rules = match rules {
            Some(r) => r,
            None => {
                loaded = Rules::load(&mut tx, app_id).await?;
                &loaded
            }
        };
        let auth = perms.auth_ctx(state);
        let filter = instant_core::perms::PermsFilter {
            rules,
            auth: &auth,
            rule_params: rule_params
                .or(perms.rule_params.clone())
                .unwrap_or(json!({})),
        };
        // view / field rules see the whole entity even under a `fields`
        // projection (instaql.clj:1956-2007), so the parsed forms ride along.
        // The checks' lookups (entity maps, data.ref / auth.ref hops) add
        // their topics: legacy records them through the reactive
        // datalog-query-fn (cel.clj prefetch-data-refs, reactive/query.clj
        // datalog-query-reactive!), so a write to a ref target refreshes
        // the query and a write elsewhere doesn't (issue #59).
        let mut lookups = instant_core::topics::LookupTopics::default();
        filter
            .filter_with_forms_tracked(
                &mut tx,
                app_id,
                attrs,
                &mut result,
                parsed_forms.as_deref().unwrap_or(&[]),
                Some(&mut lookups),
            )
            .await?;
        topics.merge_lookups(lookups);
    }
    tx.commit().await.map_err(InstantError::from)?;
    inject_file_urls(state, app_id, attrs, q, &mut result);
    crate::metrics::METRICS.query_seconds.observe_since(started);
    Ok(QueryOutcome { result, topics })
}

/// $files entities get a synthetic `url` triple (legacy
/// transform-$files-result, instaql.clj:1073-1081): `url` is added unless a
/// `fields` projection leaves it out, and the stored `location-id` triple is
/// kept unless `fields` is present and does not name it.
fn inject_file_urls(
    state: &AppState,
    app_id: Uuid,
    attrs: &AttrMap,
    q: &Value,
    result: &mut QueryResult,
) {
    let loc_attr = instant_core::system_catalog::attr_id("$files", "location-id");
    let url_attr = instant_core::system_catalog::attr_id("$files", "url");
    let forms = instaql::parse_query(q).unwrap_or_default();
    fn walk(
        node: &mut instant_core::instaql::EntityNode,
        form: Option<&instaql::Form>,
        state: &AppState,
        app_id: Uuid,
        loc_attr: Uuid,
        url_attr: Uuid,
    ) {
        if node.etype == "$files" {
            let fields = form.and_then(|f| f.opts.fields.as_ref());
            let wants = |label: &str| {
                fields
                    .map(|fs| fs.iter().any(|f| f == label))
                    .unwrap_or(true)
            };
            let loc = node
                .triples
                .iter()
                .find(|t| t.a == loc_attr)
                .and_then(|t| t.v.as_str().map(|s| s.to_string()));
            if let (Some(loc), true) = (loc, wants("url")) {
                let t0 = node.triples.first().map(|t| t.t).unwrap_or(0);
                let url = crate::storage::download_url(state, app_id, &loc);
                node.triples.push(instant_core::instaql::TripleOut {
                    e: node.eid,
                    a: url_attr,
                    v: serde_json::Value::String(url),
                    t: t0,
                });
            }
            if !wants("location-id") {
                node.triples.retain(|t| t.a != loc_attr);
            }
        }
        for c in &mut node.children {
            let child_form = form.and_then(|f| f.children.iter().find(|cf| cf.k == c.k));
            for e in &mut c.entities {
                walk(e, child_form, state, app_id, loc_attr, url_attr);
            }
        }
    }
    let _ = attrs;
    for form in &mut result.forms {
        let parsed = forms.iter().find(|f| f.k == form.k);
        for e in &mut form.entities {
            walk(e, parsed, state, app_id, loc_attr, url_attr);
        }
    }
}

/// Runs tx-steps for an app: perms checks (unless admin), commit, notify.
#[tracing::instrument(level = "debug", skip_all, fields(app_id = %app_id))]
pub async fn run_transact(
    state: &Arc<AppState>,
    app_id: Uuid,
    perms: &PermsCtx,
    tx_steps: &Value,
) -> Result<TxReport> {
    let started = std::time::Instant::now();
    let steps = tx::parse_tx_steps(tx_steps)?;
    crate::usage::check_transact(state, app_id, &steps)?;
    // Two txs locking overlapping rows can still deadlock (or, at a stricter
    // isolation level, fail to serialize) despite the ordered writes; legacy
    // surfaces that as a 500 sql-exception (issue #53). Nothing was
    // committed, so run the whole DB transaction again a few times first.
    let mut attempt = 1;
    let report = loop {
        match transact_once(state, app_id, perms, steps.clone()).await {
            Err(e) if e.is_tx_conflict() && attempt < TX_CONFLICT_ATTEMPTS => {
                tracing::warn!(%app_id, attempt, "transact hit {}, retrying", e.message);
                let jitter = rand::Rng::gen_range(&mut rand::thread_rng(), 0..10 * attempt);
                tokio::time::sleep(std::time::Duration::from_millis(jitter)).await;
                attempt += 1;
            }
            res => break res?,
        }
    };
    crate::metrics::METRICS
        .transact_seconds
        .observe_since(started);
    Ok(report)
}

/// Tries per transact before a deadlock / serialization failure reaches the
/// client.
const TX_CONFLICT_ATTEMPTS: u64 = 5;

/// One attempt of [`run_transact`]: the DB transaction through commit and its
/// announcement.
async fn transact_once(
    state: &Arc<AppState>,
    app_id: Uuid,
    perms: &PermsCtx,
    steps: Vec<tx::TxStep>,
) -> Result<TxReport> {
    let mut attrs = (*load_attrs(state, app_id).await?).clone();
    let mut dbtx = state.pool.begin().await.map_err(InstantError::from)?;
    // legacy runs every statement under a 30s query timeout (jdbc/sql.clj
    // *query-timeout-seconds*); a cancelled one is `timeout` (57014)
    let row = sqlx::query(
        "SELECT pg_backend_pid() AS pid, txid_current() AS xid,
                set_config('statement_timeout', $1, true)",
    )
    .bind(query_timeout().as_millis().to_string())
    .fetch_one(&mut *dbtx)
    .await
    .map_err(InstantError::from)?;
    let mut cancel = CancelOnDrop {
        pool: state.pool.clone(),
        backend: Some((row.get("pid"), row.get("xid"))),
    };
    // an attempt that returns (Ok or Err) has nothing in flight; only a drop
    // mid-await leaves a statement running
    let res: Result<(TxReport, bool)> = async {
        tx::assert_write_allowed(&mut dbtx, app_id).await?;

        let report = if perms.admin {
            tx::transact(
                &mut dbtx,
                app_id,
                &mut attrs,
                steps,
                &TxOptions {
                    admin: true,
                    ..TxOptions::default()
                },
            )
            .await?
        } else {
            let rules = instant_core::perms::Rules::load(&mut dbtx, app_id).await?;
            let auth = perms.auth_ctx(state);
            instant_core::perms::permissioned_transact(
                &mut dbtx,
                app_id,
                &mut attrs,
                steps,
                &rules,
                &auth,
                perms.rule_params.as_ref().unwrap_or(&json!({})),
            )
            .await?
        };

        let queued =
            crate::webhooks::queue_events(state, &mut dbtx, app_id, &attrs, &report).await?;
        Ok((report, queued))
    }
    .await;
    // past this point the tx is only committed or rolled back
    cancel.backend = None;
    let (report, queued) = res?;
    commit_and_announce(state, dbtx, app_id, TxNotice::from(&report), queued).await?;
    Ok(report)
}

/// Commits a transact and announces it ([`notify_tx`], the webhook delivery
/// wake-up) as one unit on a task of its own. The caller's future can be
/// dropped at any await: the ws handle-receive timeout drops the handler, an
/// HTTP client hanging up drops its request. A COMMIT Postgres has already
/// been sent still completes, so awaiting it on the caller's future left a
/// committed tx nobody was told about: live queries on every node (and, for
/// a schema change, their attr caches) kept the old data until some later tx
/// touched them (webhookfuzz seed 104075, run 49953898886: the runner's disk
/// held a COMMIT past the 5s timeout). Legacy can't lose it: its invalidator
/// reads commits from the WAL, whatever became of the handler.
pub async fn commit_and_announce(
    state: &AppState,
    dbtx: sqlx::Transaction<'static, sqlx::Postgres>,
    app_id: Uuid,
    notice: TxNotice,
    webhooks_queued: bool,
) -> Result<()> {
    let state = state.shared();
    let commit = tokio::spawn(async move {
        dbtx.commit().await.map_err(InstantError::from)?;
        notify_tx(&state, app_id, &notice).await;
        if webhooks_queued {
            state.webhook_notify.notify_one();
        }
        Ok(())
    });
    match commit.await {
        Ok(res) => res,
        Err(e) => match e.try_into_panic() {
            Ok(panic) => std::panic::resume_unwind(panic),
            // the runtime is shutting down
            Err(e) => Err(InstantError::new(
                "unknown",
                500,
                format!("commit interrupted: {e}"),
                None,
            )),
        },
    }
}

/// Cancels the statement a transact attempt is still running when the
/// attempt is dropped unfinished (the ws handle-receive timeout drops the
/// handler). Otherwise the backend keeps waiting on row locks while holding
/// the tx's own, up to the 30s statement timeout, and every tx queued behind
/// them times out too. Legacy cancels in-progress statements on that timeout
/// (session.clj:1171 `sql/cancel-in-progress`). Matching the xid as well as
/// the pid means a pooled connection that has moved on to another tx is
/// never cancelled.
struct CancelOnDrop {
    pool: sqlx::PgPool,
    /// (backend pid, txid_current()) while the tx is open
    backend: Option<(i32, i64)>,
}

impl Drop for CancelOnDrop {
    fn drop(&mut self) {
        let Some((pid, xid)) = self.backend.take() else {
            return;
        };
        let pool = self.pool.clone();
        crate::state::spawn_from_drop(async move {
            let _ = sqlx::query(
                "SELECT pg_cancel_backend(pid) FROM pg_stat_activity
                 WHERE pid = $1 AND backend_xid::text::bigint = $2 % 4294967296",
            )
            .bind(pid)
            .bind(xid)
            .execute(&pool)
            .await;
        });
    }
}

/// Legacy's per-statement query timeout (`INSTANT_QUERY_TIMEOUT_SECS`,
/// default 30, jdbc/sql.clj `*query-timeout-seconds*`).
pub fn query_timeout() -> std::time::Duration {
    static SECS: std::sync::OnceLock<u64> = std::sync::OnceLock::new();
    std::time::Duration::from_secs(*SECS.get_or_init(|| {
        std::env::var("INSTANT_QUERY_TIMEOUT_SECS")
            .ok()
            .and_then(|s| s.parse().ok())
            .filter(|n| *n > 0)
            .unwrap_or(30)
    }))
}

/// Server-internal transact (system catalog writes for auth flows).
pub async fn run_system_transact(
    state: &AppState,
    app_id: Uuid,
    tx_steps: &Value,
) -> Result<TxReport> {
    let steps = tx::parse_tx_steps(tx_steps)?;
    let mut attrs = (*load_attrs(state, app_id).await?).clone();
    let mut dbtx = state.pool.begin().await.map_err(InstantError::from)?;
    let report = tx::transact(
        &mut dbtx,
        app_id,
        &mut attrs,
        steps,
        &TxOptions {
            allow_system_catalog_writes: true,
            admin: true,
        },
    )
    .await?;
    let queued = crate::webhooks::queue_events(state, &mut dbtx, app_id, &attrs, &report).await?;
    commit_and_announce(state, dbtx, app_id, TxNotice::from(&report), queued).await?;
    Ok(report)
}

/// What the invalidator needs to know about a committed tx.
pub struct TxNotice {
    pub tx_id: i64,
    /// the attr catalog changed in any way: drop attr caches
    pub attrs_changed: bool,
    /// legacy `schema-changes-require-refreshing-sessions?` (attr inserts /
    /// deletes, ident changes): refresh every session of the app
    pub schema_changed: bool,
    /// every query is stale (a blob attr was restored)
    pub requery_all: bool,
    /// attrs whose rows changed: queries mentioning them are refreshed
    /// (legacy topics-for-attr-upsert)
    pub changed_attrs: Vec<Uuid>,
    /// a `$files` entity was added, updated or deleted. File rows are linked
    /// to every `$files` query (id/path membership), so those queries are
    /// always refreshed even if a derived topic misses the write (e.g. a
    /// lookup-created path/id triple).
    pub files_changed: bool,
}

impl From<&instant_core::tx::TxReport> for TxNotice {
    fn from(r: &instant_core::tx::TxReport) -> Self {
        TxNotice {
            tx_id: r.tx_id,
            attrs_changed: r.attrs_changed,
            schema_changed: r.schema_changed,
            requery_all: r.requery_all,
            changed_attrs: r.changed_attrs.clone(),
            files_changed: r
                .created
                .iter()
                .chain(r.deleted.iter())
                .chain(r.touched.iter())
                .any(|(_, etype)| etype == "$files"),
        }
    }
}

/// Announce a committed tx to every node (including this one). The payload
/// carries the [`TxNotice`] fields (attr caches are dropped before the
/// refresh runs) and the commit timestamp (ms) for NOTIFY-lag metrics.
pub async fn notify_tx(state: &AppState, app_id: Uuid, notice: &TxNotice) {
    let TxNotice {
        tx_id,
        attrs_changed,
        schema_changed,
        requery_all,
        changed_attrs,
        files_changed,
    } = notice;
    if *attrs_changed {
        // Local requests racing the NOTIFY must not serve the old catalog.
        invalidate_attrs(state, app_id);
    }
    let payload = json!({
        "app_id": app_id,
        "tx_id": tx_id,
        "attrs_changed": attrs_changed,
        "schema_changed": schema_changed,
        "requery_all": requery_all,
        "changed_attrs": changed_attrs,
        "files_changed": files_changed,
        "ts": chrono::Utc::now().timestamp_millis(),
    });
    if std::env::var_os("INSTANT_TRACE_REFRESH").is_some() {
        tracing::info!(
            target: "refresh_trace",
            %app_id, tx_id, attrs_changed, schema_changed, requery_all,
            files_changed, changed_attrs = ?changed_attrs,
            "tx notify"
        );
    }
    if state.publish_local("instant_tx", payload.clone()) {
        return;
    }
    let _ = sqlx::query("SELECT pg_notify('instant_tx', $1)")
        .bind(payload.to_string())
        .execute(&state.pool)
        .await;
}

/// Publish to a channel, spilling large payloads into a table.
pub async fn notify_json(state: &AppState, channel: &str, payload: Value) {
    if state.bus_tx.is_some() {
        state.publish_local(channel, payload);
        return;
    }
    let text = payload.to_string();
    let text = if text.len() > 7000 {
        let id = Uuid::new_v4();
        let ok = sqlx::query("INSERT INTO rust_spill (id, payload) VALUES ($1, $2)")
            .bind(id)
            .bind(&payload)
            .execute(&state.pool)
            .await
            .is_ok();
        if !ok {
            return;
        }
        json!({"spill": id}).to_string()
    } else {
        text
    };
    let _ = sqlx::query("SELECT pg_notify($1, $2)")
        .bind(channel)
        .bind(text)
        .execute(&state.pool)
        .await;
}

pub async fn resolve_spill(state: &AppState, payload: Value) -> Option<Value> {
    if let Some(id) = payload.get("spill").and_then(|s| s.as_str()) {
        let id = Uuid::parse_str(id).ok()?;
        let row = sqlx::query("SELECT payload FROM rust_spill WHERE id = $1")
            .bind(id)
            .fetch_optional(&state.pool)
            .await
            .ok()??;
        Some(row.get("payload"))
    } else {
        Some(payload)
    }
}

/// One-time schema bootstrap for the server's own coordination tables.
/// Resolve the signing secret when SERVER_SECRET isn't set: load the one
/// persisted in Postgres, or generate a random one and persist it. Storing it
/// in the shared database keeps every node signing identically and keeps
/// previously issued download URLs valid across restarts. Called under the
/// bootstrap advisory lock, so concurrent first boots don't race; the
/// ON CONFLICT + re-select is belt-and-braces on top of that.
pub async fn load_or_generate_secret(pool: &sqlx::PgPool) -> Result<String> {
    sqlx::query(
        "CREATE TABLE IF NOT EXISTS rust_server_config (
           key text PRIMARY KEY,
           value text NOT NULL,
           created_at timestamptz NOT NULL DEFAULT now())",
    )
    .execute(pool)
    .await
    .map_err(InstantError::from)?;
    let secret: String = {
        use rand::RngCore;
        let mut bytes = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut bytes);
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    };
    sqlx::query(
        "INSERT INTO rust_server_config (key, value) VALUES ('server_secret', $1)
         ON CONFLICT (key) DO NOTHING",
    )
    .bind(&secret)
    .execute(pool)
    .await
    .map_err(InstantError::from)?;
    let row = sqlx::query("SELECT value FROM rust_server_config WHERE key = 'server_secret'")
        .fetch_one(pool)
        .await
        .map_err(InstantError::from)?;
    Ok(row.get::<String, _>("value"))
}

/// Feeds `rust_tx_changes`. Statement-level triggers with transition tables:
/// one plpgsql call and one INSERT ... SELECT per statement instead of per
/// row. Postgres needs a trigger per event to name the transition tables.
const CAPTURE_TRIGGERS: TriggerSet = TriggerSet {
    table: "triples",
    function: r#"
CREATE OR REPLACE FUNCTION rust_capture_triple_change() RETURNS trigger AS $fn$
DECLARE txid_setting text;
BEGIN
  txid_setting := current_setting('instant.rust_tx_id', true);
  IF txid_setting IS NULL OR txid_setting = '' THEN
    RETURN NULL;
  END IF;
  IF TG_OP = 'INSERT' THEN
    INSERT INTO rust_tx_changes (tx_id, app_id, entity_id, attr_id, value, created_at, action)
    SELECT txid_setting::bigint, n.app_id, n.entity_id, n.attr_id, n.value, n.created_at, 'added'
    FROM new_rows n;
  ELSIF TG_OP = 'DELETE' THEN
    INSERT INTO rust_tx_changes (tx_id, app_id, entity_id, attr_id, value, created_at, action)
    SELECT txid_setting::bigint, o.app_id, o.entity_id, o.attr_id, o.value, o.created_at, 'removed'
    FROM old_rows o;
  ELSIF TG_OP = 'UPDATE' THEN
    -- values only change on cardinality-one rows (unique per e/a), which
    -- is how old and new rows pair up; flag-only updates log nothing.
    -- Legacy's WAL :update is one record (old identity, new columns);
    -- here it is a removed + added pair, and readers replay it by
    -- seq. Two statements, not one UNION ALL, so every removed row
    -- gets a lower seq than its added row by construction (issue #129).
    -- Values compare as text: jsonb equality ignores a number's scale
    -- (5.0 = 5), but clients read another token, so subscriptions
    -- must refresh (core fuzz seed 131581).
    INSERT INTO rust_tx_changes (tx_id, app_id, entity_id, attr_id, value, created_at, action)
    SELECT txid_setting::bigint, o.app_id, o.entity_id, o.attr_id, o.value, o.created_at, 'removed'
    FROM old_rows o
    JOIN new_rows n ON n.app_id = o.app_id AND n.entity_id = o.entity_id AND n.attr_id = o.attr_id
    WHERE n.ea AND n.value::text IS DISTINCT FROM o.value::text;
    INSERT INTO rust_tx_changes (tx_id, app_id, entity_id, attr_id, value, created_at, action)
    SELECT txid_setting::bigint, n.app_id, n.entity_id, n.attr_id, n.value, n.created_at, 'added'
    FROM old_rows o
    JOIN new_rows n ON n.app_id = o.app_id AND n.entity_id = o.entity_id AND n.attr_id = o.attr_id
    WHERE n.ea AND n.value::text IS DISTINCT FROM o.value::text;
  END IF;
  RETURN NULL;
END $fn$ LANGUAGE plpgsql
"#,
    triggers: &[
        (
            "rust_capture_ins",
            "AFTER INSERT ON triples REFERENCING NEW TABLE AS new_rows \
             FOR EACH STATEMENT EXECUTE FUNCTION rust_capture_triple_change()",
        ),
        (
            "rust_capture_upd",
            "AFTER UPDATE ON triples REFERENCING OLD TABLE AS old_rows NEW TABLE AS new_rows \
             FOR EACH STATEMENT EXECUTE FUNCTION rust_capture_triple_change()",
        ),
        (
            "rust_capture_del",
            "AFTER DELETE ON triples REFERENCING OLD TABLE AS old_rows \
             FOR EACH STATEMENT EXECUTE FUNCTION rust_capture_triple_change()",
        ),
    ],
    // the row-level trigger before #11
    retired: &["rust_capture_trigger"],
};

/// rules edits (dashboard route, CLI push, psql) invalidate every node's
/// add-query result cache for the app: cached results embed the rules' view
/// filtering (legacy evicts its rule cache off the WAL feed).
const RULES_TRIGGERS: TriggerSet = TriggerSet {
    table: "rules",
    function: r#"
CREATE OR REPLACE FUNCTION rust_notify_rules_changed() RETURNS trigger AS $fn$
BEGIN
  PERFORM pg_notify('instant_rules',
                    json_build_object('app_id', coalesce(NEW.app_id, OLD.app_id))::text);
  RETURN NULL;
END $fn$ LANGUAGE plpgsql
"#,
    triggers: &[(
        "rust_rules_trigger",
        "AFTER INSERT OR DELETE OR UPDATE ON rules \
         FOR EACH ROW EXECUTE FUNCTION rust_notify_rules_changed()",
    )],
    retired: &[],
};

/// apps.status flips push `app-status-changed` to every session of the app
/// (legacy: cache_evict.clj notify-app-status-changed off the WAL feed). A row
/// trigger catches direct SQL edits (dashboard, psql) like the WAL did.
const APP_STATUS_TRIGGERS: TriggerSet = TriggerSet {
    table: "apps",
    function: r#"
CREATE OR REPLACE FUNCTION rust_notify_app_status() RETURNS trigger AS $fn$
BEGIN
  PERFORM pg_notify('instant_app_status',
                    json_build_object('app_id', NEW.id, 'status', NEW.status)::text);
  RETURN NULL;
END $fn$ LANGUAGE plpgsql
"#,
    triggers: &[(
        "rust_app_status_trigger",
        "AFTER UPDATE OF status ON apps \
         FOR EACH ROW WHEN (old.status IS DISTINCT FROM new.status) \
         EXECUTE FUNCTION rust_notify_app_status()",
    )],
    retired: &[],
};

/// The server's own tables and triggers. Runs on every boot, under the
/// bootstrap advisory lock, while other nodes serve: once the database is up
/// to date nothing here takes a lock that waits for (and so holds up) writers.
pub async fn ensure_server_tables(pool: &sqlx::PgPool) -> Result<()> {
    sqlx::query(
        r#"
        CREATE UNLOGGED TABLE IF NOT EXISTS rust_presence (
          app_id uuid NOT NULL,
          room_id text NOT NULL,
          session_id uuid NOT NULL,
          user_json jsonb,
          data jsonb,
          node_id uuid NOT NULL,
          updated_at timestamptz NOT NULL DEFAULT now(),
          PRIMARY KEY (app_id, room_id, session_id)
        )"#,
    )
    .execute(pool)
    .await
    .map_err(InstantError::from)?;
    sqlx::query(
        "CREATE UNLOGGED TABLE IF NOT EXISTS rust_nodes (
           node_id uuid PRIMARY KEY,
           heartbeat_at timestamptz NOT NULL DEFAULT now())",
    )
    .execute(pool)
    .await
    .map_err(InstantError::from)?;
    sqlx::query(
        "CREATE UNLOGGED TABLE IF NOT EXISTS rust_spill (
           id uuid PRIMARY KEY,
           payload jsonb NOT NULL,
           created_at timestamptz NOT NULL DEFAULT now())",
    )
    .execute(pool)
    .await
    .map_err(InstantError::from)?;
    // per-tx triple change log for sync tables (replaces the legacy WAL feed)
    sqlx::query(
        "CREATE TABLE IF NOT EXISTS rust_tx_changes (
           tx_id bigint NOT NULL,
           app_id uuid NOT NULL,
           entity_id uuid NOT NULL,
           attr_id uuid NOT NULL,
           value jsonb NOT NULL,
           created_at bigint,
           action text NOT NULL,
           logged_at timestamptz NOT NULL DEFAULT now(),
           seq bigint GENERATED ALWAYS AS IDENTITY)",
    )
    .execute(pool)
    .await
    .map_err(InstantError::from)?;
    // `seq` is the change log's order (issue #129): readers replay a tx's
    // rows `ORDER BY seq`, never by ctid, because Postgres places rows
    // wherever the free-space map points (a later row can land on an earlier
    // page). A sequence only ever hands one session increasing values, and a
    // tx's rows are all written by its own session, so within a tx `seq` is
    // the order the trigger statements ran in. Tables created before the
    // column existed get it here: adding an identity column rewrites the
    // table once (it only holds the last hour of changes) and numbers the
    // existing rows. Both this and the index are looked up first because
    // `IF NOT EXISTS` locks the table before it finds nothing to do, and every
    // open transact has written to it.
    let (has_seq, has_index): (bool, bool) = sqlx::query_as(
        "SELECT EXISTS (SELECT 1 FROM pg_attribute
                         WHERE attrelid = 'rust_tx_changes'::regclass
                           AND attname = 'seq' AND NOT attisdropped),
                EXISTS (SELECT 1 FROM pg_index i JOIN pg_class c ON c.oid = i.indexrelid
                         WHERE i.indrelid = 'rust_tx_changes'::regclass
                           AND c.relname = 'rust_tx_changes_app_tx_idx')",
    )
    .fetch_one(pool)
    .await
    .map_err(InstantError::from)?;
    if !has_seq {
        sqlx::query(
            "ALTER TABLE rust_tx_changes
               ADD COLUMN seq bigint GENERATED ALWAYS AS IDENTITY",
        )
        .execute(pool)
        .await
        .map_err(InstantError::from)?;
    }
    if !has_index {
        sqlx::query(
            "CREATE INDEX rust_tx_changes_app_tx_idx
             ON rust_tx_changes (app_id, tx_id)",
        )
        .execute(pool)
        .await
        .map_err(InstantError::from)?;
    }
    CAPTURE_TRIGGERS.ensure(pool).await?;
    // `rateLimit.<name>.limit(key)` bucket state (instant_core::perms): one row
    // per bandwidth of a bucket, shared by every node (legacy: bucket4j in
    // Hazelcast backed by rate_limit_keys)
    sqlx::query(
        "CREATE TABLE IF NOT EXISTS rust_rate_limit_buckets (
           key uuid NOT NULL,
           idx int4 NOT NULL,
           tokens float8 NOT NULL,
           refilled_at timestamptz NOT NULL,
           updated_at timestamptz NOT NULL DEFAULT now(),
           PRIMARY KEY (key, idx))",
    )
    .execute(pool)
    .await
    .map_err(InstantError::from)?;
    RULES_TRIGGERS.ensure(pool).await?;
    APP_STATUS_TRIGGERS.ensure(pool).await?;
    Ok(())
}

#[cfg(test)]
mod change_capture_tests {
    use crate::test_support as ts;
    use serde_json::{json, Value};

    /// Core fuzz seed 131581 (scheduled run 49255438917): a number rewritten
    /// to an equal one of the other token kind (`0.0` -> `0`, `5.0` -> `5`)
    /// is a change clients can see, so the capture log, which decides what
    /// subscriptions refresh and what sync tables and webhooks report, must
    /// hold it. Rewriting the same token logs nothing.
    #[tokio::test]
    async fn a_rewrite_that_only_changes_a_numbers_token_kind_is_captured() {
        let state = ts::bootstrapped_state().await;
        let (app_id, items) = ts::items_app(&state).await;
        let e = uuid::Uuid::new_v4();
        let num =
            |text: &str| -> Value { instant_core::client_json::parse_client_json(text).unwrap() };
        ts::transact(
            &state,
            app_id,
            json!([
                ["add-triple", e, items.id, e],
                ["add-triple", e, items.rank, num("-0.0")]
            ]),
        )
        .await;
        // (what is written, the removed / added values logged for it)
        for (write, logged) in [
            ("-0", Some(("0.0", "0"))),
            ("0", None),
            ("5.0", Some(("0", "5.0"))),
            ("5.0", None),
            ("5", Some(("5.0", "5"))),
            (r#"{"n":[5.0]}"#, Some(("5", r#"{"n":[5.0]}"#))),
            (r#"{"n":[5]}"#, Some((r#"{"n":[5.0]}"#, r#"{"n":[5]}"#))),
        ] {
            let tx_id = ts::transact(
                &state,
                app_id,
                json!([["add-triple", e, items.rank, num(write)]]),
            )
            .await;
            let mut got: Vec<(String, String)> =
                ts::physical_order(&state.pool, app_id, tx_id, items.rank)
                    .await
                    .into_iter()
                    .map(|(action, v)| (action, v.to_string()))
                    .collect();
            got.sort_by(|a, b| b.0.cmp(&a.0));
            let want: Vec<(String, String)> = logged
                .map(|(old, new)| {
                    vec![
                        ("removed".to_string(), old.to_string()),
                        ("added".to_string(), new.to_string()),
                    ]
                })
                .unwrap_or_default();
            assert_eq!(got, want, "writing {write}");
        }
    }
}

#[cfg(test)]
mod attr_cache_tests {
    use super::*;
    use crate::test_support as ts;
    use serde_json::json;

    /// fuzz-schema seed 42 (main push run 46432478425). Legacy evicts its
    /// attr cache when its WAL reader decodes an attrs change, and Postgres
    /// lets logical decoding see a commit before it is visible to other
    /// snapshots, so a catalog load in that gap re-caches the pre-commit rows
    /// and nothing evicts them again: legacy kept `sch.complete` not required
    /// and let "retract required (must fail)" commit. This server drops the
    /// cache only after COMMIT returns, so a catalog loaded while an
    /// update-attr commit is still in flight is never served once the
    /// transact has returned.
    #[tokio::test]
    async fn a_catalog_loaded_during_an_attr_commit_is_not_served_after_it() {
        let state = ts::bootstrapped_state().await;
        let (app_id, items) = ts::items_app(&state).await;
        let required = |attrs: &AttrMap| attrs.get(&items.rank).expect("items.rank").is_required;
        assert!(!required(&load_attrs(&state, app_id).await.expect("load")));

        // hold this app's attrs-row commits open: a deferred trigger runs at COMMIT
        let func = format!("rust_test_slow_attr_commit_{}", app_id.simple());
        sqlx::query(&format!(
            "CREATE FUNCTION {func}() RETURNS trigger LANGUAGE plpgsql
             AS $$ BEGIN PERFORM pg_sleep(3); RETURN NULL; END $$"
        ))
        .execute(&state.pool)
        .await
        .expect("create slow-commit function");
        sqlx::query(&format!(
            "CREATE CONSTRAINT TRIGGER {func} AFTER UPDATE ON attrs
             DEFERRABLE INITIALLY DEFERRED FOR EACH ROW
             WHEN (NEW.app_id = '{app_id}') EXECUTE FUNCTION {func}()"
        ))
        .execute(&state.pool)
        .await
        .expect("create slow-commit trigger");

        let st = state.clone();
        let rank = items.rank;
        let flip = tokio::spawn(async move {
            run_system_transact(
                &st,
                app_id,
                &json!([["update-attr", {"id": rank, "required?": true}]]),
            )
            .await
        });
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        // the flip is waiting in COMMIT; another tx's notification drops the
        // cache and a request reloads it: that load still reads the old row
        invalidate_attrs(&state, app_id);
        let during = load_attrs(&state, app_id)
            .await
            .expect("load during commit");
        let flipped = flip.await.expect("join").map(|r| r.tx_id);
        let after = load_attrs(&state, app_id).await.expect("load after commit");

        sqlx::query(&format!("DROP TRIGGER {func} ON attrs"))
            .execute(&state.pool)
            .await
            .expect("drop slow-commit trigger");
        sqlx::query(&format!("DROP FUNCTION {func}()"))
            .execute(&state.pool)
            .await
            .expect("drop slow-commit function");

        flipped.expect("update-attr required");
        assert!(
            !required(&during),
            "a load while the flip is uncommitted reads the old catalog"
        );
        assert!(
            required(&after),
            "the catalog cached during the commit must not outlive the transact"
        );
    }
}

#[cfg(test)]
mod commit_announce_tests {
    use super::*;
    use crate::test_support as ts;
    use std::time::Duration;

    /// The next `instant_tx` payload for `app_id` (other tests share the
    /// database), or None when none arrives.
    async fn next_tx_notice(
        listener: &mut sqlx::postgres::PgListener,
        app_id: Uuid,
    ) -> Option<Value> {
        tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                let n = listener.recv().await.expect("recv");
                let payload: Value = serde_json::from_str(n.payload()).expect("payload");
                if payload["app_id"] == json!(app_id) {
                    return payload;
                }
            }
        })
        .await
        .ok()
    }

    /// webhookfuzz seed 104075 (scheduled run 49953898886): the runner's disk
    /// held a COMMIT past the 5s handle-receive timeout, which drops the
    /// handler. Postgres finished the commit, but nothing announced the tx,
    /// so live queries and attr caches kept the old data. Both transact paths
    /// are dropped here while their COMMIT is still running.
    #[tokio::test]
    async fn a_transact_dropped_during_its_commit_is_still_announced() {
        let state = ts::bootstrapped_state().await;
        let (app_id, items) = ts::items_app(&state).await;
        load_attrs(&state, app_id).await.expect("warm attr cache");

        // hold this app's commits open: a deferred trigger runs at COMMIT.
        // Like a WAL flush, it doesn't give way to a cancel request
        let func = format!("rust_test_slow_commit_{}", app_id.simple());
        sqlx::query(&format!(
            "CREATE FUNCTION {func}() RETURNS trigger LANGUAGE plpgsql
             AS $$ BEGIN
               BEGIN PERFORM pg_sleep(2);
               EXCEPTION WHEN query_canceled THEN PERFORM pg_sleep(1); END;
               RETURN NULL;
             END $$"
        ))
        .execute(&state.pool)
        .await
        .expect("create slow-commit function");
        sqlx::query(&format!(
            "CREATE CONSTRAINT TRIGGER {func} AFTER INSERT ON transactions
             DEFERRABLE INITIALLY DEFERRED FOR EACH ROW
             WHEN (NEW.app_id = '{app_id}') EXECUTE FUNCTION {func}()"
        ))
        .execute(&state.pool)
        .await
        .expect("create slow-commit trigger");

        let mut listener = sqlx::postgres::PgListener::connect_with(&state.pool)
            .await
            .expect("listener");
        listener.listen("instant_tx").await.expect("listen");
        let admin = PermsCtx {
            admin: true,
            ..PermsCtx::default()
        };
        let mut seen = vec![];
        for via in ["client", "system"] {
            let e = Uuid::new_v4();
            let label = Uuid::new_v4();
            // a row and a schema change, so the attr cache is at stake too
            let steps = json!([
                ["add-attr", {"id": label, "forward-identity": [Uuid::new_v4(), "items", via],
                  "value-type": "blob", "cardinality": "one", "unique?": false, "index?": false}],
                ["add-triple", e, items.id, e],
                ["add-triple", e, label, via]
            ]);
            let dropped = tokio::time::timeout(Duration::from_millis(700), async {
                match via {
                    "client" => run_transact(&state, app_id, &admin, &steps).await,
                    _ => run_system_transact(&state, app_id, &steps).await,
                }
            })
            .await
            .is_err();
            let notice = next_tx_notice(&mut listener, app_id).await;
            let stored: i64 =
                sqlx::query("SELECT count(*) AS n FROM triples WHERE app_id = $1 AND attr_id = $2")
                    .bind(app_id)
                    .bind(label)
                    .fetch_one(&state.pool)
                    .await
                    .expect("count")
                    .get("n");
            let cached = load_attrs(&state, app_id)
                .await
                .expect("attrs")
                .get(&label)
                .is_some();
            seen.push((via, dropped, stored, notice, cached));
        }

        drop(listener);
        sqlx::query(&format!("DROP TRIGGER {func} ON transactions"))
            .execute(&state.pool)
            .await
            .expect("drop slow-commit trigger");
        sqlx::query(&format!("DROP FUNCTION {func}()"))
            .execute(&state.pool)
            .await
            .expect("drop slow-commit function");

        for (via, dropped, stored, notice, cached) in seen {
            assert!(dropped, "{via}: the caller is dropped mid-commit");
            assert_eq!(stored, 1, "{via}: the commit went through");
            let notice = notice.unwrap_or_else(|| panic!("{via}: no tx notice"));
            assert_eq!(notice["attrs_changed"], json!(true), "{via}");
            assert!(cached, "{via}: the old catalog is not served any more");
        }
    }
}
