//! Streams: append-only text streams with live tailing (client
//! `Stream.ts`). Stream metadata lives in the $streams system namespace; bytes live
//! in the storage dir; live fan-out crosses nodes via pg NOTIFY.

use std::sync::Arc;

use instant_core::error::{InstantError, Result};
use instant_core::system_catalog as sc;
use serde_json::{json, Value};
use sqlx::Row;
use uuid::Uuid;

use crate::service;
use crate::state::{AppState, Session};

/// Legacy `ex/get-param!` error shapes (util/exception.clj:410-428).
fn param_missing_at(path: &[&str]) -> InstantError {
    InstantError::new(
        "param-missing",
        400,
        format!("Missing parameter: {}", json!(path)),
        Some(json!({"in": path})),
    )
}
fn param_malformed_at(path: &[&str], input: &Value) -> InstantError {
    InstantError::new(
        "param-malformed",
        400,
        format!("Malformed parameter: {}", json!(path)),
        Some(json!({"in": path, "original-input": input})),
    )
}

/// Legacy `get-param!` / `get-optional-param!` treat nil and false as absent
/// (util/exception.clj:421-439); everything else is passed to the coercer.
fn present_param<'a>(msg: &'a Value, key: &str) -> Option<&'a Value> {
    match msg.get(key) {
        None | Some(Value::Null) | Some(Value::Bool(false)) => None,
        Some(v) => Some(v),
    }
}

/// `string-util/coerce-non-blank-str`: numbers become their string form,
/// strings are trimmed and must not be blank, every other JSON type is
/// malformed.
fn coerce_non_blank_str(v: &Value) -> Option<String> {
    match v {
        Value::Number(n) => Some(n.to_string()),
        Value::String(s) if !s.trim().is_empty() => Some(s.trim().to_string()),
        _ => None,
    }
}

/// `uuid-util/coerce`: only a 36-character string is even attempted (uuid.clj:18-22).
fn coerce_uuid(v: &Value) -> Option<Uuid> {
    let s = v.as_str()?.trim();
    (s.len() == 36).then(|| Uuid::parse_str(s).ok()).flatten()
}

fn required_string(msg: &Value, key: &str) -> Result<String> {
    let v = present_param(msg, key).ok_or_else(|| param_missing_at(&[key]))?;
    coerce_non_blank_str(v).ok_or_else(|| param_malformed_at(&[key], v))
}

fn optional_string(msg: &Value, key: &str) -> Result<Option<String>> {
    match present_param(msg, key) {
        None => Ok(None),
        Some(v) => coerce_non_blank_str(v)
            .map(Some)
            .ok_or_else(|| param_malformed_at(&[key], v)),
    }
}

fn required_uuid(msg: &Value, key: &str) -> Result<Uuid> {
    let v = present_param(msg, key).ok_or_else(|| param_missing_at(&[key]))?;
    coerce_uuid(v).ok_or_else(|| param_malformed_at(&[key], v))
}

fn optional_uuid(msg: &Value, key: &str) -> Result<Option<Uuid>> {
    match present_param(msg, key) {
        None => Ok(None),
        Some(v) => coerce_uuid(v)
            .map(Some)
            .ok_or_else(|| param_malformed_at(&[key], v)),
    }
}

fn optional_done(msg: &Value) -> Result<bool> {
    match present_param(msg, "done") {
        None => Ok(false),
        Some(Value::Bool(b)) => Ok(*b),
        Some(v) => Err(param_malformed_at(&["done"], v)),
    }
}

fn optional_abort_reason(msg: &Value) -> Result<Option<String>> {
    match present_param(msg, "abort-reason") {
        None => Ok(None),
        Some(v) => coerce_non_blank_str(v)
            .map(Some)
            .ok_or_else(|| param_malformed_at(&["abort-reason"], v)),
    }
}

fn required_offset(msg: &Value) -> Result<i64> {
    let v = present_param(msg, "offset").ok_or_else(|| param_missing_at(&["offset"]))?;
    v.as_i64()
        .filter(|n| *n >= 0)
        .ok_or_else(|| param_malformed_at(&["offset"], v))
}

fn optional_offset(msg: &Value) -> Result<i64> {
    match present_param(msg, "offset") {
        None => Ok(0),
        Some(v) => v
            .as_i64()
            .filter(|n| *n >= 0)
            .ok_or_else(|| param_malformed_at(&["offset"], v)),
    }
}

fn required_chunks(msg: &Value) -> Result<Vec<String>> {
    let v = present_param(msg, "chunks").ok_or_else(|| param_missing_at(&["chunks"]))?;
    let Some(chunks) = v.as_array() else {
        return Err(param_malformed_at(&["chunks"], v));
    };
    chunks
        .iter()
        .map(|c| {
            c.as_str()
                .map(str::to_string)
                .ok_or_else(|| param_malformed_at(&["chunks"], v))
        })
        .collect()
}

/// `create` rule data (app_stream.clj:65-68): only the requested client id.
fn create_perm_data(client_id: &str) -> Value {
    json!({"clientId": client_id})
}

/// One live append as the fan-out sees it (from the `instant_stream` NOTIFY
/// payload): where its bytes sit in the stream, and which node's append
/// sequence it took, when the sending node records one.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct LiveAppend {
    pub offset: i64,
    pub len: i64,
    pub done: bool,
    pub aborted: bool,
    /// (node id, `stream_append_seq` taken once its bytes were stored)
    pub origin: Option<(Uuid, u64)>,
}

impl LiveAppend {
    fn from_payload(payload: &Value) -> LiveAppend {
        let origin = payload
            .get("node")
            .and_then(|v| v.as_str())
            .and_then(|s| Uuid::parse_str(s).ok())
            .zip(payload.get("seq").and_then(|v| v.as_u64()));
        LiveAppend {
            offset: payload.get("offset").and_then(|v| v.as_i64()).unwrap_or(0),
            len: payload
                .get("content")
                .and_then(|v| v.as_str())
                .map(|c| c.len() as i64)
                .unwrap_or(0),
            done: payload
                .get("done")
                .and_then(|v| v.as_bool())
                .unwrap_or(false),
            aborted: payload.get("abort_reason").is_some_and(|r| r.is_string()),
            origin,
        }
    }
}

/// One live stream reader on this node.
///
/// Legacy adds a reader's sink and takes its init snapshot in one `swap!` on
/// the stream object, and an append updates the buffer and reads the sinks in
/// one `swap!` (app_stream.clj:424-490, 540-585): every append, a zero-byte
/// one included, reaches a reader either inside its snapshot or as one live
/// frame, never both. Here the snapshot is a storage read and the live frame
/// a NOTIFY round trip, so an append that committed before the snapshot can
/// still have its NOTIFY in flight after it. `delivered_end` and
/// `snapshot_seq` let the fan-out tell those repeats apart.
#[derive(Debug, Default)]
pub struct StreamReader {
    /// `Some` while the catch-up snapshot is being read: live appends are
    /// parked here and replayed after it
    pub parked: Option<Vec<(LiveAppend, Value)>>,
    /// end of the bytes this reader has been sent (snapshot, then live)
    pub delivered_end: i64,
    /// this node's `stream_append_seq` loaded just before the snapshot read:
    /// an append from this node with a seq at or below it had stored its
    /// bytes before the read started, so the snapshot covers it
    pub snapshot_seq: u64,
}

impl StreamReader {
    /// Whether `append` only repeats what this reader was already sent.
    /// A done / aborted frame always goes out (the snapshot may predate the
    /// done flag). A frame with bytes is a repeat when they all sit below
    /// `delivered_end` (appends are contiguous). A zero-byte frame carries no
    /// bytes to compare: it is a repeat when it sits below `delivered_end`,
    /// or when this node stored it before the snapshot read began. A zero-byte
    /// frame from another node at the snapshot end can't be ordered and still
    /// goes out (an empty frame the client folds as a no-op).
    pub fn already_sent(&self, node_id: Uuid, append: &LiveAppend) -> bool {
        if append.done || append.aborted {
            return false;
        }
        if append.len > 0 {
            return append.offset + append.len <= self.delivered_end;
        }
        append.offset < self.delivered_end
            || append
                .origin
                .is_some_and(|(node, seq)| node == node_id && seq <= self.snapshot_seq)
    }

    /// Record that `append` went out to this reader.
    fn sent(&mut self, append: &LiveAppend) {
        self.delivered_end = self.delivered_end.max(append.offset + append.len);
    }
}

/// blob key for a stream's bytes (prefix keeps it apart from $files blobs)
fn stream_key(stream_id: Uuid) -> String {
    format!("stream-{stream_id}")
}

async fn stream_by_client_id(
    state: &AppState,
    app_id: Uuid,
    client_id: &str,
) -> Result<Option<Uuid>> {
    let attr = sc::attr_id("$streams", "clientId");
    let row = sqlx::query(
        "SELECT entity_id FROM triples
         WHERE app_id = $1 AND attr_id = $2 AND av AND value = to_jsonb($3::text) LIMIT 1",
    )
    .bind(app_id)
    .bind(attr)
    .bind(client_id)
    .fetch_optional(&state.pool)
    .await
    .map_err(InstantError::from)?;
    Ok(row.map(|r| r.get("entity_id")))
}

async fn stream_field(
    state: &AppState,
    app_id: Uuid,
    stream_id: Uuid,
    label: &str,
) -> Option<Value> {
    let attr = sc::attr_id("$streams", label);
    let row = sqlx::query(
        "SELECT value FROM triples
         WHERE app_id = $1 AND entity_id = $2 AND attr_id = $3 LIMIT 1",
    )
    .bind(app_id)
    .bind(stream_id)
    .bind(attr)
    .fetch_optional(&state.pool)
    .await
    .ok()??;
    Some(row.get("value"))
}

async fn check_stream_perm(
    state: &AppState,
    app_id: Uuid,
    session: &Arc<Session>,
    action: &str,
    rule_params: Option<&Value>,
    stream: Option<Uuid>,
    create_client_id: Option<&str>,
) -> Result<()> {
    let (admin, user_id) = {
        let st = session.state.lock().await;
        (st.admin, st.user.as_ref().map(|u| u.id))
    };
    if admin {
        return Ok(());
    }
    let mut conn = state.pool.acquire().await.map_err(InstantError::from)?;
    let rules = instant_core::perms::Rules::load(&mut conn, app_id).await?;
    let program = rules.program("$streams", action);
    let request = instant_core::perms::RequestCtx::default().with_pool(state.pool.clone());
    let env = instant_core::perms::EvalEnv::new(app_id, &rules, &request);
    let attrs = service::load_attrs(state, app_id).await?;
    // legacy binds `auth` as an AuthCelMap (app_stream.clj:38-90), so
    // `auth.ref('$user...')` resolves here too
    let auth_ctx = instant_core::perms::AuthCtx {
        user_id,
        user_map: None,
        request: request.clone(),
    };
    let auth_val =
        instant_core::perms::build_auth_value(&mut conn, app_id, &attrs, &auth_ctx, &[&program])
            .await?;
    // `create` binds `{\"clientId\": <client-id>}` (app_stream.clj:65-68);
    // `view` binds the fetched $streams row (session.clj:897-908).
    let data = if let Some(client_id) = create_client_id {
        create_perm_data(client_id)
    } else {
        match stream {
            Some(sid) => {
                instant_core::perms::fetch_entity_map(&mut conn, app_id, &attrs, "$streams", sid)
                    .await?
                    .map(Value::Object)
                    .unwrap_or_else(|| json!({}))
            }
            None => json!({}),
        }
    };
    let ok = instant_core::perms::eval_program(
        &program,
        &data,
        None,
        &auth_val,
        rule_params.unwrap_or(&json!({})),
        &env,
    )
    .await?;
    if !ok {
        // legacy assert-permitted! :has-streams-permission? (app_stream.clj:44-47)
        return Err(InstantError::new(
            "permission-denied",
            400,
            "Permission denied: not has-streams-permission?",
            Some(json!({"input": ["$streams", action], "expected": "has-streams-permission?"})),
        ));
    }
    Ok(())
}

pub async fn handle_start_stream(
    state: &Arc<AppState>,
    session: &Arc<Session>,
    msg: &Value,
) -> std::result::Result<(), InstantError> {
    let app_id = {
        let st = session.state.lock().await;
        st.app_id
            .ok_or_else(|| crate::ws::not_initialized(session.id))?
    };
    let client_id = required_string(msg, "client-id")?;
    // Legacy validates client-id, then the create rule, then the reconnect
    // token (session.clj:761-769).
    check_stream_perm(
        state,
        app_id,
        session,
        "create",
        msg.get("rule-params"),
        None,
        Some(&client_id),
    )
    .await?;
    // The token is required, so every stream has a hashed token and resuming
    // under an existing client-id always proves knowledge of it. Optional
    // here would let a second session take over a token-less stream by
    // replaying its client-id.
    let reconnect_token = required_uuid(msg, "reconnect-token")?.to_string();

    let existing = stream_by_client_id(state, app_id, &client_id).await?;
    let (stream_id, offset) = match existing {
        Some(sid) => {
            // resume: reconnect token must match (legacy session.clj:776-786)
            let stored = stream_field(state, app_id, sid, "hashedReconnectToken").await;
            let supplied_hash = Some(crate::auth::hash_string(&reconnect_token));
            if stored.as_ref().and_then(|v| v.as_str()) != supplied_hash.as_deref() {
                let m = "A stream with that clientId already exists. Reconnect token is invalid.";
                return Err(InstantError::validation_failed_input(
                    "start-stream",
                    json!({"sess-id": session.id, "client-id": client_id}),
                    json!([{"message": m}]),
                ));
            }
            if stream_field(state, app_id, sid, "done")
                .await
                .and_then(|v| v.as_bool())
                .unwrap_or(false)
            {
                return Err(InstantError::validation_failed_input(
                    "start-stream",
                    json!({"sess-id": session.id, "client-id": client_id}),
                    json!([{"message": "Stream is closed."}]),
                ));
            }
            let size = stream_field(state, app_id, sid, "size")
                .await
                .and_then(|v| v.as_i64())
                .unwrap_or(0);
            (sid, size)
        }
        None => {
            let sid = Uuid::new_v4();
            let mut steps = vec![
                json!(["add-triple", sid, sc::attr_id("$streams", "id"), sid]),
                json!([
                    "add-triple",
                    sid,
                    sc::attr_id("$streams", "clientId"),
                    client_id
                ]),
                json!([
                    "add-triple",
                    sid,
                    sc::attr_id("$streams", "machineId"),
                    state.node_id.to_string()
                ]),
                json!(["add-triple", sid, sc::attr_id("$streams", "size"), 0]),
                json!(["add-triple", sid, sc::attr_id("$streams", "done"), false]),
            ];
            steps.push(json!([
                "add-triple",
                sid,
                sc::attr_id("$streams", "hashedReconnectToken"),
                crate::auth::hash_string(&reconnect_token)
            ]));
            service::run_system_transact(state, app_id, &Value::Array(steps)).await?;
            (sid, 0)
        }
    };

    {
        let mut st = session.state.lock().await;
        st.writing_streams.insert(stream_id);
    }
    session.send(json!({
        "op": "start-stream-ok",
        "client-event-id": msg.get("client-event-id"),
        "client-id": client_id,
        "stream-id": stream_id,
        "offset": offset,
    }));
    Ok(())
}

pub async fn handle_append_stream(
    state: &Arc<AppState>,
    session: &Arc<Session>,
    msg: &Value,
) -> std::result::Result<(), InstantError> {
    let app_id = {
        let st = session.state.lock().await;
        st.app_id
            .ok_or_else(|| crate::ws::not_initialized(session.id))?
    };
    // Legacy's binding order (session.clj:809-831): stream-id, done,
    // abort-reason, offset, chunks.
    let stream_id = required_uuid(msg, "stream-id")?;
    let done = optional_done(msg)?;
    let abort_reason = optional_abort_reason(msg)?;
    let offset = required_offset(msg)?;
    let chunks = required_chunks(msg)?;
    // legacy rs/get-stream-object-for-append (session.clj:828-838): only the
    // session that started the stream holds its append object; anyone else
    // (and an unknown stream id) is "Stream is missing."
    {
        let st = session.state.lock().await;
        if !st.writing_streams.contains(&stream_id) {
            return Err(InstantError::validation_failed_input(
                "append-stream",
                json!({"sess-id": session.id, "stream-id": stream_id}),
                json!([{"message": "Stream is missing."}]),
            ));
        }
    }

    // legacy app-stream-model/append (app_stream.clj:444-457)
    if stream_field(state, app_id, stream_id, "done")
        .await
        .and_then(|v| v.as_bool())
        .unwrap_or(false)
    {
        return Err(InstantError::validation_failed_input(
            "append-stream",
            json!({"stream-id": stream_id}),
            json!([{"message": "Stream is completed."}]),
        ));
    }
    let content = chunks.concat();
    let bytes = content.as_bytes();
    let prev_size = crate::storage::blob_size(state, app_id, &stream_key(stream_id)).await;
    if prev_size != offset {
        return Err(InstantError::validation_failed_input(
            "append-stream",
            json!({"stream-id": stream_id, "expected-offset": offset, "offset": prev_size}),
            json!([{"message": "Invalid offset for stream."}]),
        ));
    }
    crate::usage::check_append(state, app_id)?;
    let new_size =
        crate::storage::append_blob(state, app_id, &stream_key(stream_id), offset, bytes).await?;
    // taken once the bytes are stored: a reader whose snapshot read starts
    // after this point sees them (StreamReader::snapshot_seq)
    let append_seq = state
        .stream_append_seq
        .fetch_add(1, std::sync::atomic::Ordering::SeqCst)
        + 1;
    // two writers racing on one stream can make prev_size stale; never
    // slice past what this append actually carried
    let new_bytes_len = ((new_size - prev_size).max(0) as usize).min(bytes.len());
    let new_bytes = if new_bytes_len == 0 {
        &[] as &[u8]
    } else {
        &bytes[bytes.len() - new_bytes_len..]
    };

    // update metadata
    let mut steps = vec![
        json!([
            "add-triple",
            stream_id,
            sc::attr_id("$streams", "size"),
            new_size
        ]),
        json!([
            "add-triple",
            stream_id,
            sc::attr_id("$streams", "done"),
            done
        ]),
    ];
    if let Some(reason) = &abort_reason {
        steps.push(json!([
            "add-triple",
            stream_id,
            sc::attr_id("$streams", "abortReason"),
            reason
        ]));
    }
    service::run_system_transact(state, app_id, &Value::Array(steps)).await?;

    // legacy stream-flushed carries no client-event-id (session.clj:855-858)
    session.send(json!({
        "op": "stream-flushed",
        "stream-id": stream_id,
        "offset": new_size,
        "done": done,
    }));

    // fan out to subscribers (all nodes)
    let client_id = stream_field(state, app_id, stream_id, "clientId").await;
    service::notify_json(
        state,
        "instant_stream",
        json!({
            "app_id": app_id,
            "stream_id": stream_id,
            "client_id": client_id,
            "offset": new_size - new_bytes.len() as i64,
            "content": String::from_utf8_lossy(new_bytes),
            "done": done,
            "abort_reason": abort_reason,
            "node": state.node_id,
            "seq": append_seq,
        }),
    )
    .await;
    if done {
        // S3 backend: move the finished stream from the postgres spool to
        // the bucket (no-op elsewhere). Best effort — the spool stays
        // readable if it fails.
        if let Err(e) = crate::storage::finalize_blob(state, app_id, &stream_key(stream_id)).await {
            tracing::warn!("stream {stream_id} finalize: {e}");
        }
    }
    Ok(())
}

pub async fn handle_subscribe_stream(
    state: &Arc<AppState>,
    session: &Arc<Session>,
    msg: &Value,
) -> std::result::Result<(), InstantError> {
    let app_id = {
        let st = session.state.lock().await;
        st.app_id
            .ok_or_else(|| crate::ws::not_initialized(session.id))?
    };
    // Legacy parses stream-id, client-id and offset before it checks the ids
    // or fetches the stream (session.clj:874-896).
    let stream_id_param = optional_uuid(msg, "stream-id")?;
    let client_id_param = optional_string(msg, "client-id")?;
    let offset = optional_offset(msg)?;
    let missing_stream = || {
        InstantError::validation_failed_input(
            "subscribe-stream",
            json!({
                "sess-id": session.id,
                "stream-id": stream_id_param.map(|id| id.to_string()),
                "client-id": client_id_param,
            }),
            json!([{"message": "Stream is missing."}]),
        )
    };
    if stream_id_param.is_none() && client_id_param.is_none() {
        let m = "Must provide either a stream-id or a client-id";
        return Err(InstantError::validation_failed_input(
            "subscribe-stream",
            json!({"sess-id": session.id}),
            json!([{"message": m}]),
        ));
    }
    let stream_id = match stream_id_param {
        Some(id) => id,
        None => {
            let client_id = client_id_param.as_deref().unwrap();
            stream_by_client_id(state, app_id, client_id)
                .await?
                .ok_or_else(missing_stream)?
        }
    };
    // the id form must also resolve to a real stream (legacy get-stream check)
    if stream_field(state, app_id, stream_id, "id").await.is_none() {
        return Err(missing_stream());
    }
    check_stream_perm(
        state,
        app_id,
        session,
        "view",
        msg.get("rule-params"),
        Some(stream_id),
        None,
    )
    .await?;
    let subscribe_event_id = msg
        .get("client-event-id")
        .and_then(|v| v.as_str())
        .unwrap_or_default()
        .to_string();

    // Register before reading the catch-up snapshot so an append landing
    // between the two is delivered instead of lost. Live frames that arrive
    // meanwhile (including a NOTIFY still in flight from an append that
    // committed before the subscription) are parked and replayed after the
    // snapshot: the client rejects a frame ahead of what it has seen
    // (Stream.ts:565-570). A NOTIFY for an append the snapshot carried can
    // also arrive after the replay; StreamReader drops it then too, like
    // legacy, whose reader never gets an append both ways.
    let sub_key = (session.id, subscribe_event_id.clone());
    state.stream_readers.insert(
        sub_key.clone(),
        StreamReader {
            parked: Some(vec![]),
            ..Default::default()
        },
    );
    state
        .stream_subs
        .entry((app_id, stream_id))
        .or_default()
        .insert(sub_key.clone());

    // catch-up: send stored content from offset
    let snapshot_seq = state
        .stream_append_seq
        .load(std::sync::atomic::Ordering::SeqCst);
    let stored = crate::storage::read_blob(state, app_id, &stream_key(stream_id))
        .await
        .unwrap_or_default();
    let done = stream_field(state, app_id, stream_id, "done")
        .await
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let abort_reason = stream_field(state, app_id, stream_id, "abortReason")
        .await
        .filter(|v| v.is_string());
    let client_id = stream_field(state, app_id, stream_id, "clientId").await;
    let catchup = if (offset as usize) < stored.len() {
        String::from_utf8_lossy(&stored[offset as usize..]).to_string()
    } else {
        String::new()
    };
    // legacy catch-up shape (session.clj:918-927): aborts surface as
    // done + abort-reason, not as error/retry (the client only reads
    // error/retry for transport failures, Stream.ts:1064-1076). The
    // abort-reason key is present only when the stream was aborted.
    let mut reply = json!({
        "op": "stream-append",
        "client-event-id": subscribe_event_id.clone(),
        "stream-id": stream_id,
        "client-id": client_id,
        "offset": offset.min(stored.len() as i64),
        "content": catchup,
        "done": done,
    });
    if let Some(reason) = &abort_reason {
        reply["abort-reason"] = reason.clone();
    }
    session.send(reply);
    // replay the frames parked during the snapshot: anything the snapshot
    // already covers is dropped, a frame adding bytes beyond it (its offset
    // is at most the snapshot end, appends are contiguous) or carrying
    // `done` / an abort is delivered (StreamReader::already_sent)
    let snapshot_end = stored.len() as i64;
    // the parked frames are replayed while the reader's entry is held: a
    // concurrent deliver_append either parks behind them or waits for the
    // entry, so it can never send a later frame ahead of them
    // (Stream.ts:565-570 treats a gap as corruption)
    if let dashmap::mapref::entry::Entry::Occupied(mut slot) =
        state.stream_readers.entry(sub_key.clone())
    {
        let reader = slot.get_mut();
        reader.delivered_end = snapshot_end;
        reader.snapshot_seq = snapshot_seq;
        for (append, frame) in reader.parked.take().unwrap_or_default() {
            let send = if done {
                // the snapshot already reported done: only bytes it missed
                // (read before the final append landed) or an abort are news
                append.offset + append.len > reader.delivered_end || append.aborted
            } else {
                !reader.already_sent(state.node_id, &append)
            };
            if send {
                reader.sent(&append);
                session.send(frame);
            }
        }
        if done {
            slot.remove();
        }
    }

    if done {
        // already-done streams get no live appends; drop the registration
        // (mirrors deliver_append's cleanup on done)
        if let Some(mut subs) = state.stream_subs.get_mut(&(app_id, stream_id)) {
            subs.remove(&(session.id, subscribe_event_id));
        }
    }
    Ok(())
}

pub async fn handle_unsubscribe_stream(
    state: &Arc<AppState>,
    session: &Arc<Session>,
    msg: &Value,
) -> std::result::Result<(), InstantError> {
    // Legacy's optional string coercion: a blank / non-string value is
    // param-malformed, a missing one is just a reader lookup that misses.
    let target = optional_string(msg, "subscribe-event-id")?;
    let mut removed = false;
    if let Some(target) = target.as_deref() {
        state.stream_subs.iter_mut().for_each(|mut e| {
            let before = e.value().len();
            e.value_mut()
                .retain(|(sid, ev)| !(*sid == session.id && ev == target));
            removed |= e.value().len() != before;
        });
        state
            .stream_readers
            .remove(&(session.id, target.to_string()));
    }
    if !removed {
        return Err(InstantError::validation_failed_input(
            "unsubscribe-stream",
            json!({"sess-id": session.id, "subscribe-event-id": target}),
            json!([{"message": "Stream subscription is missing."}]),
        ));
    }
    Ok(())
}

/// Deliver a live append to this node's subscribers (from the NOTIFY listener).
pub async fn deliver_append(state: &Arc<AppState>, payload: &Value) {
    let (Some(app_id), Some(stream_id)) = (
        payload
            .get("app_id")
            .and_then(|v| v.as_str())
            .and_then(|s| Uuid::parse_str(s).ok()),
        payload
            .get("stream_id")
            .and_then(|v| v.as_str())
            .and_then(|s| Uuid::parse_str(s).ok()),
    ) else {
        return;
    };
    let Some(subs) = state
        .stream_subs
        .get(&(app_id, stream_id))
        .map(|s| s.clone())
    else {
        return;
    };
    let append = LiveAppend::from_payload(payload);
    let done = append.done;
    for (session_id, event_id) in &subs {
        if let Some(session) = state.sessions.get(session_id).map(|s| s.clone()) {
            let mut msg = json!({
                "op": "stream-append",
                "client-event-id": event_id,
                "stream-id": stream_id,
                "client-id": payload.get("client_id").cloned().unwrap_or(Value::Null),
                "offset": payload.get("offset").cloned().unwrap_or(json!(0)),
                "content": payload.get("content").cloned().unwrap_or(json!("")),
                "done": done,
            });
            if let Some(reason) = payload.get("abort_reason").filter(|r| r.is_string()) {
                msg["abort-reason"] = reason.clone();
            }
            if let Some(mut reader) = state
                .stream_readers
                .get_mut(&(*session_id, event_id.clone()))
            {
                // a subscriber still receiving its snapshot gets the frame after it
                if let Some(parked) = reader.parked.as_mut() {
                    parked.push((append, msg));
                    continue;
                }
                // a NOTIFY that lagged behind a reader's snapshot: the
                // snapshot already carried this append
                if reader.already_sent(state.node_id, &append) {
                    continue;
                }
                reader.sent(&append);
            }
            session.send(msg);
        }
    }
    if done {
        state.stream_subs.remove(&(app_id, stream_id));
        for sub in &subs {
            state.stream_readers.remove(sub);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn live(offset: i64, len: i64, origin: Option<(Uuid, u64)>) -> LiveAppend {
        LiveAppend {
            offset,
            len,
            done: false,
            aborted: false,
            origin,
        }
    }

    /// Streamfuzz seed 407 (`append-54`): the NOTIFY of an append the
    /// reader's catch-up snapshot already carried landed after the snapshot
    /// and went out again; legacy never sends a reader an append both ways.
    #[test]
    fn a_reader_is_not_resent_bytes_its_snapshot_carried() {
        let node = Uuid::new_v4();
        let reader = StreamReader {
            parked: None,
            delivered_end: 64,
            snapshot_seq: 9,
        };
        // the lagging frame of seed 407: offset 43, 21 bytes, ends at 64
        assert!(reader.already_sent(node, &live(43, 21, Some((node, 8)))));
        // bytes past the snapshot end are news, whatever their seq says
        assert!(!reader.already_sent(node, &live(64, 5, Some((node, 3)))));
        // an overlap that still adds bytes goes out (the client folds it)
        assert!(!reader.already_sent(node, &live(60, 10, None)));
        // done / abort always go out: the snapshot can predate the flag
        let mut done = live(43, 21, Some((node, 8)));
        done.done = true;
        assert!(!reader.already_sent(node, &done));
        let mut aborted = live(43, 21, Some((node, 8)));
        aborted.aborted = true;
        assert!(!reader.already_sent(node, &aborted));
    }

    /// Legacy sends a zero-byte append to every reader registered before it
    /// (app_stream.clj:477-484 sends StreamContent whatever the chunk size),
    /// and to no reader whose snapshot was taken after it.
    #[test]
    fn a_zero_byte_append_reaches_only_readers_registered_before_it() {
        let node = Uuid::new_v4();
        let other = Uuid::new_v4();
        let reader = StreamReader {
            parked: None,
            delivered_end: 64,
            snapshot_seq: 9,
        };
        // stored after the snapshot read started: a live append
        assert!(!reader.already_sent(node, &live(64, 0, Some((node, 10)))));
        // stored before it: the snapshot covers it
        assert!(reader.already_sent(node, &live(64, 0, Some((node, 9)))));
        // below the snapshot end it predates the snapshot on any node
        assert!(reader.already_sent(other, &live(43, 0, Some((other, 1)))));
        assert!(reader.already_sent(node, &live(43, 0, None)));
        // another node's seq can't be ordered against ours: it goes out
        assert!(!reader.already_sent(node, &live(64, 0, Some((other, 1)))));
        assert!(!reader.already_sent(node, &live(64, 0, None)));
    }

    async fn admin_session(
        state: &Arc<AppState>,
        app_id: Uuid,
    ) -> (
        Arc<Session>,
        tokio::sync::mpsc::UnboundedReceiver<crate::state::Outgoing>,
    ) {
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
        let session = state.new_session(Uuid::new_v4(), tx);
        {
            let mut st = session.state.lock().await;
            st.app_id = Some(app_id);
            st.admin = true;
        }
        (session, rx)
    }

    /// `stream-append` frames queued for a session, as (client-event-id,
    /// offset, content, done).
    fn appends(
        rx: &mut tokio::sync::mpsc::UnboundedReceiver<crate::state::Outgoing>,
    ) -> Vec<(String, i64, String, bool)> {
        let mut out = vec![];
        while let Ok(m) = rx.try_recv() {
            let m: Value = serde_json::from_str(&m.into_string()).unwrap();
            if m["op"] == "stream-append" {
                out.push((
                    m["client-event-id"].as_str().unwrap().to_string(),
                    m["offset"].as_i64().unwrap(),
                    m["content"].as_str().unwrap().to_string(),
                    m["done"].as_bool().unwrap(),
                ));
            }
        }
        out
    }

    /// The next `instant_stream` NOTIFY payload for `app_id` (other tests
    /// share the database).
    async fn next_notify(listener: &mut sqlx::postgres::PgListener, app_id: Uuid) -> Value {
        loop {
            let n = tokio::time::timeout(std::time::Duration::from_secs(10), listener.recv())
                .await
                .expect("append notify")
                .expect("recv");
            let payload: Value = serde_json::from_str(n.payload()).unwrap();
            if payload["app_id"] == json!(app_id) {
                return payload;
            }
        }
    }

    /// The real append / subscribe handlers with the `instant_stream` NOTIFY
    /// held back (no invalidator runs here) and handed to `deliver_append`
    /// in the order a lagging listener would: after the subscription.
    #[tokio::test]
    async fn a_lagging_append_notify_reaches_a_new_reader_once() {
        use crate::test_support as ts;
        let state = ts::bootstrapped_state().await;
        let app_id = ts::mk_app(&state.pool).await;
        let (writer, mut writer_rx) = admin_session(&state, app_id).await;
        let (reader, mut reader_rx) = admin_session(&state, app_id).await;
        let mut listener = sqlx::postgres::PgListener::connect_with(&state.pool)
            .await
            .expect("listener");
        listener.listen("instant_stream").await.expect("listen");
        handle_start_stream(
            &state,
            &writer,
            &json!({"client-id": "lagging-notify", "reconnect-token": Uuid::new_v4()}),
        )
        .await
        .expect("start");
        let started: Value =
            serde_json::from_str(&writer_rx.try_recv().unwrap().into_string()).unwrap();
        let stream_id = started["stream-id"].clone();
        let append = |chunks: Value, offset: i64| {
            let msg = json!({"stream-id": stream_id, "chunks": chunks, "offset": offset});
            let (state, writer) = (state.clone(), writer.clone());
            async move {
                handle_append_stream(&state, &writer, &msg)
                    .await
                    .expect("append")
            }
        };
        let subscribe = |event: &str, offset: i64| {
            let msg = json!({"client-event-id": event, "stream-id": stream_id, "offset": offset});
            let (state, reader) = (state.clone(), reader.clone());
            async move {
                handle_subscribe_stream(&state, &reader, &msg)
                    .await
                    .expect("subscribe")
            }
        };
        let frame = |event: &str, offset: i64, content: &str| {
            (event.to_string(), offset, content.to_string(), false)
        };

        // "abc" is stored, its NOTIFY still in flight when sub-1 reads its
        // snapshot; delivered afterwards, it must not go out a second time
        append(json!(["abc"]), 0).await;
        let lagging = next_notify(&mut listener, app_id).await;
        subscribe("sub-1", 0).await;
        assert_eq!(appends(&mut reader_rx), vec![frame("sub-1", 0, "abc")]);
        deliver_append(&state, &lagging).await;
        assert_eq!(appends(&mut reader_rx), vec![], "the snapshot carried it");

        // zero-byte appends after the subscription are live frames (legacy
        // sends StreamContent for any chunk size), then bytes again
        append(json!([]), 3).await;
        deliver_append(&state, &next_notify(&mut listener, app_id).await).await;
        append(json!([""]), 3).await;
        deliver_append(&state, &next_notify(&mut listener, app_id).await).await;
        append(json!(["de"]), 3).await;
        deliver_append(&state, &next_notify(&mut listener, app_id).await).await;
        assert_eq!(
            appends(&mut reader_rx),
            vec![
                frame("sub-1", 3, ""),
                frame("sub-1", 3, ""),
                frame("sub-1", 3, "de")
            ]
        );

        // a zero-byte append whose NOTIFY lags behind a new reader's
        // snapshot reaches the reader registered before it, not the new one
        append(json!([]), 5).await;
        let lagging_empty = next_notify(&mut listener, app_id).await;
        subscribe("sub-2", 5).await;
        assert_eq!(appends(&mut reader_rx), vec![frame("sub-2", 5, "")]);
        deliver_append(&state, &lagging_empty).await;
        assert_eq!(appends(&mut reader_rx), vec![frame("sub-1", 5, "")]);

        // and both readers get what comes next, once
        append(json!(["f"]), 5).await;
        let mut got = {
            deliver_append(&state, &next_notify(&mut listener, app_id).await).await;
            appends(&mut reader_rx)
        };
        got.sort();
        assert_eq!(got, vec![frame("sub-1", 5, "f"), frame("sub-2", 5, "f")]);
    }

    #[test]
    fn stream_params_follow_legacy_get_param_coercion() {
        // required string: missing / null / false, blank, trimmed, numbers
        let err = required_string(&json!({}), "client-id").unwrap_err();
        assert_eq!(err.error_type, "param-missing");
        assert_eq!(err.message, "Missing parameter: [\"client-id\"]");
        assert_eq!(err.hint, Some(json!({"in": ["client-id"]})));
        for absent in [Value::Null, json!(false)] {
            let err = required_string(&json!({"client-id": absent}), "client-id").unwrap_err();
            assert_eq!(err.error_type, "param-missing");
        }
        let err = required_string(&json!({"client-id": "  "}), "client-id").unwrap_err();
        assert_eq!(err.error_type, "param-malformed");
        assert_eq!(
            err.hint,
            Some(json!({"in": ["client-id"], "original-input": "  "}))
        );
        assert_eq!(
            required_string(&json!({"client-id": "  guest-a  "}), "client-id").unwrap(),
            "guest-a"
        );
        assert_eq!(
            required_string(&json!({"client-id": 12345}), "client-id").unwrap(),
            "12345"
        );
    }

    #[test]
    fn stream_uuid_params_trim_and_reject_non_uuids() {
        let id = "00000000-0000-4000-8000-000000000001";
        assert_eq!(
            required_uuid(&json!({"stream-id": format!("  {id}  ")}), "stream-id")
                .unwrap()
                .to_string(),
            id
        );
        let err = required_uuid(&json!({"stream-id": "nope"}), "stream-id").unwrap_err();
        assert_eq!(err.error_type, "param-malformed");
        assert_eq!(
            err.hint,
            Some(json!({"in": ["stream-id"], "original-input": "nope"}))
        );
        assert!(optional_uuid(&json!({"stream-id": false}), "stream-id")
            .unwrap()
            .is_none());
    }

    #[test]
    fn append_params_match_legacy_optional_coercers() {
        // done is a boolean or absent; every other shape is malformed.
        assert!(!optional_done(&json!({})).unwrap());
        assert!(!optional_done(&json!({"done": false})).unwrap());
        assert!(optional_done(&json!({"done": true})).unwrap());
        assert_eq!(
            optional_done(&json!({"done": "true"}))
                .unwrap_err()
                .error_type,
            "param-malformed"
        );
        // offset: required non-negative integer for append; optional for
        // subscribe, but a present invalid value is still malformed (legacy
        // get-optional-param! does not fall back to 0).
        assert_eq!(required_offset(&json!({"offset": 5})).unwrap(), 5);
        assert_eq!(
            required_offset(&json!({"offset": -1}))
                .unwrap_err()
                .error_type,
            "param-malformed"
        );
        assert_eq!(optional_offset(&json!({})).unwrap(), 0);
        assert_eq!(
            optional_offset(&json!({"offset": -1}))
                .unwrap_err()
                .error_type,
            "param-malformed"
        );
        assert_eq!(
            optional_offset(&json!({"offset": "5"}))
                .unwrap_err()
                .error_type,
            "param-malformed"
        );
        // chunks: a vector of strings, including the empty vector.
        assert_eq!(
            required_chunks(&json!({"chunks": []})).unwrap(),
            Vec::<String>::new()
        );
        assert_eq!(
            required_chunks(&json!({"chunks": ["a", ""]})).unwrap(),
            vec!["a".to_string(), String::new()]
        );
        assert_eq!(
            required_chunks(&json!({"chunks": [1]}))
                .unwrap_err()
                .error_type,
            "param-malformed"
        );
        // abort-reason is trimmed and blank is malformed.
        assert_eq!(
            optional_abort_reason(&json!({"abort-reason": "  cancelled  "})).unwrap(),
            Some("cancelled".to_string())
        );
        assert_eq!(
            optional_abort_reason(&json!({"abort-reason": "   "}))
                .unwrap_err()
                .error_type,
            "param-malformed"
        );
    }

    #[test]
    fn create_permission_data_has_the_requested_client_id() {
        // A rule such as data.clientId.startsWith('guest-') must evaluate
        // against the requested id; this used to be {} for creates.
        assert_eq!(
            create_perm_data("guest-abc"),
            json!({"clientId": "guest-abc"})
        );
    }
}
