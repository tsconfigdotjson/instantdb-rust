//! /runtime/auth/* + /runtime/signout endpoints.

use std::sync::Arc;

use axum::extract::State;
use axum::response::{IntoResponse, Response};
use axum::Json;
use instant_core::error::{InstantError, Result};
use instant_core::system_catalog as sc;
use serde_json::{json, Map, Value};
use sqlx::Row;
use uuid::Uuid;

use crate::auth;
use crate::rate_limit;
use crate::service;
use crate::state::AppState;

/// Per-app limit shared by the /runtime/auth/* routes (legacy's
/// with-rate-limiting wrapper).
fn check_auth_limit(state: &AppState, app_id: Uuid) -> Result<()> {
    state
        .limiters
        .auth
        .check(app_id, 1.0)
        .map_err(rate_limit::rate_limited_err)
}

/// HTTP error body. Legacy's wrap-errors (util/http.clj) stamps every error
/// response with the request's trace-id next to type/message/hint.
pub fn err_response(e: &InstantError) -> Response {
    let status =
        axum::http::StatusCode::from_u16(e.status).unwrap_or(axum::http::StatusCode::BAD_REQUEST);
    let mut body = e.to_body();
    if let Value::Object(m) = &mut body {
        m.insert(
            "trace-id".into(),
            Value::String(crate::state::new_trace_id()),
        );
    }
    (status, Json(body)).into_response()
}

pub fn json_or_err(r: Result<Value>) -> Response {
    match r {
        Ok(v) => Json(v).into_response(),
        Err(e) => err_response(&e),
    }
}

/// Legacy `safe-name` rendering of a parameter path (`get-param!`,
/// util/exception.clj:409-440): `["body" "email"]`.
fn param_path(ks: &[&str]) -> String {
    format!(
        "[{}]",
        ks.iter()
            .map(|k| format!("\"{k}\""))
            .collect::<Vec<_>>()
            .join(" ")
    )
}

pub(crate) fn param_missing_path(ks: &[&str]) -> InstantError {
    InstantError::new(
        "param-missing",
        400,
        format!("Missing parameter: {}", param_path(ks)),
        Some(json!({"in": ks})),
    )
}

pub(crate) fn param_malformed_path(ks: &[&str], original: &Value) -> InstantError {
    InstantError::new(
        "param-malformed",
        400,
        format!("Malformed parameter: {}", param_path(ks)),
        Some(json!({"in": ks, "original-input": original})),
    )
}

/// Legacy truthiness for `get-param!` / `get-optional-param!`: nil and false
/// are absent, everything else (including "" and 0) is present.
pub(crate) fn optional_body_value<'a>(body: &'a Value, key: &str) -> Option<&'a Value> {
    match body.get(key) {
        None | Some(Value::Null) | Some(Value::Bool(false)) => None,
        Some(v) => Some(v),
    }
}

pub(crate) fn required_body_value<'a>(body: &'a Value, key: &str) -> Result<&'a Value> {
    optional_body_value(body, key).ok_or_else(|| param_missing_path(&["body", key]))
}

pub(crate) fn coerce_uuid_value(raw: &Value, ks: &[&str]) -> Result<Uuid> {
    let s = raw.as_str().ok_or_else(|| param_malformed_path(ks, raw))?;
    Uuid::parse_str(s.trim()).map_err(|_| param_malformed_path(ks, raw))
}

pub(crate) fn coerce_trimmed_string_value(raw: &Value, ks: &[&str]) -> Result<String> {
    raw.as_str()
        .map(|s| s.trim().to_string())
        .ok_or_else(|| param_malformed_path(ks, raw))
}

pub(crate) fn coerce_email_value(raw: &Value, ks: &[&str]) -> Result<String> {
    let s = raw.as_str().ok_or_else(|| param_malformed_path(ks, raw))?;
    let email = s.to_lowercase().trim().to_string();
    if !valid_email(&email) {
        return Err(param_malformed_path(ks, raw));
    }
    Ok(email)
}

pub(crate) fn optional_body_uuid(body: &Value, key: &str) -> Result<Option<Uuid>> {
    optional_body_value(body, key)
        .map(|v| coerce_uuid_value(v, &["body", key]))
        .transpose()
}

pub(crate) fn optional_body_email(body: &Value, key: &str) -> Result<Option<String>> {
    optional_body_value(body, key)
        .map(|v| coerce_email_value(v, &["body", key]))
        .transpose()
}

pub(crate) fn body_uuid_param(body: &Value, key: &str) -> Result<Uuid> {
    let v = required_body_value(body, key)?;
    coerce_uuid_value(v, &["body", key])
}

pub(crate) fn body_email_param(body: &Value, key: &str) -> Result<String> {
    let v = required_body_value(body, key)?;
    coerce_email_value(v, &["body", key])
}

pub(crate) fn body_trimmed_string_param(body: &Value, key: &str) -> Result<String> {
    let v = required_body_value(body, key)?;
    coerce_trimmed_string_value(v, &["body", key])
}

fn get_app_id(body: &Value, key: &str) -> Result<Uuid> {
    body_uuid_param(body, key)
}

pub fn coerce_email_pub(raw: &str) -> Result<String> {
    coerce_email(raw)
}

/// Legacy `email/coerce` (util/email.clj:7-21): lower-cased, trimmed, and
/// matched whole against its RFC-5322-ish pattern — a dotted local part of
/// `[a-z0-9!#$%&'*+/=?^_`{|}~-]` atoms, then two or more `[a-z0-9-]` labels
/// that don't start or end with a hyphen. An empty local part (`@b.com`),
/// an empty or hyphen-edged label, and any other character all fail.
pub fn valid_email(email: &str) -> bool {
    let Some((local, domain)) = email.split_once('@') else {
        return false;
    };
    let atom_char = |c: char| c.is_ascii_alphanumeric() || "!#$%&'*+/=?^_`{|}~-".contains(c);
    let local_ok = !local.is_empty()
        && local
            .split('.')
            .all(|atom| !atom.is_empty() && atom.chars().all(atom_char));
    let labels: Vec<&str> = domain.split('.').collect();
    let label_ok = |l: &str| {
        !l.is_empty()
            && l.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
            && !l.starts_with('-')
            && !l.ends_with('-')
    };
    local_ok && labels.len() >= 2 && labels.iter().all(|l| label_ok(l))
}

fn coerce_email(raw: &str) -> Result<String> {
    let email = raw.to_lowercase().trim().to_string();
    if !valid_email(&email) {
        // legacy get-param! [:body :email] email/coerce (exception.clj:421-428)
        return Err(InstantError::new(
            "param-malformed",
            400,
            "Malformed parameter: [\"body\" \"email\"]",
            Some(json!({"in": ["body", "email"], "original-input": raw})),
        ));
    }
    Ok(email)
}

/// Full `user` JSON object, as legacy returns it.
pub async fn user_json(
    state: &AppState,
    app_id: Uuid,
    user_id: Uuid,
    refresh_token: Option<Uuid>,
) -> Result<Value> {
    let attrs = service::load_attrs(state, app_id).await?;
    let rows = sqlx::query(
        "SELECT attr_id, value, created_at FROM triples
         WHERE app_id = $1 AND entity_id = $2",
    )
    .bind(app_id)
    .bind(user_id)
    .fetch_all(&state.pool)
    .await
    .map_err(InstantError::from)?;
    if rows.is_empty() {
        return Err(InstantError::record_not_found(
            "app-user",
            "Record not found: app-user",
        ));
    }
    let mut m = Map::new();
    let mut created_at_ms: i64 = 0;
    let id_attr = sc::attr_id("$users", "id");
    for row in &rows {
        let attr_id: Uuid = row.get("attr_id");
        let Some(attr) = attrs.get(&attr_id) else {
            continue;
        };
        if attr.etype != "$users" {
            continue;
        }
        let v: Value = row.get("value");
        if attr_id == id_attr {
            created_at_ms = row.get::<Option<i64>, _>("created_at").unwrap_or(0);
        }
        // Legacy triples->db-format assocs every stored value, including refs
        // (e.g. $users.linkedPrimaryUser) and explicit nulls (an admin
        // refresh-token user created by id is written with a null email).
        m.insert(attr.label.clone(), v);
    }
    m.insert("id".into(), json!(user_id));
    m.insert("app_id".into(), json!(app_id));
    let is_guest = m.get("type").and_then(|t| t.as_str()) == Some("guest");
    m.insert("isGuest".into(), json!(is_guest));
    if created_at_ms > 0 {
        let dt =
            chrono::DateTime::from_timestamp_millis(created_at_ms).unwrap_or_else(chrono::Utc::now);
        m.insert(
            "created_at".into(),
            json!(dt.format("%Y-%m-%dT%H:%M:%SZ").to_string()),
        );
    }
    if let Some(t) = refresh_token {
        m.insert("refresh_token".into(), json!(t));
    }
    Ok(Value::Object(m))
}

// ---------------------------------------------------------------------------

pub async fn send_magic_code(
    State(state): State<Arc<AppState>>,
    Json(body): Json<Value>,
) -> Response {
    json_or_err(send_magic_code_impl(&state, &body).await)
}

async fn send_magic_code_impl(state: &Arc<AppState>, body: &Value) -> Result<Value> {
    // legacy send-magic-code-post binds email before app-id (runtime/routes.clj:69-76)
    let email = body_email_param(body, "email")?;
    let app_id = get_app_id(body, "app-id")?;
    check_auth_limit(state, app_id)?;
    send_magic_code_for(state, app_id, &email).await?;
    Ok(json!({"sent": true}))
}

/// Generate, store and deliver a magic code (legacy magic-code-auth/send!);
/// shared by `/runtime/auth/send_magic_code` and `/admin/send_magic_code`.
/// Generates, stores and delivers a magic code, returning the plaintext code.
/// The runtime route answers `{sent: true}`; the admin route answers the code
/// itself (admin/routes.clj:506-511).
pub async fn send_magic_code_for(
    state: &Arc<AppState>,
    app_id: Uuid,
    email: &str,
) -> Result<String> {
    let app = service::get_app(state, app_id).await?;
    let email = email.to_string();
    // per-(app, email) budget, matching legacy's 20/hour default
    // (magic_code_auth.clj:32-59)
    state
        .limiters
        .magic_code_send
        .check((app_id, email.clone()), 1.0)
        .map_err(rate_limit::email_rate_limited_err)?;
    // 6-digit numeric code (legacy quirk: digits 0-8)
    let code: String = {
        use rand::Rng;
        let mut rng = rand::thread_rng();
        (0..6)
            .map(|_| char::from(b'0' + rng.gen_range(0..9)))
            .collect()
    };
    let entity = Uuid::new_v4();
    let steps = json!([
        [
            "add-triple",
            entity,
            sc::attr_id("$magicCodes", "id"),
            entity
        ],
        [
            "add-triple",
            entity,
            sc::attr_id("$magicCodes", "codeHash"),
            auth::hash_string(&code)
        ],
        [
            "add-triple",
            entity,
            sc::attr_id("$magicCodes", "email"),
            email
        ]
    ]);
    service::run_system_transact(state, app_id, &steps).await?;
    // Fire-and-forget delivery (log-only by default); the response never
    // depends on whether the email actually goes out. Legacy fails the request
    // for everyone but test users (suppress-send-failure-for-test-user?):
    // docs/PARITY.md, "magic-code send: failed delivery".
    crate::email::deliver_magic_code(state, app_id, &app.title, &email, &code);
    Ok(code)
}

pub async fn verify_magic_code(
    State(state): State<Arc<AppState>>,
    Json(body): Json<Value>,
) -> Response {
    json_or_err(verify_magic_code_runtime(&state, &body).await)
}

/// Client-facing path only: admin verify (verify_magic_code_shared) is
/// already covered by the /admin/* bucket and its token check. The
/// (app, email) bucket doubles as the 6-digit-code brute-force guard.
async fn verify_magic_code_runtime(state: &AppState, body: &Value) -> Result<Value> {
    // legacy verify-magic-code-post binds email, code, then app-id
    // (runtime/routes.clj:88-106)
    let email = body_email_param(body, "email")?;
    let code = body_trimmed_string_param(body, "code")?;
    let app_id = get_app_id(body, "app-id")?;
    check_auth_limit(state, app_id)?;
    state
        .limiters
        .magic_code_verify
        .check((app_id, email.clone()), 1.0)
        .map_err(rate_limit::email_rate_limited_err)?;
    verify_magic_code_core(state, app_id, email, code, body, false).await
}

pub async fn verify_magic_code_shared(state: &AppState, body: &Value) -> Result<Value> {
    verify_magic_code_impl(state, body, true).await
}

async fn verify_magic_code_impl(state: &AppState, body: &Value, admin: bool) -> Result<Value> {
    let email = body_email_param(body, "email")?;
    let code = body_trimmed_string_param(body, "code")?;
    let app_id = get_app_id(body, "app-id")?;
    verify_magic_code_core(state, app_id, email, code, body, admin).await
}

/// Legacy `assert-signup!` as `verify!` calls it (magic_code_auth.clj:277-288):
/// only when the email has no user yet. Admin flows still validate
/// extra-fields; `skip-perm-check?` only skips the rule.
async fn assert_new_user_signup(
    state: &AppState,
    app_id: Uuid,
    prospective_id: Uuid,
    email: &str,
    extra_fields: Option<&Map<String, Value>>,
    admin: bool,
) -> Result<()> {
    if auth::user_by_email(state, app_id, email).await?.is_some() {
        return Ok(());
    }
    auth::assert_signup(
        state,
        app_id,
        prospective_id,
        Some(email),
        extra_fields,
        admin,
    )
    .await
}

/// A stored, not yet consumed `$magicCodes` row.
struct MagicCode {
    entity: Uuid,
    created_at: i64,
    /// the lookup params, legacy's hint args for the not-found and the
    /// expired case alike (app_user_magic_code.clj:50-66)
    args: Value,
}

/// A code `verify!` accepts.
enum ValidCode {
    /// sent to the email, works once
    Sent(MagicCode),
    /// a dashboard test user's static code: nothing to consume, works again
    TestUser,
}

/// The code sent to this email, else the test user's static code (legacy's
/// `consume-code!` fallback, magic_code_auth.clj:259-268), else
/// `record-not-found`. A sent code may still be expired.
async fn find_code(state: &AppState, app_id: Uuid, email: &str, code: &str) -> Result<ValidCode> {
    let row = sqlx::query(
        r#"
        SELECT c.entity_id, cid.created_at
        FROM triples c
        JOIN triples e ON e.app_id = c.app_id AND e.entity_id = c.entity_id AND e.attr_id = $3
        JOIN triples cid ON cid.app_id = c.app_id AND cid.entity_id = c.entity_id AND cid.attr_id = $4
        WHERE c.app_id = $1 AND c.attr_id = $2
          AND c.value = to_jsonb($5::text) AND e.value = to_jsonb($6::text)
        LIMIT 1
        "#,
    )
    .bind(app_id)
    .bind(sc::attr_id("$magicCodes", "codeHash"))
    .bind(sc::attr_id("$magicCodes", "email"))
    .bind(sc::attr_id("$magicCodes", "id"))
    .bind(auth::hash_string(code))
    .bind(email)
    .fetch_optional(&state.pool)
    .await
    .map_err(InstantError::from)?;
    let args = json!({"app-id": app_id, "code": code, "email": email});
    match row {
        Some(row) => Ok(ValidCode::Sent(MagicCode {
            entity: row.get("entity_id"),
            created_at: row.get::<Option<i64>, _>("created_at").unwrap_or(0),
            args,
        })),
        None if auth::is_test_user_code(state, app_id, email, code).await? => {
            Ok(ValidCode::TestUser)
        }
        None => Err(InstantError::record_not_found_args(
            "app-user-magic-code",
            args,
        )),
    }
}

impl MagicCode {
    /// Per-app expiry column; default 1440 minutes.
    async fn is_expired(&self, state: &AppState, app_id: Uuid) -> Result<bool> {
        let expiry_minutes: i64 = sqlx::query(
            "SELECT coalesce(magic_code_expiry_minutes, 1440) AS m FROM apps WHERE id = $1",
        )
        .bind(app_id)
        .fetch_one(&state.pool)
        .await
        .map_err(InstantError::from)?
        .get::<i32, _>("m") as i64;
        let age_ms = chrono::Utc::now().timestamp_millis() - self.created_at;
        Ok(age_ms > expiry_minutes * 60_000)
    }
}

/// Use the code up. Legacy's `consume!` throws inside the transaction that
/// deletes the code, so an expired one is rolled back and stays
/// `record-expired` on a retry. A test user's static code works in its place.
async fn consume_code(
    state: &AppState,
    app_id: Uuid,
    email: &str,
    code: &str,
    valid: ValidCode,
) -> Result<()> {
    let ValidCode::Sent(sent) = valid else {
        return Ok(());
    };
    if sent.is_expired(state, app_id).await? {
        if auth::is_test_user_code(state, app_id, email, code).await? {
            return Ok(());
        }
        return Err(InstantError::new(
            "record-expired",
            400,
            "Record expired: app-user-magic-code",
            Some(json!({"args": [sent.args]})),
        ));
    }
    service::run_system_transact(
        state,
        app_id,
        &json!([["delete-entity", sent.entity, "$magicCodes"]]),
    )
    .await?;
    Ok(())
}

async fn verify_magic_code_core(
    state: &AppState,
    app_id: Uuid,
    email: String,
    code: String,
    body: &Value,
    admin: bool,
) -> Result<Value> {
    // guest-upgrade token must resolve if provided; legacy only treats it
    // as a guest upgrade when that user's type is "guest" (routes.clj:99-104)
    let mut guest_user: Option<auth::AppUser> = None;
    if let Some(token_value) = optional_body_value(body, "refresh-token") {
        let token = coerce_uuid_value(token_value, &["body", "refresh-token"])?;
        let token = token.to_string();
        match auth::user_by_refresh_token(state, app_id, &token).await? {
            Some(u) => {
                let is_guest = user_json(state, app_id, u.id, None)
                    .await
                    .map(|j| j.get("isGuest").and_then(|g| g.as_bool()).unwrap_or(false))
                    .unwrap_or(false);
                if is_guest {
                    guest_user = Some(u);
                }
            }
            None => {
                return Err(InstantError::record_not_found_args(
                    "app-user",
                    json!({"app-id": app_id, "refresh-token": token}),
                ))
            }
        }
    }

    let extra_fields = auth::extra_fields_of(body, "extra-fields");
    // the id a new user would get is the guest's when upgrading
    let prospective_id = guest_user
        .as_ref()
        .map(|g| g.id)
        .unwrap_or_else(Uuid::new_v4);
    let signup_check =
        assert_new_user_signup(state, app_id, prospective_id, &email, extra_fields, admin);
    // Legacy verify! runs assert-signup! before it looks the code up, on both
    // routes (magic_code_auth.clj:277-289). The admin route does the same.
    // The client route deliberately looks the code up first: the check only
    // runs for an email without a user, so a caller with no valid code could
    // tell registered emails from new ones by the error (an unknown
    // extra-fields key is enough, whatever the app's rules). A code proves the
    // caller reads that inbox. Either way a failed check doesn't burn the
    // code. docs/PARITY.md, "magic-code verify: signup check before the code".
    let valid = if admin {
        signup_check.await?;
        find_code(state, app_id, &email, &code).await?
    } else {
        let valid = find_code(state, app_id, &email, &code).await?;
        signup_check.await?;
        valid
    };
    consume_code(state, app_id, &email, &code, valid).await?;

    // upsert user
    let existing = auth::user_by_email(state, app_id, &email).await?;
    let created = existing.is_none();
    let user = match existing {
        Some(u) => u,
        None => {
            // legacy magic_code_auth.clj:284 `(or guest-user-id (random-uuid))`:
            // a guest upgrading to a NEW email is upgraded in place (same id)
            let uid = prospective_id;
            let mut steps = vec![
                json!(["add-triple", uid, sc::attr_id("$users", "id"), uid]),
                json!(["add-triple", uid, sc::attr_id("$users", "email"), email]),
                json!(["add-triple", uid, sc::attr_id("$users", "type"), "user"]),
            ];
            let attrs = service::load_attrs(state, app_id).await?;
            steps.extend(auth::extra_field_steps(&attrs, uid, extra_fields));
            service::run_system_transact(state, app_id, &Value::Array(steps)).await?;
            auth::AppUser {
                id: uid,
                email: None,
            }
        }
    };
    // guest linking (legacy link-guest): the email already belongs to another
    // user, so the guest row points at it via $users.linkedPrimaryUser
    if let Some(guest) = guest_user {
        if guest.id != user.id {
            let steps = json!([[
                "add-triple",
                guest.id,
                sc::attr_id("$users", "linkedPrimaryUser"),
                user.id
            ]]);
            service::run_system_transact(state, app_id, &steps).await?;
        }
    }
    let token = auth::mint_refresh_token(state, app_id, user.id).await?;
    let user = user_json(state, app_id, user.id, Some(token)).await?;
    Ok(json!({"user": user, "created": created}))
}

pub async fn verify_refresh_token(
    State(state): State<Arc<AppState>>,
    Json(body): Json<Value>,
) -> Response {
    json_or_err(verify_refresh_token_impl(&state, &body).await)
}

async fn verify_refresh_token_impl(state: &AppState, body: &Value) -> Result<Value> {
    // legacy verify-refresh-token-post binds refresh-token before app-id
    // (runtime/routes.clj:155-159)
    let token = body_uuid_param(body, "refresh-token")?;
    let app_id = get_app_id(body, "app-id")?;
    check_auth_limit(state, app_id)?;
    let token = token.to_string();
    let user = auth::user_by_refresh_token(state, app_id, &token)
        .await?
        .ok_or_else(|| {
            InstantError::record_not_found_args(
                "app-user",
                json!({"app-id": app_id, "refresh-token": token}),
            )
        })?;
    let token_uuid = Uuid::parse_str(&token).ok();
    let user = user_json(state, app_id, user.id, token_uuid).await?;
    Ok(json!({"user": user}))
}

pub async fn sign_in_guest(
    State(state): State<Arc<AppState>>,
    Json(body): Json<Value>,
) -> Response {
    json_or_err(sign_in_guest_impl(&state, &body).await)
}

async fn sign_in_guest_impl(state: &AppState, body: &Value) -> Result<Value> {
    let app_id = get_app_id(body, "app-id")?;
    check_auth_limit(state, app_id)?;
    service::get_app(state, app_id).await?;
    let uid = Uuid::new_v4();
    let extra_fields = auth::extra_fields_of(body, "extra-fields");
    auth::assert_signup(state, app_id, uid, None, extra_fields, false).await?;
    let mut steps = vec![
        json!(["add-triple", uid, sc::attr_id("$users", "id"), uid]),
        json!(["add-triple", uid, sc::attr_id("$users", "type"), "guest"]),
    ];
    let attrs = service::load_attrs(state, app_id).await?;
    steps.extend(auth::extra_field_steps(&attrs, uid, extra_fields));
    service::run_system_transact(state, app_id, &Value::Array(steps)).await?;
    let token = auth::mint_refresh_token(state, app_id, uid).await?;
    let user = user_json(state, app_id, uid, Some(token)).await?;
    Ok(json!({"user": user}))
}

/// `POST /runtime/framework/query` — legacy `framework-query-triples`
/// (runtime/routes.clj:728-743), what `@instantdb/core`'s FrameworkClient
/// (SSR) calls: optional bearer refresh token, `app-id` header or `app_id`
/// query param, body `{query, versions}`; answers the permissioned
/// join-rows result plus the app's attrs.
pub async fn framework_query(
    State(state): State<Arc<AppState>>,
    headers: axum::http::HeaderMap,
    axum::extract::Query(params): axum::extract::Query<std::collections::HashMap<String, String>>,
    Json(body): Json<Value>,
) -> Response {
    json_or_err(framework_query_impl(&state, &headers, &params, &body).await)
}

async fn framework_query_impl(
    state: &AppState,
    headers: &axum::http::HeaderMap,
    params: &std::collections::HashMap<String, String>,
    body: &Value,
) -> Result<Value> {
    let app_id = crate::routes::admin::app_id_param(headers, params)?;
    check_auth_limit(state, app_id)?;
    let q = crate::routes::admin::body_query(body)?;
    // legacy req->bearer-token (non-throwing): an absent or unknown token is
    // an anonymous query
    let mut user_id = None;
    if let Some(token) = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|h| h.strip_prefix("Bearer "))
        .map(|s| s.trim())
    {
        user_id = auth::user_by_refresh_token(state, app_id, token)
            .await?
            .map(|u| u.id);
    }
    service::assert_read_allowed(state, app_id).await?;
    let attrs = service::load_attrs(state, app_id).await?;
    let request = crate::ws::request_ctx_from_headers(headers);
    let perms = service::PermsCtx {
        admin: false,
        user_id,
        user_map: None,
        rule_params: None,
        ip: request.ip,
        origin: request.origin,
        show_cel_errors: false,
    };
    let result = service::run_query(state, app_id, &attrs, &perms, q).await?;
    let (wire, _, _) = crate::ws::format_query_result(&result, &attrs, q, false, false);
    Ok(json!({"result": wire, "attrs": attrs.to_wire_visible()}))
}

pub async fn signout(State(state): State<Arc<AppState>>, Json(body): Json<Value>) -> Response {
    json_or_err(signout_impl(&state, &body).await)
}

async fn signout_impl(state: &AppState, body: &Value) -> Result<Value> {
    // legacy signout-post: both params `get-param!`ed as uuids, app_id first
    // (runtime/routes.clj:161-165)
    let app_id = crate::routes::sse::uuid_param(&["body", "app_id"], body.get("app_id"))?;
    let token =
        crate::routes::sse::uuid_param(&["body", "refresh_token"], body.get("refresh_token"))?;
    auth::sign_out(state, app_id, None, Some(&token.to_string())).await?;
    Ok(json!({}))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support as ts;

    /// Legacy codes only use the digits 0-8, so this is never a real one.
    const WRONG: &str = "999999";

    struct VerifyApp {
        state: Arc<AppState>,
        app_id: Uuid,
    }

    impl VerifyApp {
        async fn new(create_rule: &str) -> Self {
            Self::on(ts::bootstrapped_state().await, create_rule).await
        }

        async fn on(state: Arc<AppState>, create_rule: &str) -> Self {
            let app_id = ts::mk_app(&state.pool).await;
            let app = Self { state, app_id };
            app.set_create_rule(create_rule).await;
            app
        }

        async fn set_create_rule(&self, rule: &str) {
            sqlx::query(
                "INSERT INTO rules (app_id, code) VALUES ($1, $2)
                 ON CONFLICT (app_id) DO UPDATE SET code = EXCLUDED.code",
            )
            .bind(self.app_id)
            .bind(json!({"$users": {"allow": {"create": rule}}}))
            .execute(&self.state.pool)
            .await
            .expect("write rules");
        }

        async fn add_user(&self, email: &str) -> Uuid {
            let id = Uuid::new_v4();
            let steps = json!([
                ["add-triple", id, sc::attr_id("$users", "id"), id],
                ["add-triple", id, sc::attr_id("$users", "email"), email]
            ]);
            ts::transact(&self.state, self.app_id, steps).await;
            id
        }

        /// A stored code for this email, and its `$magicCodes` row.
        async fn add_code(&self, email: &str, code: &str) -> Uuid {
            let id = Uuid::new_v4();
            let steps = json!([
                ["add-triple", id, sc::attr_id("$magicCodes", "id"), id],
                [
                    "add-triple",
                    id,
                    sc::attr_id("$magicCodes", "codeHash"),
                    auth::hash_string(code)
                ],
                ["add-triple", id, sc::attr_id("$magicCodes", "email"), email]
            ]);
            ts::transact(&self.state, self.app_id, steps).await;
            id
        }

        async fn add_test_user(&self, email: &str, code: &str) {
            sqlx::query(
                "INSERT INTO app_test_users (id, app_id, email, code) VALUES ($1, $2, $3, $4)",
            )
            .bind(Uuid::new_v4())
            .bind(self.app_id)
            .bind(email)
            .bind(code)
            .execute(&self.state.pool)
            .await
            .expect("write test user");
        }

        async fn expire(&self, code: Uuid) {
            sqlx::query(
                "UPDATE triples SET created_at = created_at - 3 * 24 * 60 * 60 * 1000::bigint
                  WHERE app_id = $1 AND entity_id = $2",
            )
            .bind(self.app_id)
            .bind(code)
            .execute(&self.state.pool)
            .await
            .expect("age the code");
        }

        /// The verify both routes share; `admin` picks the admin route's.
        async fn verify(
            &self,
            admin: bool,
            email: &str,
            code: &str,
            extra: Value,
        ) -> Result<Value> {
            let body = json!({"extra-fields": extra});
            verify_magic_code_core(
                &self.state,
                self.app_id,
                email.into(),
                code.into(),
                &body,
                admin,
            )
            .await
        }

        async fn error(&self, admin: bool, email: &str, code: &str, extra: Value) -> InstantError {
            self.verify(admin, email, code, extra)
                .await
                .expect_err("verify must be refused")
        }
    }

    /// Without a valid code, the client route answers the same for a
    /// registered email, a new one the create rule denies and a new one with
    /// bad extra-fields: no way to tell which emails have an account.
    #[tokio::test]
    async fn a_wrong_code_does_not_reveal_whether_an_email_is_registered() {
        let app = VerifyApp::new("false").await;
        app.add_user("old@example.com").await;
        app.add_code("new@example.com", "123456").await;
        for email in ["old@example.com", "new@example.com", "nocode@example.com"] {
            for extra in [Value::Null, json!({"nope": 1}), json!({"email": "x"})] {
                let e = app.error(false, email, WRONG, extra.clone()).await;
                assert_eq!(
                    (e.error_type.as_str(), e.status, e.message.as_str()),
                    (
                        "record-not-found",
                        400,
                        "Record not found: app-user-magic-code"
                    ),
                    "{email} {extra}"
                );
                let args = json!([{"app-id": app.app_id, "code": WRONG, "email": email}]);
                assert_eq!(e.hint.expect("hint")["args"], args, "{email} {extra}");
            }
        }
    }

    #[tokio::test]
    async fn a_wrong_code_for_an_email_the_rule_allows_is_not_found() {
        let app = VerifyApp::new("data.email.endsWith('@example.com')").await;
        app.add_code("new@example.com", "123456").await;
        let e = app
            .error(false, "new@example.com", WRONG, Value::Null)
            .await;
        assert_eq!(e.error_type, "record-not-found");
        let ok = app
            .verify(false, "new@example.com", "123456", Value::Null)
            .await
            .expect("the wrong try left the code usable");
        assert_eq!(ok["created"], json!(true));
    }

    /// The right code gets the rule's answer, and a denial doesn't burn it.
    #[tokio::test]
    async fn a_denied_signup_keeps_its_code() {
        let app = VerifyApp::new("false").await;
        app.add_code("new@example.com", "123456").await;
        for _ in 0..2 {
            let e = app
                .error(false, "new@example.com", "123456", Value::Null)
                .await;
            assert_eq!(e.error_type, "permission-denied");
            assert_eq!(e.hint.expect("hint")["input"], json!(["$users", "create"]));
        }
        app.set_create_rule("true").await;
        let ok = app
            .verify(false, "new@example.com", "123456", Value::Null)
            .await
            .expect("allowed now");
        assert_eq!(ok["created"], json!(true));
        // and it works once
        let e = app
            .error(false, "new@example.com", "123456", Value::Null)
            .await;
        assert_eq!(e.error_type, "record-not-found");
    }

    /// The create rule is about new users only.
    #[tokio::test]
    async fn an_existing_user_signs_in_when_signups_are_closed() {
        let app = VerifyApp::new("false").await;
        let id = app.add_user("old@example.com").await;
        app.add_code("old@example.com", "123456").await;
        let e = app
            .error(false, "old@example.com", WRONG, Value::Null)
            .await;
        assert_eq!(e.error_type, "record-not-found");
        let ok = app
            .verify(false, "old@example.com", "123456", Value::Null)
            .await
            .expect("sign in");
        assert_eq!(
            (&ok["created"], &ok["user"]["id"]),
            (&json!(false), &json!(id))
        );
    }

    /// The admin route keeps legacy's order: a new user's extra-fields are
    /// validated before the code is looked up. The rule is never checked.
    #[tokio::test]
    async fn admin_verify_validates_extra_fields_before_the_code() {
        let app = VerifyApp::new("false").await;
        app.add_user("old@example.com").await;
        let bad = json!({"nope": 1});
        let e = app.error(true, "new@example.com", WRONG, bad.clone()).await;
        assert_eq!(e.error_type, "validation-failed");
        let e = app.error(true, "new@example.com", WRONG, Value::Null).await;
        assert_eq!(e.error_type, "record-not-found");
        // a returning user's extra-fields are ignored
        let e = app.error(true, "old@example.com", WRONG, bad).await;
        assert_eq!(e.error_type, "record-not-found");
    }

    /// Legacy rolls the delete back, so a retry is told the same thing.
    #[tokio::test]
    async fn an_expired_code_stays_expired() {
        let app = VerifyApp::new("true").await;
        let code = app.add_code("new@example.com", "123456").await;
        app.expire(code).await;
        for _ in 0..2 {
            let e = app
                .error(false, "new@example.com", "123456", Value::Null)
                .await;
            assert_eq!(e.error_type, "record-expired");
        }
    }

    /// Legacy static-test-users-test, on both routes: the static code signs in
    /// every time and leaves sent codes alone; any other code is still wrong.
    #[tokio::test]
    async fn a_test_users_static_code_works_every_time() {
        for admin in [false, true] {
            let app = VerifyApp::new("true").await;
            app.add_test_user("tester@example.com", "424242").await;
            app.add_code("tester@example.com", "123456").await;
            let e = app
                .error(admin, "tester@example.com", WRONG, Value::Null)
                .await;
            assert_eq!(
                (e.error_type.as_str(), e.status),
                ("record-not-found", 400),
                "admin {admin}"
            );
            let args =
                json!([{"app-id": app.app_id, "code": WRONG, "email": "tester@example.com"}]);
            assert_eq!(e.hint.expect("hint")["args"], args, "admin {admin}");

            let mut ids = vec![];
            for (code, created) in [("424242", true), ("424242", false), ("123456", false)] {
                let ok = app
                    .verify(admin, "tester@example.com", code, Value::Null)
                    .await
                    .unwrap_or_else(|e| panic!("admin {admin} {code}: {}", e.message));
                assert_eq!(ok["created"], json!(created), "admin {admin} {code}");
                ids.push(ok["user"]["id"].clone());
            }
            assert!(ids.iter().all(|id| *id == ids[0]), "{ids:?}");

            // the sent code is spent, the static one is not
            let e = app
                .error(admin, "tester@example.com", "123456", Value::Null)
                .await;
            assert_eq!(e.error_type, "record-not-found", "admin {admin}");
            app.verify(admin, "tester@example.com", "424242", Value::Null)
                .await
                .expect("static code again");

            sqlx::query("DELETE FROM app_test_users WHERE app_id = $1")
                .bind(app.app_id)
                .execute(&app.state.pool)
                .await
                .expect("delete test user");
            let e = app
                .error(admin, "tester@example.com", "424242", Value::Null)
                .await;
            assert_eq!(e.error_type, "record-not-found", "admin {admin}");
        }
    }

    /// A static code is good for its own email in its own app.
    #[tokio::test]
    async fn a_static_code_is_bound_to_its_app_and_email() {
        let app = VerifyApp::new("true").await;
        app.add_test_user("tester@example.com", "424242").await;
        app.add_test_user("other@example.com", "313131").await;
        let elsewhere = VerifyApp::new("true").await;
        for (app, email, code) in [
            (&app, "plain@example.com", "424242"),
            (&app, "other@example.com", "424242"),
            (&app, "tester@example.com", "42424"),
            (&app, "tester@example.com", "4242424"),
            (&app, "tester@example.com", ""),
            (&elsewhere, "tester@example.com", "424242"),
        ] {
            for admin in [false, true] {
                let e = app.error(admin, email, code, Value::Null).await;
                assert_eq!(e.error_type, "record-not-found", "{email} {code:?}");
            }
        }
    }

    /// A sent code that happens to equal the static one is used up first; an
    /// expired one doesn't get in the static code's way.
    #[tokio::test]
    async fn a_static_code_outlives_an_equal_sent_code() {
        let app = VerifyApp::new("true").await;
        app.add_test_user("tester@example.com", "424242").await;
        app.add_code("tester@example.com", "424242").await;
        for _ in 0..2 {
            app.verify(false, "tester@example.com", "424242", Value::Null)
                .await
                .expect("sent, then static");
        }
        let expired = app.add_code("tester@example.com", "424242").await;
        app.expire(expired).await;
        app.verify(false, "tester@example.com", "424242", Value::Null)
            .await
            .expect("static, not the expired one");
        // a test user's other expired codes are still expired
        let expired = app.add_code("tester@example.com", "123456").await;
        app.expire(expired).await;
        let e = app
            .error(false, "tester@example.com", "123456", Value::Null)
            .await;
        assert_eq!(e.error_type, "record-expired");
    }

    /// A static code proves the email, it doesn't open closed signups.
    #[tokio::test]
    async fn a_test_users_signup_goes_through_the_signup_check() {
        let app = VerifyApp::new("false").await;
        app.add_test_user("tester@example.com", "424242").await;
        let denied = app
            .error(false, "tester@example.com", "424242", Value::Null)
            .await;
        assert_eq!(denied.error_type, "permission-denied");
        let wrong = app
            .error(false, "tester@example.com", WRONG, Value::Null)
            .await;
        assert_eq!(wrong.error_type, "record-not-found");
        // the admin route skips the rule, not the extra-fields validation
        let bad = app
            .error(true, "tester@example.com", "424242", json!({"nope": 1}))
            .await;
        assert_eq!(bad.error_type, "validation-failed");
        let ok = app
            .verify(true, "tester@example.com", "424242", Value::Null)
            .await
            .expect("admin signup");
        assert_eq!(ok["created"], json!(true));
        // and with a user in place the rule no longer applies
        app.verify(false, "tester@example.com", "424242", Value::Null)
            .await
            .expect("returning test user");
    }

    /// Legacy swallows a failed delivery for a test user
    /// (suppress-send-failure-for-test-user?). Here no send waits for one.
    #[tokio::test]
    async fn a_failed_delivery_does_not_fail_the_send() {
        let pool = ts::bootstrapped_state().await.pool.clone();
        let state = AppState::with_email(
            crate::state::Config::from_env(),
            pool,
            crate::email::EmailConfig::unreachable(),
        );
        let app = VerifyApp::on(state, "true").await;
        crate::email::send_test_email(
            &app.state,
            app.app_id,
            "app",
            "tester@example.com",
            "s",
            "b",
            None,
            None,
        )
        .await
        .expect_err("the provider must be down");
        app.add_test_user("tester@example.com", "424242").await;
        for email in ["tester@example.com", "plain@example.com"] {
            let body = json!({"app-id": app.app_id, "email": email});
            let sent = send_magic_code_impl(&app.state, &body).await;
            assert_eq!(sent.expect("send"), json!({"sent": true}), "{email}");
        }
        app.verify(false, "tester@example.com", "424242", Value::Null)
            .await
            .expect("static code");
    }
}
