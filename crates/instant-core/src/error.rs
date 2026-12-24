use serde_json::{json, Value};

/// Instant-style error carrying the wire fields `type`, `message`, `hint`.
/// See LEGACY util/exception.clj — clients pattern-match on `type` and
/// `hint.record-type`, so shapes here must stay stable.
#[derive(Debug, Clone, thiserror::Error)]
#[error("{message}")]
pub struct InstantError {
    pub error_type: String,
    pub message: String,
    pub hint: Option<Value>,
    pub status: u16,
    /// The database could not be reached or dropped the connection (a
    /// restart, a failover, a pooler recycling its backends): the same read
    /// can succeed once it is back. Never sent to clients.
    pub transient: bool,
}

/// SQLSTATEs of a database that went away or is not accepting connections
/// yet: class 08 (connection exceptions; poolers report a lost backend as
/// 08P01), too_many_connections, admin_shutdown, crash_shutdown,
/// cannot_connect_now and idle_session_timeout.
fn is_transient_sqlstate(code: &str) -> bool {
    code.starts_with("08") || matches!(code, "53300" | "57P01" | "57P02" | "57P03" | "57P05")
}

/// Hyperdrive's own errors, which only the Cloudflare Workers build meets. It
/// uses 58000 for those without a Postgres equivalent; which code comes with
/// a lost origin connection is not documented, so that one goes by its text.
#[cfg(any(test, target_os = "emscripten"))]
fn is_transient_hyperdrive_error(code: Option<&str>, message: &str) -> bool {
    code == Some("58000") || message.starts_with("Connection to the origin database was lost")
}

fn is_transient_db_error(e: &sqlx::Error) -> bool {
    #[cfg(target_os = "emscripten")]
    if let sqlx::Error::Database(db) = e {
        if is_transient_hyperdrive_error(db.code().as_deref(), db.message()) {
            return true;
        }
    }
    match e {
        sqlx::Error::Io(_) | sqlx::Error::PoolTimedOut | sqlx::Error::WorkerCrashed => true,
        sqlx::Error::Database(db) => db.code().is_some_and(|c| is_transient_sqlstate(&c)),
        // how sqlx reports a connection accepted and then closed before the
        // TLS negotiation's answer (a port proxy or pooler whose Postgres is
        // down); its other protocol errors would only repeat
        sqlx::Error::Protocol(m) => m.starts_with("unexpected response from SSLRequest"),
        _ => false,
    }
}

impl InstantError {
    pub fn new(
        error_type: &str,
        status: u16,
        message: impl Into<String>,
        hint: Option<Value>,
    ) -> Self {
        Self {
            error_type: error_type.to_string(),
            message: message.into(),
            hint,
            status,
            transient: false,
        }
    }

    pub fn validation_failed(input_type: &str, message: impl Into<String>, errors: Value) -> Self {
        let message = message.into();
        Self::new(
            "validation-failed",
            400,
            format!("Validation failed for {}: {}", input_type, message),
            Some(json!({"data-type": input_type, "errors": errors})),
        )
    }

    /// Legacy `throw-validation-err!` (util/exception.clj:391-405) with the
    /// offending `input` in the hint: the message is the bare
    /// "Validation failed for <type>" when no error carries a `message`,
    /// else that plus the messages joined with ", ".
    pub fn validation_failed_input(input_type: &str, input: Value, errors: Value) -> Self {
        let msgs: Vec<&str> = errors
            .as_array()
            .map(|a| {
                a.iter()
                    .filter_map(|e| e.get("message").and_then(|m| m.as_str()))
                    .collect()
            })
            .unwrap_or_default();
        let message = if msgs.is_empty() {
            format!("Validation failed for {input_type}")
        } else {
            format!("Validation failed for {input_type}: {}", msgs.join(", "))
        };
        Self::new(
            "validation-failed",
            400,
            message,
            Some(json!({"data-type": input_type, "input": input, "errors": errors})),
        )
    }

    /// Legacy `assert-record!` (util/exception.clj:125-135): the lookup
    /// args ride in the hint next to `record-type`.
    pub fn record_not_found_args(record_type: &str, args: Value) -> Self {
        Self::new(
            "record-not-found",
            400,
            format!("Record not found: {record_type}"),
            Some(json!({"args": [args], "record-type": record_type})),
        )
    }

    pub fn record_not_found(record_type: &str, message: impl Into<String>) -> Self {
        Self::new(
            "record-not-found",
            400,
            message,
            Some(json!({"record-type": record_type})),
        )
    }

    pub fn record_not_unique(
        etype: &str,
        label: &str,
        attr_id: Option<&str>,
        value: Option<&Value>,
    ) -> Self {
        Self::new(
            "record-not-unique",
            400,
            format!(
                "`{label}` is a unique attribute on `{etype}` and an entity already exists with `{etype}.{label}` = {}",
                value.map(|v| v.to_string()).unwrap_or_else(|| "<value>".to_string())
            ),
            Some(json!({
                "record-type": "triples",
                "attr-id": attr_id,
                "etype": etype,
                "label": label,
                "value": value,
            })),
        )
    }

    pub fn permission_denied(input: Value, message: impl Into<String>) -> Self {
        Self::new(
            "permission-denied",
            400,
            message,
            Some(json!({"input": input, "expected": "perms-pass?"})),
        )
    }

    pub fn param_missing(message: impl Into<String>) -> Self {
        Self::new("param-missing", 400, message, None)
    }

    pub fn param_malformed(message: impl Into<String>) -> Self {
        Self::new("param-malformed", 400, message, None)
    }

    /// Legacy `throw-record-not-unique!` for a unique violation it has no
    /// richer message for (util/exception.clj:278-286, :630-631): the record
    /// type is the violated table's `kw-table-name` (dasherized, singular),
    /// e.g. a cardinality-one link flip colliding on `ea_index` is
    /// "Record not unique: triple".
    pub fn record_not_unique_table(table: Option<&str>) -> Self {
        let table = table.unwrap_or("unknown").replace('_', "-");
        let kind = if let Some(stem) = table.strip_suffix("ies") {
            format!("{stem}y")
        } else if let Some(stem) = table.strip_suffix('s') {
            stem.to_string()
        } else {
            table
        };
        Self::new(
            "record-not-unique",
            400,
            format!("Record not unique: {kind}"),
            Some(json!({"record-type": kind})),
        )
    }

    /// Errors legacy surfaces as Postgres RAISEs (util/exception.clj:770-775):
    /// type `sql-raise`, status 400, message "Raised Exception: ...", hint
    /// carrying the raised text as `constraint`.
    pub fn sql_raise(server_message: impl Into<String>) -> Self {
        let m = server_message.into();
        Self::new(
            "sql-raise",
            400,
            format!("Raised Exception: {m}"),
            Some(json!({"table": null, "condition": "raise-exception", "constraint": m})),
        )
    }

    /// Legacy `throw-query-timeout!` (util/exception.clj:467-469), also what
    /// a statement cancelled by its timeout becomes. HTTP answers it 429 like
    /// `rate-limited` (util/http.clj:192-194); the socket says 400.
    pub fn query_timeout() -> Self {
        InstantError::new("timeout", 429, "The query took too long to complete.", None)
    }

    /// Legacy psql-throw! :untranslatable-character (util/exception.clj:
    /// 743-751) for a `\u0000` Postgres text cannot hold: a client input
    /// error, also when the value is a query's comparison bound.
    pub fn null_bytes(table: Option<&str>, constraint: Option<&str>) -> Self {
        Self::new(
            "validation-failed",
            400,
            "A value in the transaction contains null bytes, which cannot be stored.",
            Some(json!({
                "table": table,
                "condition": "untranslatable-character",
                "constraint": constraint,
            })),
        )
    }

    pub fn internal(message: impl Into<String>) -> Self {
        Self::new("internal-error", 500, message, None)
    }

    /// 429 rate-limited (util/exception.clj:484-509): hint carries a
    /// machine-readable `retry-after` in whole seconds, rounded up.
    pub fn rate_limited(message: impl Into<String>, retry_after_secs: u64) -> Self {
        Self::new(
            "rate-limited",
            429,
            message,
            Some(json!({"retry-after": retry_after_secs})),
        )
    }

    /// A Postgres deadlock (40P01) or serialization failure (40001): the
    /// whole DB transaction can be retried from the start.
    pub fn is_tx_conflict(&self) -> bool {
        self.error_type == "sql-exception"
            && matches!(
                self.hint
                    .as_ref()
                    .and_then(|h| h.get("condition"))
                    .and_then(|c| c.as_str()),
                Some("deadlock-detected" | "serialization-failure")
            )
    }

    /// JSON body for HTTP error responses / fields for ws `error` op.
    /// Legacy `instant-ex->bad-request` (util/http.clj:148-158) always
    /// emits the `hint` key, null when the exception carried none.
    pub fn to_body(&self) -> Value {
        json!({
            "type": self.error_type,
            "message": self.message,
            "hint": self.hint.clone().unwrap_or(Value::Null),
        })
    }
}

impl From<sqlx::Error> for InstantError {
    fn from(e: sqlx::Error) -> Self {
        let transient = is_transient_db_error(&e);
        InstantError {
            transient,
            ..Self::from_db_error(e)
        }
    }
}

impl InstantError {
    fn from_db_error(e: sqlx::Error) -> Self {
        if let sqlx::Error::Database(db) = &e {
            if db.code().as_deref() == Some("23505") {
                // Unique violations are translated by callers that know the attr;
                // this is the generic fallback.
                return InstantError::record_not_unique_table(db.table());
            }
            // legacy psql-throw! (util/exception.clj): a statement cancelled
            // by the statement timeout, and an idle-in-transaction kill
            match db.code().as_deref() {
                Some("57014") => return InstantError::query_timeout(),
                Some("25P03") => {
                    return InstantError::new(
                        "timeout",
                        429,
                        "The transaction took too long to complete.",
                        None,
                    )
                }
                _ => {}
            }
            // legacy psql-throw! :check-violation (util/exception.clj:709-714):
            // the orgs title length check has its own message, wherever the
            // org row is written (POST /dash/orgs, the org rename);
            // differential fuzz-dash seeds 106380 / 106392
            if db.code().as_deref() == Some("23514") && db.constraint() == Some("orgs_title_check")
            {
                return InstantError::new(
                    "validation-failed",
                    400,
                    "The title for the org is too long. The maximum length is 140 characters.",
                    Some(json!({
                        "table": db.table(),
                        "condition": "check-violation",
                        "constraint": "orgs_title_check",
                    })),
                );
            }
            // legacy psql-throw! :raise-exception (util/exception.clj:753-775):
            // the trigger that keeps required attrs off `$` namespaces
            // (migration 92) has its own message, any other RAISE is a
            // `sql-raise`
            if db.code().as_deref() == Some("P0001") {
                let raised = db.message();
                if raised == "required_set_on_reserved_attrs" {
                    return InstantError::new(
                        "validation-failed",
                        400,
                        "You can't create a required system attribute. Make sure it's optional. \
                         Check out the docs to learn more: \
                         https://www.instantdb.com/docs/modeling-data#required-constraints",
                        None,
                    );
                }
                return InstantError::sql_raise(raised);
            }
            // legacy psql-throw! :untranslatable-character
            // (util/exception.clj:743-751): a string Postgres text cannot
            // hold (`\u0000` in a jsonb value) is the client's input error
            if db.code().as_deref() == Some("22P05") {
                let detail = db
                    .try_downcast_ref::<sqlx::postgres::PgDatabaseError>()
                    .and_then(|d| d.detail())
                    .unwrap_or_default();
                let mut e = InstantError::null_bytes(db.table(), db.constraint());
                if !detail.contains("\\u0000") {
                    e.message =
                        "A value in the transaction contains characters that cannot be stored."
                            .into();
                }
                return e;
            }
            // legacy default-psql-throw! (util/exception.clj:616-621): any
            // other database error is a 500 `sql-exception` named for its
            // condition (a LIKE pattern ending in `\`, a timestamp out of
            // range, ...). A lock conflict is one too; transact retries
            // those (service::run_transact), so a client only sees one once
            // the retries run out.
            if let Some(state) = db.code() {
                let condition = crate::pg_conditions::condition(&state);
                return InstantError::new(
                    "sql-exception",
                    500,
                    format!("SQL Exception: {condition}"),
                    Some(json!({
                        "table": db.table(),
                        "condition": condition,
                        "constraint": db.constraint(),
                    })),
                );
            }
        }
        InstantError::internal(format!("database error: {e}"))
    }
}

pub type Result<T> = std::result::Result<T, InstantError>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn record_not_unique_names_the_singular_table_like_legacy() {
        let e = InstantError::record_not_unique_table(Some("triples"));
        assert_eq!(e.message, "Record not unique: triple");
        assert_eq!(e.hint, Some(json!({"record-type": "triple"})));
        assert_eq!(
            InstantError::record_not_unique_table(Some("app_admin_tokens")).message,
            "Record not unique: app-admin-token"
        );
        assert_eq!(
            InstantError::record_not_unique_table(Some("app_email_verification_queries")).message,
            "Record not unique: app-email-verification-query"
        );
        assert_eq!(
            InstantError::record_not_unique_table(None).message,
            "Record not unique: unknown"
        );
    }

    #[test]
    fn only_a_lost_or_unavailable_database_is_transient() {
        let lost = std::io::Error::from(std::io::ErrorKind::UnexpectedEof);
        assert!(InstantError::from(sqlx::Error::Io(lost)).transient);
        assert!(InstantError::from(sqlx::Error::PoolTimedOut).transient);
        assert!(!InstantError::from(sqlx::Error::PoolClosed).transient);
        let bug = sqlx::Error::Protocol("too many arguments for query".into());
        assert!(!InstantError::from(bug).transient);
        assert!(!InstantError::from(sqlx::Error::RowNotFound).transient);
        assert!(!InstantError::internal("not a database error").transient);

        for code in ["08006", "08P01", "53300", "57P01", "57P02", "57P03"] {
            assert!(is_transient_sqlstate(code), "{code}");
        }
        // a statement timeout, a bad LIKE pattern, a unique violation, a
        // syntax error, a dropped database
        for code in ["57014", "22025", "23505", "42601", "57P04"] {
            assert!(!is_transient_sqlstate(code), "{code}");
        }
    }

    #[test]
    fn hyperdrive_outages_are_transient_only_in_the_workers_build() {
        let lost = "Connection to the origin database was lost.";
        assert!(is_transient_hyperdrive_error(None, lost));
        assert!(is_transient_hyperdrive_error(
            Some("58000"),
            "Internal error."
        ));
        assert!(!is_transient_hyperdrive_error(
            Some("42601"),
            "syntax error"
        ));
        assert!(!is_transient_sqlstate("58000"));
    }

    #[test]
    fn database_errors_take_legacy_condition_names() {
        use crate::pg_conditions::condition;
        // the retryable ones service::run_transact looks for
        assert_eq!(condition("40P01"), "deadlock-detected");
        assert_eq!(condition("40001"), "serialization-failure");
        // value-edge errors the differential fuzz pins against legacy
        assert_eq!(condition("22025"), "invalid-escape-sequence");
        assert_eq!(condition("22008"), "datetime-field-overflow");
        assert_eq!(condition("22021"), "character-not-in-repertoire");
        assert_eq!(condition("22P05"), "untranslatable-character");
        assert_eq!(condition("ZZZZZ"), "unknown");
    }
}
