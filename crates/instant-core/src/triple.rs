//! Triple write primitives. Port of LEGACY db/model/triple.clj semantics:
//! cardinality-one upsert, many-cardinality add, lookup refs, deep-merge,
//! delete-entity with cascade, indexed-null backfill.

use std::collections::{HashMap, HashSet};

use serde_json::{json, Map, Value};
use sqlx::{PgConnection, Row};
use uuid::Uuid;

use crate::attr::{Attr, AttrMap, ValueType};
use crate::error::{InstantError, Result};

/// Entity reference in a tx-step: a concrete uuid or a lookup ref
/// `[unique-attr-id, value]`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum EidRef {
    Id(Uuid),
    Lookup(Uuid, CanonicalValue),
}

/// serde_json::Value wrapper with Eq/Hash via canonical text, so lookups can
/// key hash maps.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct CanonicalValue(pub String);

impl CanonicalValue {
    pub fn of(v: &Value) -> Self {
        CanonicalValue(v.to_string())
    }
    pub fn value(&self) -> Value {
        serde_json::from_str(&self.0).unwrap_or(Value::Null)
    }
}

pub fn parse_eid(v: &Value) -> Result<EidRef> {
    match v {
        Value::String(s) => Uuid::parse_str(s).map(EidRef::Id).map_err(|_| {
            InstantError::validation_failed(
                "tx-steps",
                format!("expected a uuid or lookup ref, got {s:?}"),
                json!([]),
            )
        }),
        Value::Array(arr) if arr.len() == 2 => {
            let attr_id = arr[0]
                .as_str()
                .and_then(|s| Uuid::parse_str(s).ok())
                .ok_or_else(|| {
                    InstantError::validation_failed(
                        "tx-steps",
                        "lookup ref must be [attr-uuid, value]",
                        json!([]),
                    )
                })?;
            Ok(EidRef::Lookup(attr_id, CanonicalValue::of(&arr[1])))
        }
        other => Err(InstantError::validation_failed(
            "tx-steps",
            format!("expected a uuid or lookup ref, got {other}"),
            json!([]),
        )),
    }
}

/// Is this triple value a lookup ref? (2-array whose first element is a uuid
/// string, used as the value of a ref attr.)
pub fn value_lookup(v: &Value) -> Option<(Uuid, CanonicalValue)> {
    if let Value::Array(arr) = v {
        if arr.len() == 2 {
            if let Some(id) = arr[0].as_str().and_then(|s| Uuid::parse_str(s).ok()) {
                return Some((id, CanonicalValue::of(&arr[1])));
            }
        }
    }
    None
}

pub const JSON_NULL_MD5: &str = "37a6259cc0c1dae299a7866489dff0bd";

/// Resolves lookup refs to entity ids. `create_missing`: upsert semantics for
/// eid-position lookups in add/merge steps.
pub struct LookupResolver {
    pub resolved: HashMap<(Uuid, CanonicalValue), Uuid>,
    /// entities created by lookup upserts in this tx
    pub created: HashSet<Uuid>,
    /// legacy validates lookup namespaces only on the non-admin path
    /// (permissioned_transaction.clj:683-687); admins fall through to the
    /// plain "does not exist" lookup miss
    pub validate_namespaces: bool,
}

impl Default for LookupResolver {
    fn default() -> Self {
        Self::new()
    }
}

impl LookupResolver {
    pub fn new() -> Self {
        LookupResolver {
            resolved: HashMap::new(),
            created: HashSet::new(),
            validate_namespaces: false,
        }
    }

    fn validate_lookup_attr(attrs: &AttrMap, attr_id: &Uuid) -> Result<Attr> {
        // legacy resolves lookup attrs via a unique-only join and RAISEs when
        // the attr is missing or not unique (triple.clj hsql-attr-id-or-raise;
        // verified live by scripts/differential/replay.mjs step 16)
        let attr = attrs.get(attr_id).filter(|a| a.is_unique).ok_or_else(|| {
            InstantError::sql_raise(format!(
                "We could not find an attribute with id = '{attr_id}'"
            ))
        })?;
        Ok(attr.clone())
    }

    /// Resolve one lookup, optionally creating the entity (with its lookup
    /// triple + id triple) when missing.
    pub async fn resolve(
        &mut self,
        conn: &mut PgConnection,
        app_id: Uuid,
        attrs: &AttrMap,
        attr_id: Uuid,
        value: &CanonicalValue,
        create_missing: bool,
    ) -> Result<Option<Uuid>> {
        let key = (attr_id, value.clone());
        if let Some(eid) = self.resolved.get(&key) {
            return Ok(Some(*eid));
        }
        let attr = Self::validate_lookup_attr(attrs, &attr_id)?;
        let row = sqlx::query(
            "SELECT entity_id FROM triples
             WHERE app_id = $1 AND attr_id = $2 AND av
               AND json_null_to_null(value) IS NOT DISTINCT FROM json_null_to_null($3::jsonb)",
        )
        .bind(app_id)
        .bind(attr_id)
        .bind(&value.0)
        .fetch_optional(&mut *conn)
        .await?;
        if let Some(row) = row {
            let eid: Uuid = row.get("entity_id");
            self.resolved.insert(key, eid);
            return Ok(Some(eid));
        }
        if !create_missing {
            return Ok(None);
        }
        // Create the entity: id = the value itself when the lookup attr is the
        // id attr, else a fresh uuid.
        let eid = if attr.label == "id" {
            value
                .value()
                .as_str()
                .and_then(|s| Uuid::parse_str(s).ok())
                .ok_or_else(|| {
                    InstantError::validation_failed(
                        "lookup",
                        "id lookup value must be a uuid",
                        json!([]),
                    )
                })?
        } else {
            Uuid::new_v4()
        };
        let flags = attr.flags();
        // Concurrent upserts of the same lookup race between the SELECT above
        // and this INSERT. Like legacy's lookup-ref-inserts CTE
        // (triple.clj:312-319), the insert is ON CONFLICT DO NOTHING on the
        // av unique index: the loser waits for the winner to commit, inserts
        // nothing, and re-reads the winner's entity below (a new statement,
        // so read committed sees the committed row).
        let inserted = sqlx::query(
            "INSERT INTO triples (app_id, entity_id, attr_id, value, value_md5,
                                  ea, eav, av, ave, vae, checked_data_type)
             VALUES ($1, $2, $3, $4::jsonb, md5(($4::jsonb)::text),
                     $5, $6, $7, $8, $9, $10::checked_data_type)
             ON CONFLICT (app_id, attr_id, json_null_to_null(value)) WHERE av
             DO NOTHING",
        )
        .bind(app_id)
        .bind(eid)
        .bind(attr_id)
        .bind(&value.0)
        .bind(flags.ea)
        .bind(flags.eav)
        .bind(flags.av)
        .bind(flags.ave)
        .bind(flags.vae)
        .bind(attr.checked_data_type.map(|c| c.as_str()))
        .execute(&mut *conn)
        .await
        .map_err(|e| translate_unique_violation(e, attrs))?;
        if inserted.rows_affected() == 0 {
            // lost the race: another transaction created the entity first
            let row = sqlx::query(
                "SELECT entity_id FROM triples
                 WHERE app_id = $1 AND attr_id = $2 AND av
                   AND json_null_to_null(value) IS NOT DISTINCT FROM json_null_to_null($3::jsonb)",
            )
            .bind(app_id)
            .bind(attr_id)
            .bind(&value.0)
            .fetch_one(&mut *conn)
            .await?;
            let eid: Uuid = row.get("entity_id");
            self.resolved.insert(key, eid);
            return Ok(Some(eid));
        }
        self.resolved.insert(key, eid);
        self.created.insert(eid);
        Ok(Some(eid))
    }
}

/// `DatabaseError` itself exposes message/constraint/table; the Postgres
/// driver keeps the detail line (the failing row / key values) on its own
/// concrete error type.
fn pg_detail(db: &dyn sqlx::error::DatabaseError) -> Option<&str> {
    db.try_downcast_ref::<sqlx::postgres::PgDatabaseError>()
        .and_then(|d| d.detail())
}

/// Split a Postgres detail tuple/CSV without breaking commas inside JSON
/// values, quoted strings, arrays or nested tuples.
fn split_pg_list(s: &str) -> Vec<String> {
    let mut out = vec![];
    let mut cur = String::new();
    let mut quote = false;
    let mut escape = false;
    let mut depth = 0i32;
    for c in s.chars() {
        if quote {
            cur.push(c);
            if escape {
                escape = false;
            } else if c == '\\' {
                escape = true;
            } else if c == '"' {
                quote = false;
            }
            continue;
        }
        match c {
            '"' => {
                quote = true;
                cur.push(c);
            }
            '(' | '[' | '{' => {
                depth += 1;
                cur.push(c);
            }
            ')' | ']' | '}' => {
                depth -= 1;
                cur.push(c);
            }
            ',' if depth == 0 => {
                out.push(cur.trim().to_string());
                cur.clear();
            }
            _ => cur.push(c),
        }
    }
    out.push(cur.trim().to_string());
    out
}

/// Parse the column/value map of an error detail: a unique violation's
/// `Key (a, b)=(1, 2)` or a check violation's `Failing row contains (...)`
/// (the triples column order from migration 01). Mirrors legacy
/// `parse-unique-detail` / `extract-triple-from-constraint`.
fn pg_detail_map(detail: &str) -> Option<HashMap<String, String>> {
    if let Some(rest) = detail.strip_prefix("Key (") {
        let (cols, vals) = rest.split_once(")=(")?;
        let vals = vals.rsplit_once(')').map(|(v, _)| v).unwrap_or(vals);
        let cols = split_pg_list(cols);
        let vals = split_pg_list(vals);
        return Some(cols.into_iter().zip(vals).collect());
    }
    if !detail.contains("Failing row contains (") {
        return None;
    }
    // Legacy reads the columns positionally between commas, keeping the
    // first four and the last ten borders so commas inside the value don't
    // shift the other columns. Postgres cuts each value of this detail to
    // 64 bytes + "...", so a long string value arrives with an unbalanced
    // quote: a quote-aware split would swallow the rest of the row into it.
    let open = detail.find('(')?;
    let close = detail.rfind(')')?;
    let mut all = vec![open];
    all.extend(detail.match_indices(',').map(|(i, _)| i));
    all.push(close);
    let mut borders: Vec<usize> = all.iter().take(4).copied().collect();
    borders.extend(all.iter().skip(all.len().saturating_sub(10)).copied());
    let cols = [
        "app_id",
        "entity_id",
        "attr_id",
        "value",
        "value_md5",
        "ea",
        "eav",
        "av",
        "ave",
        "vae",
        "created_at",
        "checked_data_type",
    ];
    let mut out = HashMap::new();
    for (col, w) in cols.into_iter().zip(borders.windows(2)) {
        let (start, end) = (w[0], w[1]);
        if start >= end {
            return None;
        }
        out.insert(col.to_string(), detail[start + 1..end].trim().to_string());
    }
    Some(out)
}

fn json_type_name(v: &Value) -> &'static str {
    match v {
        Value::Null => "null",
        Value::Bool(_) => "boolean",
        Value::Number(_) => "number",
        Value::String(_) => "string",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
    }
}

fn triple_unique_error(detail: &str, attrs: &AttrMap) -> Option<InstantError> {
    let m = pg_detail_map(detail)?;
    let attr_id = m.get("attr_id").and_then(|s| Uuid::parse_str(s).ok())?;
    let value = m.get("json_null_to_null(value)")?.clone();
    let attr = attrs.get(&attr_id)?;
    let message = format!(
        "`{}` is a unique attribute on `{}` and an entity already exists with `{}.{}` = {}",
        attr.label, attr.etype, attr.etype, attr.label, value
    );
    Some(InstantError::new(
        "record-not-unique",
        400,
        message,
        Some(json!({
            "record-type": "triple",
            "attr-id": attr_id,
            "etype": attr.etype,
            "label": attr.label,
            "value": value,
        })),
    ))
}

fn triple_check_error(
    detail: &str,
    attrs: &AttrMap,
    constraint: Option<&str>,
) -> Option<InstantError> {
    let m = pg_detail_map(detail)?;
    let attr_id = m.get("attr_id").and_then(|s| Uuid::parse_str(s).ok());
    let attr = attr_id.and_then(|id| attrs.get(&id));
    let value_raw = m.get("value")?.clone();
    // a value Postgres cut short is no longer JSON: legacy hands back the
    // raw text (leading quote and trailing "..." included)
    let (value, truncated) = match serde_json::from_str::<Value>(&value_raw) {
        Ok(v) => (v, false),
        Err(_) => (Value::String(value_raw), true),
    };
    let name = attr.map(|a| format!("{}.{}", a.etype, a.label));
    let checked = m
        .get("checked_data_type")
        .cloned()
        .filter(|s| s != "null" && !s.is_empty());
    let message = match constraint {
        Some("valid_value_data_type") => {
            let mut msg = String::from("Invalid value type");
            if let Some(name) = &name {
                msg.push_str(&format!(" for {name}."));
            } else {
                msg.push('.');
            }
            if let Some(cdt) = &checked {
                msg.push_str(&format!(" Value must be a {cdt}"));
                if truncated {
                    msg.push('.');
                } else {
                    msg.push_str(&format!(
                        " but the provided value type is {}.",
                        json_type_name(&value)
                    ));
                }
            }
            msg
        }
        Some("indexed_values_are_constrained") => {
            if m.get("av").map(String::as_str) == Some("t") {
                "Value is too large for a unique attribute.".to_string()
            } else {
                "Value is too large for an indexed attribute.".to_string()
            }
        }
        Some("valid_ref_value") => "Linked value must be a valid uuid.".to_string(),
        other => format!("Check Violation: {}", other.unwrap_or("unknown")),
    };
    let mut hint = Map::new();
    if let Some(attr) = attr {
        hint.insert("namespace".into(), json!(attr.etype));
        hint.insert("attribute".into(), json!(attr.label));
    }
    hint.insert("value".into(), value);
    hint.insert(
        "checked-data-type".into(),
        checked.map(Value::String).unwrap_or(Value::Null),
    );
    hint.insert(
        "attr-id".into(),
        attr_id.map(|id| json!(id)).unwrap_or(Value::Null),
    );
    hint.insert(
        "entity-id".into(),
        m.get("entity_id")
            .and_then(|s| Uuid::parse_str(s).ok())
            .map(|id| json!(id))
            .unwrap_or(Value::Null),
    );
    if constraint == Some("indexed_values_are_constrained") {
        hint.insert("value-too-large?".into(), json!(true));
    }
    Some(InstantError::new(
        "validation-failed",
        400,
        message,
        Some(Value::Object(hint)),
    ))
}

/// A write against an attr update (av/ea/attrs unique constraints): legacy's
/// update-multi! goes through the same SQL exception translation as triple
/// writes, so a flag flip that makes existing values collide reports the
/// detailed unique-triple error, while a rename colliding on an attr/ident
/// unique row is the generic `Record not unique: attr`.
pub fn translate_attr_write_violation(e: sqlx::Error, attr: &Attr) -> InstantError {
    if let sqlx::Error::Database(db) = &e {
        if db.code().as_deref() == Some("23505") {
            let constraint = db.constraint();
            let detail = pg_detail(db.as_ref()).unwrap_or_default();
            if constraint == Some("av_index") {
                if let Some(m) = pg_detail_map(detail) {
                    if let Some(value) = m.get("json_null_to_null(value)") {
                        let message = format!(
                            "`{}` is a unique attribute on `{}` and an entity already exists with `{}.{}` = {}",
                            attr.label, attr.etype, attr.etype, attr.label, value
                        );
                        return InstantError::new(
                            "record-not-unique",
                            400,
                            message,
                            Some(json!({
                                "record-type": "triple",
                                "attr-id": attr.id,
                                "etype": attr.etype,
                                "label": attr.label,
                                "value": value,
                            })),
                        );
                    }
                }
            }
            if constraint == Some("app_ident_uq") {
                if let Some(m) = pg_detail_map(detail) {
                    if let (Some(etype), Some(label)) = (m.get("etype"), m.get("label")) {
                        return InstantError::new(
                            "record-not-unique",
                            400,
                            format!("`{label}` already exists on `{etype}`"),
                            Some(json!({"record-type": "ident", "etype": etype, "label": label})),
                        );
                    }
                }
            }
            if matches!(
                constraint,
                Some("attrs_etype_label_unique" | "attrs_reverse_etype_label_unique")
            ) {
                return InstantError::new(
                    "record-not-unique",
                    400,
                    "Record not unique: attr",
                    Some(json!({"record-type": "attr"})),
                );
            }
        }
    }
    e.into()
}

pub fn translate_unique_violation(e: sqlx::Error, attrs: &AttrMap) -> InstantError {
    if let sqlx::Error::Database(db) = &e {
        let constraint = db.constraint();
        let detail = pg_detail(db.as_ref()).unwrap_or_default();
        if db.code().as_deref() == Some("23505") {
            if constraint == Some("av_index") {
                if let Some(err) = triple_unique_error(detail, attrs) {
                    return err;
                }
            }
            if constraint == Some("app_ident_uq") {
                if let Some(m) = pg_detail_map(detail) {
                    if let (Some(etype), Some(label)) = (m.get("etype"), m.get("label")) {
                        return InstantError::new(
                            "record-not-unique",
                            400,
                            format!("`{label}` already exists on `{etype}`"),
                            Some(json!({"record-type": "ident", "etype": etype, "label": label})),
                        );
                    }
                }
            }
            return InstantError::record_not_unique_table(db.table());
        }
        if db.code().as_deref() == Some("23514") {
            if let Some(err) = triple_check_error(detail, attrs, constraint) {
                return err;
            }
        }
    }
    e.into()
}

/// One resolved triple ready for insert.
#[derive(Debug, Clone)]
pub struct ResolvedTriple {
    pub entity_id: Uuid,
    pub attr: Attr,
    pub value: Value,
}

/// A `number` attr's value past the double range (`1e400`): its index
/// expression (`triples_extract_number_value`, a double) cannot hold it.
/// Legacy reads such a token as a Java Infinity, writes it as the string
/// "Infinity" and refuses that with the `valid_value_data_type` error
/// ("... the provided value type is string"); this answers with the same
/// error shape (docs/PARITY.md), naming what is wrong with the value.
fn past_double_range_error(t: &ResolvedTriple) -> Option<InstantError> {
    if t.attr.checked_data_type != Some(crate::attr::CheckedDataType::Number) {
        return None;
    }
    let Value::Number(n) = &t.value else {
        return None;
    };
    if n.as_f64().is_some_and(f64::is_finite) {
        return None;
    }
    Some(InstantError::new(
        "validation-failed",
        400,
        format!(
            "Invalid value type for {}.{}. Value must be a number but the provided value is outside the range of a double.",
            t.attr.etype, t.attr.label
        ),
        Some(json!({
            "namespace": t.attr.etype,
            "attribute": t.attr.label,
            "value": t.value,
            "checked-data-type": "number",
            "attr-id": t.attr.id,
            "entity-id": t.entity_id,
        })),
    ))
}

/// Parallel columns for a multi-row triple insert (UNNEST binding).
struct InsertCols {
    entity_ids: Vec<Uuid>,
    attr_ids: Vec<Uuid>,
    values: Vec<String>,
    ea: Vec<bool>,
    eav: Vec<bool>,
    av: Vec<bool>,
    ave: Vec<bool>,
    vae: Vec<bool>,
    cdt: Vec<Option<String>>,
}

impl InsertCols {
    fn with_capacity(n: usize) -> InsertCols {
        InsertCols {
            entity_ids: Vec::with_capacity(n),
            attr_ids: Vec::with_capacity(n),
            values: Vec::with_capacity(n),
            ea: Vec::with_capacity(n),
            eav: Vec::with_capacity(n),
            av: Vec::with_capacity(n),
            ave: Vec::with_capacity(n),
            vae: Vec::with_capacity(n),
            cdt: Vec::with_capacity(n),
        }
    }
    fn push(&mut self, t: &ResolvedTriple) {
        let flags = t.attr.flags();
        self.entity_ids.push(t.entity_id);
        self.attr_ids.push(t.attr.id);
        self.values.push(t.value.to_string());
        self.ea.push(flags.ea);
        self.eav.push(flags.eav);
        self.av.push(flags.av);
        self.ave.push(flags.ave);
        self.vae.push(flags.vae);
        self.cdt
            .push(t.attr.checked_data_type.map(|c| c.as_str().to_string()));
    }
}

/// Result of an add-triple batch, mirroring the signals legacy's
/// `insert-multi-new!` leaves in the WAL for webhooks:
/// - `created`: entities whose id triple was inserted fresh (a create)
/// - `changed`: entities whose non-id value changed or whose new ref row was
///   inserted (the `changed-entities` CTE that lets legacy write the id triple
///   as an update marker)
pub struct InsertResult {
    pub created: HashSet<Uuid>,
    pub changed: HashSet<Uuid>,
    /// the `(entity, attr)` rows legacy's statement would return, i.e. what
    /// it hands validate-required!. A duplicate ref row and an unchanged value
    /// are not in it, nor is the `id` row of an existing entity nothing else
    /// changed on (`ea-id-inserts`): an id-only `update({})` checks nothing.
    pub written: Vec<(Uuid, Uuid)>,
}

/// Insert a batch of add-triple writes. Returns the entities this statement
/// created and the existing entities it actually changed (triple.clj
/// `insert-multi-new!`).
pub async fn insert_triples(
    conn: &mut PgConnection,
    app_id: Uuid,
    attrs: &AttrMap,
    triples: &[ResolvedTriple],
) -> Result<InsertResult> {
    for t in triples {
        if let Some(e) = past_double_range_error(t) {
            return Err(e);
        }
    }
    let mut created: HashSet<Uuid> = HashSet::new();
    let mut changed: HashSet<Uuid> = HashSet::new();
    let mut written: Vec<(Uuid, Uuid)> = vec![];
    // existing entities' `id` rows; they count as written only if the batch
    // changed something else of the entity
    let mut rewritten_ids: Vec<(Uuid, Uuid)> = vec![];

    // Split ea (cardinality-one upsert) from non-ea; dedupe ea keeping the last
    // write per (entity, attr).
    let mut ea_last: HashMap<(Uuid, Uuid), &ResolvedTriple> = HashMap::new();
    let mut ea_order: Vec<(Uuid, Uuid)> = vec![];
    let mut non_ea: Vec<&ResolvedTriple> = vec![];
    for t in triples {
        if t.attr.flags().ea {
            let key = (t.entity_id, t.attr.id);
            if ea_last.insert(key, t).is_none() {
                ea_order.push(key);
            }
        } else {
            non_ea.push(t);
        }
    }
    let mut id_attr_ids: Vec<Uuid> = ea_last
        .values()
        .filter(|t| t.attr.label == "id")
        .map(|t| t.attr.id)
        .collect();
    id_attr_ids.sort_unstable();
    id_attr_ids.dedup();

    // One multi-row statement per group (UNNEST over parallel arrays): a
    // 300-triple seed is two round trips instead of 300, and the
    // change-capture trigger fires once per statement instead of per row.
    // Rows go in (entity, attr, value-md5) order, like legacy's insert-multi!
    // (triple.clj :order-by), so concurrent txs lock overlapping rows in the
    // same order instead of deadlocking (issue #53).
    //
    // The id rows are always rewritten when present (legacy's no-op update is
    // the WAL "update" marker webhooks key on); non-id rows only when their
    // value actually changed, like insert-multi-new!'s distinct-value guard.
    // "Changed" is the value's text: jsonb `=` compares numbers by value, so
    // `5.0 = 5` and an overwrite that only moves a number between a float and
    // an integer token would be dropped (legacy compares `value_md5`, a hash
    // of the text; core fuzz seed 131581: `-0.0` then `-0` must read `0`).
    // Not `value_md5` here: rows legacy wrote hash the client's text, not
    // Postgres' (`{"k":1}` / `{"k": 1}`), so a no-op rewrite would look
    // changed.
    if !ea_order.is_empty() {
        let mut cols = InsertCols::with_capacity(ea_order.len());
        for key in &ea_order {
            cols.push(ea_last[key]);
        }
        let rows = sqlx::query(
            r#"
            INSERT INTO triples (app_id, entity_id, attr_id, value, value_md5,
                                 ea, eav, av, ave, vae, checked_data_type)
            SELECT $1, e, a, v::jsonb, md5((v::jsonb)::text),
                   ea, eav, av, ave, vae, cdt::checked_data_type
            FROM UNNEST($2::uuid[], $3::uuid[], $4::text[], $5::bool[], $6::bool[],
                        $7::bool[], $8::bool[], $9::bool[], $10::text[])
                 AS t(e, a, v, ea, eav, av, ave, vae, cdt)
            ORDER BY e, a
            ON CONFLICT (app_id, entity_id, attr_id) WHERE ea
            DO UPDATE SET value = excluded.value, value_md5 = excluded.value_md5,
                          checked_data_type = excluded.checked_data_type
            WHERE triples.attr_id = ANY($11::uuid[])
               OR triples.value::text IS DISTINCT FROM excluded.value::text
            RETURNING entity_id, attr_id, (xmax = 0) AS inserted
            "#,
        )
        .bind(app_id)
        .bind(&cols.entity_ids)
        .bind(&cols.attr_ids)
        .bind(&cols.values)
        .bind(&cols.ea)
        .bind(&cols.eav)
        .bind(&cols.av)
        .bind(&cols.ave)
        .bind(&cols.vae)
        .bind(&cols.cdt)
        .bind(&id_attr_ids)
        .fetch_all(&mut *conn)
        .await
        .map_err(|e| translate_unique_violation(e, attrs))?;
        for row in rows {
            let (eid, aid): (Uuid, Uuid) = (row.get("entity_id"), row.get("attr_id"));
            if !id_attr_ids.contains(&aid) {
                changed.insert(eid);
            } else if row.get::<bool, _>("inserted") {
                created.insert(eid);
            } else {
                rewritten_ids.push((eid, aid));
                continue;
            }
            written.push((eid, aid));
        }
    }

    if !non_ea.is_empty() {
        // dedupe exact repeats so one statement never proposes a row twice
        let mut seen: HashSet<(Uuid, Uuid, String)> = HashSet::new();
        let mut cols = InsertCols::with_capacity(non_ea.len());
        for t in non_ea {
            if seen.insert((t.entity_id, t.attr.id, t.value.to_string())) {
                cols.push(t);
            }
        }
        let rows = sqlx::query(
            r#"
            INSERT INTO triples (app_id, entity_id, attr_id, value, value_md5,
                                 ea, eav, av, ave, vae, checked_data_type)
            SELECT $1, e, a, v::jsonb, md5((v::jsonb)::text),
                   ea, eav, av, ave, vae, cdt::checked_data_type
            FROM UNNEST($2::uuid[], $3::uuid[], $4::text[], $5::bool[], $6::bool[],
                        $7::bool[], $8::bool[], $9::bool[], $10::text[])
                 AS t(e, a, v, ea, eav, av, ave, vae, cdt)
            ORDER BY e, a, md5((v::jsonb)::text)
            ON CONFLICT (app_id, entity_id, attr_id, value_md5) DO NOTHING
            RETURNING entity_id, attr_id
            "#,
        )
        .bind(app_id)
        .bind(&cols.entity_ids)
        .bind(&cols.attr_ids)
        .bind(&cols.values)
        .bind(&cols.ea)
        .bind(&cols.eav)
        .bind(&cols.av)
        .bind(&cols.ave)
        .bind(&cols.vae)
        .bind(&cols.cdt)
        .fetch_all(&mut *conn)
        .await
        .map_err(|e| translate_unique_violation(e, attrs))?;
        for row in rows {
            let (eid, aid): (Uuid, Uuid) = (row.get("entity_id"), row.get("attr_id"));
            written.push((eid, aid));
            changed.insert(eid);
        }
    }
    written.extend(
        rewritten_ids
            .into_iter()
            .filter(|(eid, _)| changed.contains(eid)),
    );

    Ok(InsertResult {
        created,
        changed,
        written,
    })
}

/// Back-fill `'null'::jsonb` rows for the indexed blob attrs each entity has
/// no triple for (so `ave` scans see nulls). `id_rows` are the distinct
/// `(entity, etype)` whose `id` triple the add-triple batch wrote: new
/// entities and existing ones it changed. Legacy: indexed-null-triples.
pub async fn backfill_indexed_nulls(
    conn: &mut PgConnection,
    app_id: Uuid,
    attrs: &AttrMap,
    id_rows: &[(Uuid, String)],
) -> Result<()> {
    let mut cols = InsertCols::with_capacity(id_rows.len());
    for (eid, etype) in id_rows {
        for attr in attrs.attrs_of_etype(etype) {
            // legacy indexed-null-triples joins attrs on the user's app id, so
            // system-catalog attrs ($users.email) are never null-backfilled
            if attr.value_type != ValueType::Blob
                || !attr.is_indexed
                || attr.label == "id"
                || attr.is_system
            {
                continue;
            }
            cols.push(&ResolvedTriple {
                entity_id: *eid,
                attr: attr.clone(),
                value: Value::Null,
            });
        }
    }
    if cols.entity_ids.is_empty() {
        return Ok(());
    }
    sqlx::query(
        r#"
        INSERT INTO triples (app_id, entity_id, attr_id, value, value_md5,
                             ea, eav, av, ave, vae, checked_data_type)
        SELECT $1, e, a, 'null'::jsonb, $11, ea, eav, av, ave, vae, cdt::checked_data_type
        FROM UNNEST($2::uuid[], $3::uuid[], $4::text[], $5::bool[], $6::bool[],
                    $7::bool[], $8::bool[], $9::bool[], $10::text[])
             AS t(e, a, v, ea, eav, av, ave, vae, cdt)
        -- legacy indexed-null-triples skips an attr the statement writes a
        -- value for, or that already has a triple; this runs after the op
        -- group's inserts, so one NOT EXISTS covers both. The ea conflict
        -- target alone misses cardinality-many attrs (ea = false), which
        -- left a stray null next to the written values.
        WHERE NOT EXISTS (
          SELECT 1 FROM triples x
           WHERE x.app_id = $1 AND x.entity_id = t.e AND x.attr_id = t.a)
        ORDER BY e, a
        ON CONFLICT DO NOTHING
        "#,
    )
    .bind(app_id)
    .bind(&cols.entity_ids)
    .bind(&cols.attr_ids)
    .bind(&cols.values)
    .bind(&cols.ea)
    .bind(&cols.eav)
    .bind(&cols.av)
    .bind(&cols.ave)
    .bind(&cols.vae)
    .bind(&cols.cdt)
    .bind(JSON_NULL_MD5)
    .execute(&mut *conn)
    .await
    .map_err(|e| translate_unique_violation(e, attrs))?;
    Ok(())
}

/// Back-fill nulls for all existing entities of an etype when a new indexed
/// blob attr is created.
pub async fn backfill_nulls_for_new_attr(
    conn: &mut PgConnection,
    app_id: Uuid,
    attrs: &AttrMap,
    attr: &Attr,
) -> Result<()> {
    if attr.value_type != ValueType::Blob || !attr.is_indexed {
        return Ok(());
    }
    let id_attr = match attrs.id_attr_of(&attr.etype) {
        Some(a) => a,
        None => return Ok(()),
    };
    let flags = attr.flags();
    sqlx::query(
        r#"
        INSERT INTO triples (app_id, entity_id, attr_id, value, value_md5,
                             ea, eav, av, ave, vae, checked_data_type)
        SELECT $1, t.entity_id, $2, 'null'::jsonb, $3, $4, $5, $6, $7, $8, $9::checked_data_type
        FROM triples t
        WHERE t.app_id = $1 AND t.attr_id = $10 AND t.ea
        ON CONFLICT DO NOTHING
        "#,
    )
    .bind(app_id)
    .bind(attr.id)
    .bind(JSON_NULL_MD5)
    .bind(flags.ea)
    .bind(flags.eav)
    .bind(flags.av)
    .bind(flags.ave)
    .bind(flags.vae)
    .bind(attr.checked_data_type.map(|c| c.as_str()))
    .bind(id_attr.id)
    .execute(&mut *conn)
    .await?;
    Ok(())
}

/// Deep-merge patches into a cardinality-one blob triple.
/// JSON objects merge recursively; null deletes keys; other values replace.
/// Server-side merge, matching legacy `jsonb_deep_merge` byte-for-byte
/// (LEGACY migrations/24_deep_merge_null.up.sql, behavior verified against
/// the live legacy server by scripts/differential/fuzz.mjs):
/// - both sides objects: per-key — nested objects merge recursively, a null
///   patch value DELETES the key, anything else is set;
/// - a non-object on either side returns the patch VERBATIM (nulls kept);
/// - an empty-object patch leaves an object base unchanged.
pub fn deep_merge(base: &Value, patch: &Value) -> Value {
    match (base, patch) {
        (Value::Object(b), Value::Object(p)) => {
            let mut out = b.clone();
            for (k, pv) in p {
                if out.get(k).is_some_and(|bv| bv.is_object()) && pv.is_object() {
                    let merged = deep_merge(&out[k], pv);
                    out.insert(k.clone(), merged);
                } else if pv.is_null() {
                    out.remove(k);
                } else {
                    out.insert(k.clone(), pv.clone());
                }
            }
            Value::Object(out)
        }
        (_, p) => p.clone(),
    }
}

pub async fn deep_merge_triples(
    conn: &mut PgConnection,
    app_id: Uuid,
    attrs: &AttrMap,
    // (entity, attr, ordered patches)
    merges: &[(Uuid, Attr, Vec<Value>)],
) -> Result<HashSet<Uuid>> {
    let mut created = HashSet::new();
    for (eid, attr, patches) in merges {
        if attr.value_type == ValueType::Ref {
            // legacy RAISEs from SQL here (triple.clj:356)
            return Err(InstantError::sql_raise(
                "merge operation is not supported for links",
            ));
        }
        let existing = sqlx::query(
            "SELECT value FROM triples
             WHERE app_id = $1 AND entity_id = $2 AND attr_id = $3 AND ea FOR UPDATE",
        )
        .bind(app_id)
        .bind(eid)
        .bind(attr.id)
        .fetch_optional(&mut *conn)
        .await?;
        let base = existing
            .as_ref()
            .map(|r| r.get::<Value, _>("value"))
            .unwrap_or(Value::Null);
        let mut merged = base;
        for p in patches {
            merged = deep_merge(&merged, p);
        }
        let t = ResolvedTriple {
            entity_id: *eid,
            attr: attr.clone(),
            value: merged,
        };
        let outcome = insert_triples(conn, app_id, attrs, &[t]).await?;
        created.extend(outcome.created);
    }
    Ok(created)
}

/// Delete exact triples (retract-triple). Returns the `(entity, attr)` of
/// every row actually deleted, like legacy delete-multi!'s `:returning
/// [:entity-id :attr-id]`: only those feed `validate-required!`, so a
/// retract that matches nothing (unlinking a link that isn't there)
/// validates nothing.
pub async fn delete_triples(
    conn: &mut PgConnection,
    app_id: Uuid,
    triples: &[(Uuid, Uuid, Value)],
) -> Result<Vec<(Uuid, Uuid)>> {
    let mut deleted = vec![];
    if triples.is_empty() {
        return Ok(deleted);
    }
    // legacy delete-multi! (triple.clj) locks the rows in (entity, attr,
    // value-md5) order before deleting them, so concurrent txs can't lock
    // them in opposite orders (issue #53)
    sqlx::query(
        r#"
        WITH input AS (
          SELECT e, a, md5((v::jsonb)::text) AS md5
          FROM UNNEST($2::uuid[], $3::uuid[], $4::text[]) AS i(e, a, v)
        )
        SELECT 1 FROM triples t
        JOIN input i ON t.entity_id = i.e AND t.attr_id = i.a AND t.value_md5 = i.md5
        WHERE t.app_id = $1
        ORDER BY t.entity_id, t.attr_id, t.value_md5
        FOR UPDATE OF t
        "#,
    )
    .bind(app_id)
    .bind(triples.iter().map(|t| t.0).collect::<Vec<_>>())
    .bind(triples.iter().map(|t| t.1).collect::<Vec<_>>())
    .bind(triples.iter().map(|t| t.2.to_string()).collect::<Vec<_>>())
    .execute(&mut *conn)
    .await?;
    for (eid, attr_id, value) in triples {
        let rows = sqlx::query(
            "DELETE FROM triples
             WHERE app_id = $1 AND entity_id = $2 AND attr_id = $3
               AND value_md5 = md5(($4::jsonb)::text)",
        )
        .bind(app_id)
        .bind(eid)
        .bind(attr_id)
        .bind(value.to_string())
        .execute(&mut *conn)
        .await?
        .rows_affected();
        if rows > 0 {
            deleted.push((*eid, *attr_id));
        }
    }
    Ok(deleted)
}

/// Expand delete-entity cascades: entities linked via attrs with
/// on_delete = cascade (children pointing at the deleted entity) and
/// on_delete_reverse = cascade (entities the deleted entity points to).
pub async fn expand_delete_cascade(
    conn: &mut PgConnection,
    app_id: Uuid,
    attrs: &AttrMap,
    seed: &[(Uuid, String)],
) -> Result<Vec<(Uuid, String)>> {
    let mut seen: HashSet<(Uuid, String)> = seed.iter().cloned().collect();
    let mut frontier: Vec<(Uuid, String)> = seed.to_vec();
    let mut out: Vec<(Uuid, String)> = seed.to_vec();

    while let Some((eid, etype)) = frontier.pop() {
        // on_delete = cascade: attrs whose reverse_etype = etype; the entities
        // that point AT eid (via vae) get deleted with their own (forward) etype.
        for attr in attrs.iter() {
            if attr.on_delete_cascade && attr.reverse_etype.as_deref() == Some(etype.as_str()) {
                let rows = sqlx::query(
                    "SELECT entity_id FROM triples
                     WHERE app_id = $1 AND attr_id = $2 AND vae
                       AND json_uuid_to_uuid(value) = $3",
                )
                .bind(app_id)
                .bind(attr.id)
                .bind(eid)
                .fetch_all(&mut *conn)
                .await?;
                for row in rows {
                    let child: Uuid = row.get("entity_id");
                    let key = (child, attr.etype.clone());
                    if seen.insert(key.clone()) {
                        frontier.push(key.clone());
                        out.push(key);
                    }
                }
            }
            // on_delete_reverse = cascade: deleting the forward-side entity
            // deletes the reverse-side entities it points to (via eav).
            if attr.on_delete_reverse_cascade && attr.etype == etype {
                let rows = sqlx::query(
                    "SELECT json_uuid_to_uuid(value) AS target FROM triples
                     WHERE app_id = $1 AND attr_id = $2 AND entity_id = $3 AND eav",
                )
                .bind(app_id)
                .bind(attr.id)
                .bind(eid)
                .fetch_all(&mut *conn)
                .await?;
                if let Some(retype) = &attr.reverse_etype {
                    for row in rows {
                        let target: Uuid = row.get("target");
                        let key = (target, retype.clone());
                        if seen.insert(key.clone()) {
                            frontier.push(key.clone());
                            out.push(key);
                        }
                    }
                }
            }
        }
    }
    Ok(out)
}

/// Delete all triples of the given entities (per etype) plus reverse-ref
/// triples pointing at them.
pub async fn delete_entities(
    conn: &mut PgConnection,
    app_id: Uuid,
    attrs: &AttrMap,
    entities: &[(Uuid, String)],
) -> Result<()> {
    lock_entities_for_delete(conn, app_id, attrs, entities).await?;
    for (eid, etype) in entities {
        let etype_attr_ids: Vec<Uuid> = attrs.attrs_of_etype(etype).map(|a| a.id).collect();
        sqlx::query(
            "DELETE FROM triples
             WHERE app_id = $1 AND entity_id = $2 AND attr_id = ANY($3)",
        )
        .bind(app_id)
        .bind(eid)
        .bind(&etype_attr_ids)
        .execute(&mut *conn)
        .await?;
        // Reverse refs: triples [other, ref-attr, eid] where the ref attr's
        // reverse etype is this etype.
        let rev_attr_ids: Vec<Uuid> = attrs
            .iter()
            .filter(|a| {
                a.value_type == ValueType::Ref && a.reverse_etype.as_deref() == Some(etype.as_str())
            })
            .map(|a| a.id)
            .collect();
        if !rev_attr_ids.is_empty() {
            sqlx::query(
                "DELETE FROM triples
                 WHERE app_id = $1 AND attr_id = ANY($2) AND vae
                   AND json_uuid_to_uuid(value) = $3",
            )
            .bind(app_id)
            .bind(&rev_attr_ids)
            .bind(eid)
            .execute(&mut *conn)
            .await?;
        }
        // Forward refs pointing away from a deleted entity whose attr belongs
        // to another etype are covered when that etype is in `entities`;
        // refs where this entity is the value are the rev_attr case above.
    }
    Ok(())
}

/// Lock every row [`delete_entities`] removes, in (entity, attr, value-md5)
/// order, like legacy delete-entity-multi! (triple.clj ordered_rows), so
/// concurrent txs can't lock them in opposite orders (issue #53). The
/// deletes themselves stay separate statements: a DELETE by ctid would miss
/// a row another tx updated (and committed) after this statement's snapshot.
async fn lock_entities_for_delete(
    conn: &mut PgConnection,
    app_id: Uuid,
    attrs: &AttrMap,
    entities: &[(Uuid, String)],
) -> Result<()> {
    let (mut fwd_e, mut fwd_a) = (vec![], vec![]);
    let (mut rev_e, mut rev_a) = (vec![], vec![]);
    for (eid, etype) in entities {
        for a in attrs.attrs_of_etype(etype) {
            fwd_e.push(*eid);
            fwd_a.push(a.id);
        }
        for a in attrs.iter().filter(|a| {
            a.value_type == ValueType::Ref && a.reverse_etype.as_deref() == Some(etype.as_str())
        }) {
            rev_e.push(*eid);
            rev_a.push(a.id);
        }
    }
    if fwd_e.is_empty() && rev_e.is_empty() {
        return Ok(());
    }
    sqlx::query(
        r#"
        WITH fwd AS (
          SELECT t.ctid
          FROM triples t
          JOIN UNNEST($2::uuid[], $3::uuid[]) AS f(e, a)
            ON t.entity_id = f.e AND t.attr_id = f.a
          WHERE t.app_id = $1
        ),
        rev AS (
          SELECT t.ctid
          FROM triples t
          JOIN UNNEST($4::uuid[], $5::uuid[]) AS r(e, a)
            ON t.attr_id = r.a AND json_uuid_to_uuid(t.value) = r.e
          WHERE t.app_id = $1 AND t.vae
        )
        SELECT 1 FROM triples t
        JOIN (SELECT ctid FROM fwd UNION SELECT ctid FROM rev) c ON t.ctid = c.ctid
        ORDER BY t.entity_id, t.attr_id, t.value_md5
        FOR UPDATE OF t
        "#,
    )
    .bind(app_id)
    .bind(&fwd_e)
    .bind(&fwd_a)
    .bind(&rev_e)
    .bind(&rev_a)
    .execute(&mut *conn)
    .await?;
    Ok(())
}

/// Resolve etypes for delete-entity steps missing an etype: find all etypes
/// with an id triple for this entity.
pub async fn resolve_etypes_for_delete(
    conn: &mut PgConnection,
    app_id: Uuid,
    attrs: &AttrMap,
    eid: Uuid,
) -> Result<Vec<String>> {
    let rows =
        sqlx::query("SELECT DISTINCT attr_id FROM triples WHERE app_id = $1 AND entity_id = $2")
            .bind(app_id)
            .bind(eid)
            .fetch_all(&mut *conn)
            .await?;
    let mut etypes = HashSet::new();
    for row in rows {
        let attr_id: Uuid = row.get("attr_id");
        if let Some(attr) = attrs.get(&attr_id) {
            etypes.insert(attr.etype.clone());
        }
    }
    Ok(etypes.into_iter().collect())
}

/// Legacy `validate-required!` (triple.clj:155-233): for every touched
/// entity whose etype has a required attr (a blob or a link, by its forward
/// etype), every attr of that etype that is required or labelled `id` must
/// have a non-null triple, unless the entity has no non-null triple on the
/// etype's attrs at all (deleted, or never created). A lone link triple makes
/// an entity alive, so linking from a missing entity reports its `id` too.
/// Every missing (entity, attr) is reported, grouped per attr like legacy's
/// message; the rows come in `(entity_id, attr_id)` order, the order legacy's
/// DISTINCT sort hands them back in.
pub async fn validate_required(
    conn: &mut PgConnection,
    app_id: Uuid,
    attrs: &AttrMap,
    touched: &[(Uuid, String)],
) -> Result<()> {
    let with_required: HashSet<&str> = attrs
        .iter()
        .filter(|a| a.is_required)
        .map(|a| a.etype.as_str())
        .collect();
    let mut seen = HashSet::new();
    let (eids, etypes): (Vec<Uuid>, Vec<String>) = touched
        .iter()
        .filter(|(_, etype)| with_required.contains(etype.as_str()))
        .filter(|pair| seen.insert((*pair).clone()))
        .cloned()
        .unzip();
    if eids.is_empty() {
        return Ok(());
    }
    let rows = sqlx::query(
        r#"
        WITH eid_etypes AS (
          SELECT unnest($2::uuid[]) AS entity_id, unnest($3::text[]) AS etype
        ), eid_attrs AS (
          SELECT DISTINCT e.entity_id, a.id AS attr_id, a.etype, a.label, a.is_required
          FROM eid_etypes e
          JOIN attrs a ON (a.app_id = $1 OR a.app_id = $4) AND a.etype = e.etype
        ), triples_cte AS (
          SELECT DISTINCT t.entity_id, t.attr_id, a.etype
          FROM triples t
          JOIN eid_attrs a ON t.entity_id = a.entity_id AND t.attr_id = a.attr_id
          WHERE t.app_id = $1 AND t.value <> 'null'::jsonb
        )
        SELECT entity_id, attr_id, etype, label, is_required
        FROM eid_attrs
        WHERE (is_required OR label = 'id')
          AND (entity_id, etype) IN (SELECT entity_id, etype FROM triples_cte)
          AND (entity_id, attr_id) NOT IN (SELECT entity_id, attr_id FROM triples_cte)
        ORDER BY entity_id, attr_id
        "#,
    )
    .bind(app_id)
    .bind(&eids)
    .bind(&etypes)
    .bind(crate::system_catalog::SYSTEM_CATALOG_APP_ID)
    .fetch_all(&mut *conn)
    .await?;
    if rows.is_empty() {
        return Ok(());
    }
    let mut records = Vec::with_capacity(rows.len());
    // (etype, label) groups in first-appearance order, like `group-by`
    let mut groups: Vec<((String, String), Vec<Uuid>)> = vec![];
    for row in &rows {
        let entity_id: Uuid = row.get("entity_id");
        let attr_id: Uuid = row.get("attr_id");
        let etype: String = row.get("etype");
        let label: String = row.get("label");
        let is_required: Option<bool> = row.get("is_required");
        records.push(json!({
            "entity_id": entity_id,
            "attr_id": attr_id,
            "etype": etype,
            "label": label,
            "is_required": is_required,
        }));
        let key = (etype, label);
        match groups.iter_mut().find(|(k, _)| *k == key) {
            Some((_, eids)) => eids.push(entity_id),
            None => groups.push((key, vec![entity_id])),
        }
    }
    let message = groups
        .iter()
        .map(|((etype, label), eids)| {
            if eids.len() == 1 {
                format!("Missing required attribute `{etype}/{label}`: {}", eids[0])
            } else {
                let list: Vec<String> = eids.iter().map(Uuid::to_string).collect();
                format!(
                    "Missing required attributes `{etype}/{label}`: {}",
                    list.join(", ")
                )
            }
        })
        .collect::<Vec<_>>()
        .join(". ");
    // legacy hint (triple.clj:233): the failing rows, no data-type
    Err(InstantError::new(
        "validation-failed",
        400,
        message,
        Some(json!({"records": records})),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn failing_row_detail_is_read_positionally_like_legacy() {
        let app = Uuid::new_v4();
        let eid = Uuid::new_v4();
        let aid = Uuid::new_v4();
        // Postgres cut the value to 64 bytes + "...": an unbalanced quote,
        // and a comma inside the value
        let value = format!("\"x, {}...", "x".repeat(60));
        let detail = format!(
            "Failing row contains ({app}, {eid}, {aid}, {value}, 996bc5dc8e09604892334eb81137881b, t, f, f, f, f, 1795763167352, boolean, null)."
        );
        let m = pg_detail_map(&detail).unwrap();
        assert_eq!(m["entity_id"], eid.to_string());
        assert_eq!(m["attr_id"], aid.to_string());
        assert_eq!(m["value"], value);
        assert_eq!(m["ea"], "t");
        assert_eq!(m["checked_data_type"], "boolean");
        let mut attrs = AttrMap::default();
        let mut attr = crate::attr::Attr::from_wire(&json!({
            "id": aid,
            "forward-identity": [Uuid::new_v4(), "posts", "published"],
            "value-type": "blob",
            "cardinality": "one",
        }))
        .unwrap();
        attr.checked_data_type = Some(crate::attr::CheckedDataType::Boolean);
        attrs.insert(attr);
        let err = triple_check_error(&detail, &attrs, Some("valid_value_data_type")).unwrap();
        assert_eq!(
            err.message,
            "Invalid value type for posts.published. Value must be a boolean."
        );
        let hint = err.hint.unwrap();
        assert_eq!(hint["value"], json!(value));
        assert_eq!(hint["checked-data-type"], json!("boolean"));
        assert_eq!(hint["entity-id"], json!(eid));
    }

    #[test]
    fn deep_merge_matches_legacy_jsonb_deep_merge() {
        // nulls delete existing keys when both sides are objects
        let base = json!({"a": {"b": 1, "c": 2}, "d": 3});
        let patch = json!({"a": {"b": null, "e": 4}, "d": 5});
        assert_eq!(
            deep_merge(&base, &patch),
            json!({"a": {"c": 2, "e": 4}, "d": 5})
        );
        // a null patch value for a missing key stays absent
        assert_eq!(
            deep_merge(&json!({"k0": 3.5}), &json!({"k2": null})),
            json!({"k0": 3.5})
        );
        // non-object replaces
        assert_eq!(deep_merge(&json!({"a": 1}), &json!(7)), json!(7));
        // an empty-object patch leaves an object base unchanged
        assert_eq!(deep_merge(&json!({"a": 1}), &json!({})), json!({"a": 1}));
        // merging into null/missing keeps the patch VERBATIM — nulls included
        assert_eq!(
            deep_merge(&Value::Null, &json!({"a": 1, "b": null})),
            json!({"a": 1, "b": null})
        );
        // a null value deletes a whole nested object
        assert_eq!(
            deep_merge(&json!({"a": {"b": 2}}), &json!({"a": null})),
            json!({})
        );
    }
}
