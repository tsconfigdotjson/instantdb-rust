//! tx-steps parsing and execution. Port of LEGACY db/transaction.clj.

use std::collections::{HashMap, HashSet};

use serde_json::{json, Value};
use sqlx::{PgConnection, Row};
use uuid::Uuid;

use crate::attr::{Attr, AttrMap, ValueType};
use crate::error::{InstantError, Result};
use crate::system_catalog;
use crate::triple::{
    backfill_indexed_nulls, backfill_nulls_for_new_attr, deep_merge_triples, delete_entities,
    delete_triples, expand_delete_cascade, insert_triples, parse_eid, resolve_etypes_for_delete,
    validate_required, value_lookup, CanonicalValue, EidRef, LookupResolver, ResolvedTriple,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WriteMode {
    Create,
    Update,
    Upsert,
}

#[derive(Debug, Clone)]
pub enum TxStep {
    AddAttr {
        attr: Attr,
        raw: Value,
    },
    UpdateAttr(Value),
    DeleteAttr(Uuid),
    RestoreAttr(Uuid),
    AddTriple {
        eid: EidRef,
        attr_id: Uuid,
        value: Value,
        mode: WriteMode,
    },
    DeepMergeTriple {
        eid: EidRef,
        attr_id: Uuid,
        value: Value,
        mode: WriteMode,
    },
    RetractTriple {
        eid: EidRef,
        attr_id: Uuid,
        value: Value,
    },
    DeleteEntity {
        eid: EidRef,
        etype: Option<String>,
    },
    RuleParams {
        eid: EidRef,
        etype: Option<String>,
        params: Value,
    },
}

impl TxStep {
    /// The step in legacy's `vectorize-tx-step` form (transaction.clj:106-124),
    /// which is what validation errors echo as their `input`.
    /// Legacy's `mapify-tx-step` (transaction.clj:70-99): the map form
    /// `{op eid etype aid value rev-etype opts}` its validation errors echo
    /// as `input`; etype / rev-etype come from the attr catalog and are null
    /// for an unknown attr, `opts` is null when the step carries none.
    pub fn mapify(&self, attrs: &AttrMap) -> Value {
        let v = self.vectorize();
        let arr = v.as_array().cloned().unwrap_or_default();
        let at = |i: usize| arr.get(i).cloned().unwrap_or(Value::Null);
        let op = at(0);
        match self {
            TxStep::AddAttr { .. } | TxStep::UpdateAttr(_) => json!({"op": op, "value": at(1)}),
            TxStep::DeleteAttr(_) | TxStep::RestoreAttr(_) => json!({"op": op, "aid": at(1)}),
            TxStep::AddTriple { attr_id, .. }
            | TxStep::DeepMergeTriple { attr_id, .. }
            | TxStep::RetractTriple { attr_id, .. } => {
                let attr = attrs.get(attr_id);
                json!({
                    "op": op,
                    "eid": at(1),
                    "etype": attr.map(|a| json!(a.etype)).unwrap_or(Value::Null),
                    "aid": at(2),
                    "value": at(3),
                    "rev-etype": attr
                        .and_then(|a| a.reverse_etype.clone())
                        .map(Value::String)
                        .unwrap_or(Value::Null),
                    "opts": at(4),
                })
            }
            TxStep::DeleteEntity { .. } => json!({"op": op, "eid": at(1), "etype": at(2)}),
            TxStep::RuleParams { .. } => {
                json!({"op": op, "eid": at(1), "etype": at(2), "value": at(3)})
            }
        }
    }

    pub fn vectorize(&self) -> Value {
        let eid = |e: &EidRef| match e {
            EidRef::Id(id) => json!(id),
            EidRef::Lookup(attr, v) => json!([
                attr,
                serde_json::from_str::<Value>(&v.0).unwrap_or(Value::Null)
            ]),
        };
        let mode_opts = |m: &WriteMode| match m {
            WriteMode::Create => json!({"mode": "create"}),
            WriteMode::Update => json!({"mode": "update"}),
            WriteMode::Upsert => Value::Null,
        };
        match self {
            TxStep::AddAttr { attr: a, .. } => json!(["add-attr", a.to_wire()]),
            TxStep::UpdateAttr(v) => json!(["update-attr", v]),
            TxStep::DeleteAttr(id) => json!(["delete-attr", id]),
            TxStep::RestoreAttr(id) => json!(["restore-attr", id]),
            TxStep::AddTriple {
                eid: e,
                attr_id,
                value,
                mode,
            } => json!(["add-triple", eid(e), attr_id, value, mode_opts(mode)]),
            TxStep::DeepMergeTriple {
                eid: e,
                attr_id,
                value,
                mode,
            } => json!(["deep-merge-triple", eid(e), attr_id, value, mode_opts(mode)]),
            TxStep::RetractTriple {
                eid: e,
                attr_id,
                value,
            } => json!(["retract-triple", eid(e), attr_id, value, Value::Null]),
            TxStep::DeleteEntity { eid: e, etype } => json!(["delete-entity", eid(e), etype]),
            TxStep::RuleParams {
                eid: e,
                etype,
                params,
            } => json!(["rule-params", eid(e), etype, params]),
        }
    }

    pub(crate) fn group_key(&self) -> &'static str {
        match self {
            TxStep::AddAttr { .. } => "add-attr",
            TxStep::UpdateAttr(_) => "update-attr",
            TxStep::DeleteAttr(_) => "delete-attr",
            TxStep::RestoreAttr(_) => "restore-attr",
            TxStep::AddTriple { .. } => "add-triple",
            TxStep::DeepMergeTriple { .. } => "deep-merge-triple",
            TxStep::RetractTriple { .. } => "retract-triple",
            TxStep::DeleteEntity { .. } => "delete-entity",
            TxStep::RuleParams { .. } => "rule-params",
        }
    }
}

/// `::opts` (transaction.clj:25-30): absent or nil, or a map whose `mode`
/// is one of create / update / upsert.
fn parse_mode(steps: &Value, idx: usize, opts: Option<&Value>) -> Result<WriteMode> {
    match opts {
        None | Some(Value::Null) => Ok(WriteMode::Upsert),
        Some(Value::Object(o)) => match o.get("mode") {
            None | Some(Value::Null) => Ok(WriteMode::Upsert),
            Some(Value::String(m)) if m == "create" => Ok(WriteMode::Create),
            Some(Value::String(m)) if m == "update" => Ok(WriteMode::Update),
            Some(Value::String(m)) if m == "upsert" => Ok(WriteMode::Upsert),
            Some(_) => Err(spec_err(
                steps,
                "#{:create :update :upsert}",
                json!([idx, 4, "mode"]),
            )),
        },
        Some(_) => Err(spec_err(steps, "map?", json!([idx, 4]))),
    }
}

fn parse_attr_uuid(v: Option<&Value>) -> Result<Uuid> {
    v.and_then(|v| v.as_str())
        .and_then(|s| Uuid::parse_str(s).ok())
        .ok_or_else(|| {
            InstantError::validation_failed("tx-steps", "expected an attr uuid", json!([]))
        })
}

/// Legacy coerce-value-uuids (permissioned_transaction.clj:111-122): the
/// value of a ref attr must be a lookup ref or a uuid; anything else fails
/// with a `Validation failed for eid` error before any deeper processing.
pub(crate) fn check_ref_value(attrs: &AttrMap, attr_id: &Uuid, value: &Value) -> Result<()> {
    let Some(attr) = attrs.get(attr_id) else {
        return Ok(());
    };
    if attr.value_type != crate::attr::ValueType::Ref {
        return Ok(());
    }
    let ok = match value {
        Value::Array(_) => true, // lookup ref
        Value::String(s) => Uuid::parse_str(s).is_ok(),
        _ => false,
    };
    if ok {
        Ok(())
    } else {
        Err(InstantError::validation_failed(
            "eid",
            "Expected link value to be a uuid.",
            json!([{"message": "Expected link value to be a uuid."}]),
        ))
    }
}

/// Step-shape (spec-level) failure. Legacy's message for these is the bare
/// "Validation failed for tx-steps" — spec explain data lives in the hint
/// (util/exception.clj throw-validation-err! with coercion errors).
/// Legacy `hsql-attr-id-or-raise` (db/model/triple.clj:235-246): a triple
/// naming an attr that doesn't exist raises inside the insert, which
/// surfaces as a `sql-raise`.
fn unknown_attr_raise(attr_id: Uuid) -> InstantError {
    InstantError::sql_raise(format!(
        "We could not find an attribute with id = '{attr_id}'"
    ))
}

fn coerce_err(detail: impl Into<String>) -> InstantError {
    InstantError::new(
        "validation-failed",
        400,
        "Validation failed for tx-steps",
        Some(json!({"data-type": "tx-steps", "errors": [{"message": detail.into()}]})),
    )
}

/// A `::tx-steps` spec failure (transaction.clj:25-69, :204-211): the bare
/// message plus legacy's `explain->validation-errors` shape, `{expected,
/// in}` per problem, with the whole input echoed.
fn spec_err(steps: &Value, expected: &str, in_path: Value) -> InstantError {
    InstantError::new(
        "validation-failed",
        400,
        "Validation failed for tx-steps",
        Some(json!({
            "data-type": "tx-steps",
            "input": steps,
            "errors": [{"expected": expected, "in": in_path}],
        })),
    )
}

/// Legacy `check-for-invalid-entity-ids!` (transaction.clj:183-196): the
/// friendly message for a non-uuid, non-lookup entity id wins over the
/// generic spec failure.
fn invalid_entity_id_err(steps: &Value, idx: usize, e: &Value) -> InstantError {
    let shown = match e {
        Value::String(s) => s.clone(),
        other => clj_print(other),
    };
    let message = format!(
        "Invalid entity ID '{shown}'. Entity IDs must be UUIDs. Use id() or lookup() to generate a valid UUID."
    );
    InstantError::new(
        "validation-failed",
        400,
        format!("Validation failed for tx-steps: {message}"),
        Some(json!({
            "data-type": "tx-steps",
            "input": steps,
            "errors": [{"message": message, "in": [idx, 1]}],
        })),
    )
}

/// Print a JSON value the way Clojure's `str` prints the coerced step data
/// (uuid strings become `#uuid "..."`, strings are quoted, nil for null).
pub fn clj_print(v: &Value) -> String {
    match v {
        Value::Null => "nil".to_string(),
        Value::Bool(b) => b.to_string(),
        Value::Number(n) => n.to_string(),
        Value::String(s) => {
            if Uuid::parse_str(s).is_ok() {
                format!("#uuid \"{s}\"")
            } else {
                serde_json::to_string(s).unwrap_or_default()
            }
        }
        Value::Array(a) => format!(
            "[{}]",
            a.iter().map(clj_print).collect::<Vec<_>>().join(" ")
        ),
        Value::Object(m) => format!(
            "{{{}}}",
            m.iter()
                .map(|(k, v)| format!(
                    "{} {}",
                    serde_json::to_string(k).unwrap_or_default(),
                    clj_print(v)
                ))
                .collect::<Vec<_>>()
                .join(", ")
        ),
    }
}

/// The entity-id position of a triple / delete-entity / rule-params step:
/// a uuid or a `[attr-id value]` lookup (triple.clj:37-46), with legacy's
/// friendly message for anything else.
fn parse_step_eid(steps: &Value, idx: usize, v: &Value, friendly: bool) -> Result<EidRef> {
    let ok_shape = match v {
        Value::String(s) => Uuid::parse_str(s).is_ok(),
        Value::Array(arr) => arr.len() == 2,
        _ => false,
    };
    if !ok_shape {
        return Err(if friendly {
            invalid_entity_id_err(steps, idx, v)
        } else {
            spec_err(steps, "uuid?", json!([idx, 1]))
        });
    }
    parse_eid(v).map_err(|_| spec_err(steps, "uuid?", json!([idx, 1, 0])))
}

/// Parse the wire `tx-steps` array, enforcing legacy's `::tx-steps` specs
/// (transaction.clj:25-69): every step is a fixed-arity vector, `opts` is
/// nil or a map with a known `mode`, `delete-entity` / `rule-params` etypes
/// are strings, `rule-params` params are a map, and triples carry a value.
pub fn parse_tx_steps(steps: &Value) -> Result<Vec<TxStep>> {
    // legacy coerce! assert-coll! (transaction.clj:126-134): the raw value
    // is the hint's input
    let arr = steps.as_array().ok_or_else(|| {
        InstantError::validation_failed_input(
            "tx-steps",
            steps.clone(),
            json!([{"expected": "coll?", "in": []}]),
        )
    })?;
    let mut out = vec![];
    for (idx, step) in arr.iter().enumerate() {
        let step_arr = step.as_array().ok_or_else(|| {
            // legacy coerce! assert-coll! (transaction.clj:126-134)
            InstantError::new(
                "validation-failed",
                400,
                "Validation failed for tx-steps",
                Some(json!({
                    "data-type": "tx-steps",
                    "input": steps,
                    "errors": [{"expected": "coll?", "in": [idx]}],
                })),
            )
        })?;
        let op = step_arr
            .first()
            .and_then(|v| v.as_str())
            .ok_or_else(|| coerce_err("tx-step missing op"))?;
        let arity = |min: usize, max: usize| -> Result<()> {
            if step_arr.len() < min {
                return Err(spec_err(steps, "value?", json!([idx, step_arr.len()])));
            }
            if step_arr.len() > max {
                return Err(spec_err(steps, "nil?", json!([idx, max])));
            }
            Ok(())
        };
        let parsed = match op {
            "add-attr" => {
                arity(2, 2)?;
                let raw = step_arr.get(1).cloned().unwrap_or(Value::Null);
                TxStep::AddAttr {
                    attr: Attr::from_wire(&raw)?,
                    raw,
                }
            }
            "update-attr" => {
                arity(2, 2)?;
                let patch = step_arr.get(1).cloned().unwrap_or(Value::Null);
                if !patch.is_object() {
                    return Err(InstantError::validation_failed(
                        "tx-steps",
                        "update-attr expects an object",
                        json!([]),
                    ));
                }
                TxStep::UpdateAttr(patch)
            }
            "delete-attr" => {
                arity(2, 2)?;
                TxStep::DeleteAttr(parse_attr_uuid(step_arr.get(1))?)
            }
            "restore-attr" => {
                arity(2, 2)?;
                TxStep::RestoreAttr(parse_attr_uuid(step_arr.get(1))?)
            }
            "add-triple" | "deep-merge-triple" => {
                arity(4, 5)?;
                let eid = parse_step_eid(steps, idx, &step_arr[1], true)?;
                let attr_id = parse_attr_uuid(step_arr.get(2))?;
                let value = step_arr[3].clone();
                let mode = parse_mode(steps, idx, step_arr.get(4))?;
                if op == "add-triple" {
                    TxStep::AddTriple {
                        eid,
                        attr_id,
                        value,
                        mode,
                    }
                } else {
                    TxStep::DeepMergeTriple {
                        eid,
                        attr_id,
                        value,
                        mode,
                    }
                }
            }
            "retract-triple" => {
                arity(4, 4)?;
                TxStep::RetractTriple {
                    eid: parse_step_eid(steps, idx, &step_arr[1], true)?,
                    attr_id: parse_attr_uuid(step_arr.get(2))?,
                    value: step_arr[3].clone(),
                }
            }
            "delete-entity" => {
                arity(2, 3)?;
                let eid = parse_step_eid(steps, idx, &step_arr[1], true)?;
                let etype = match step_arr.get(2) {
                    None => None,
                    Some(Value::String(s)) => Some(s.clone()),
                    Some(_) => return Err(spec_err(steps, "string?", json!([idx, 2]))),
                };
                TxStep::DeleteEntity { eid, etype }
            }
            "rule-params" => {
                arity(3, 4)?;
                let eid = parse_step_eid(steps, idx, &step_arr[1], false)?;
                let (etype, params) = if step_arr.len() == 3 {
                    (None, &step_arr[2])
                } else {
                    let etype = match &step_arr[2] {
                        Value::String(s) => s.clone(),
                        _ => return Err(spec_err(steps, "string?", json!([idx, 2]))),
                    };
                    (Some(etype), &step_arr[3])
                };
                if !params.is_object() {
                    return Err(spec_err(steps, "map?", json!([idx, step_arr.len() - 1])));
                }
                TxStep::RuleParams {
                    eid,
                    etype,
                    params: params.clone(),
                }
            }
            other => return Err(coerce_err(format!("unknown tx-step op {other:?}"))),
        };
        out.push(parsed);
    }
    Ok(out)
}

/// Result of a committed transaction.
#[derive(Debug)]
pub struct TxReport {
    pub tx_id: i64,
    /// entities newly created (eid, etype)
    pub created: Vec<(Uuid, String)>,
    /// entities deleted (eid, etype), including cascades
    pub deleted: Vec<(Uuid, String)>,
    /// all touched (eid, etype), for perms/required checks
    pub touched: Vec<(Uuid, String)>,
    /// entities whose add-triple batch physically wrote the `id` attr
    /// triple (legacy's insert-multi-new! create / update marker): legacy's
    /// webhook matcher keys create / update events on writes of the id attr
    /// (model/webhook.clj `webhook-matches?`), never on ref or value attrs
    /// alone. An id-only or fully no-op add batch writes no marker.
    pub id_written: Vec<(Uuid, String)>,
    /// entities whose `deep-merge-triple` wrote the id attr on an existing
    /// entity. Legacy deep-merge-multi! updates that row unconditionally, so
    /// it is a longer WAL "update" marker even when no value changed.
    pub id_merged: Vec<(Uuid, String)>,
    /// entities whose `id` attr triple this tx retracted (retract-triple on
    /// the id attr): a delete of the id triple for the webhook matcher
    pub id_retracted: Vec<(Uuid, String)>,
    /// true when the tx changed the attr catalog in any way (flags, idents,
    /// inferred types): attr caches must be reloaded
    pub attrs_changed: bool,
    /// legacy `schema-changes-require-refreshing-sessions?`
    /// (reactive/invalidator.clj:45-63): attr inserts / deletes and ident
    /// changes refresh EVERY session of the app so they all see the new
    /// catalog; other attr updates (flags, inferred types) only reach
    /// sessions whose queries went stale anyway
    pub schema_changed: bool,
    /// restoring a blob attr stales every query: legacy
    /// topics-for-attr-upsert adds `[#{:ea} _ _ _]` for an object attr's
    /// restoration (reactive/topics.clj:151-165)
    pub requery_all: bool,
    /// attrs whose rows this tx wrote (added, updated, deleted, restored,
    /// inferred types): legacy derives a `[_ #{attr-id} _]` topic from every
    /// attrs-row change (reactive/topics.clj topics-for-attr-upsert), so any
    /// query mentioning the attr is refreshed
    pub changed_attrs: Vec<Uuid>,
    /// rule-params per (eid, etype)
    pub rule_params: HashMap<(Uuid, String), Value>,
    /// resolved eids for lookup refs used in the tx
    pub resolved_lookups: HashMap<(Uuid, CanonicalValue), Uuid>,
}

#[derive(Default)]
pub struct TxOptions {
    /// bypass the system-catalog write guard (server-internal writes)
    pub allow_system_catalog_writes: bool,
    /// admin transact: legacy `prevent-system-column-updates` lets admins
    /// write system columns (except `$files` / `$streams`) and delete any
    /// system entity
    pub admin: bool,
}

/// Legacy `resolve-lookups-for-delete-entity` (transaction.clj:360-378):
/// resolve every delete-entity lookup against the pre-tx state before any
/// step runs. A lookup that names an entity becomes that id, even when an
/// earlier step in this tx renames the lookup value; a lookup that misses is
/// dropped, so it cannot name an entity an earlier step creates. Rule-params
/// steps naming the same lookup take the resolved id too, like legacy.
async fn resolve_delete_lookups(
    conn: &mut PgConnection,
    app_id: Uuid,
    steps: Vec<TxStep>,
) -> Result<Vec<TxStep>> {
    let mut resolved: HashMap<(Uuid, CanonicalValue), Option<Uuid>> = HashMap::new();
    for step in &steps {
        if let TxStep::DeleteEntity {
            eid: EidRef::Lookup(attr_id, value),
            ..
        } = step
        {
            let key = (*attr_id, value.clone());
            if resolved.contains_key(&key) {
                continue;
            }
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
            resolved.insert(key, row.map(|r| r.get("entity_id")));
        }
    }
    if resolved.is_empty() {
        return Ok(steps);
    }
    // Legacy splits the lookup deletes out, resolves them, and appends the
    // resolved deletes after the rest of the steps (transaction.clj:360-378).
    // Its group order still comes from the original steps, so keep both
    // details: the append order is matched here, and tx group ordering is
    // captured before this function in `transact`.
    let mut rest = Vec::with_capacity(steps.len());
    let mut lookup_deletes = Vec::new();
    for mut step in steps {
        match &mut step {
            TxStep::DeleteEntity { eid, .. } => {
                if let EidRef::Lookup(attr_id, value) = eid {
                    match resolved.get(&(*attr_id, value.clone())).copied().flatten() {
                        Some(id) => *eid = EidRef::Id(id),
                        None => continue,
                    }
                    lookup_deletes.push(step);
                } else {
                    rest.push(step);
                }
            }
            TxStep::RuleParams { eid, .. } => {
                if let EidRef::Lookup(attr_id, value) = eid {
                    if let Some(Some(id)) = resolved.get(&(*attr_id, value.clone())).copied() {
                        *eid = EidRef::Id(id);
                    }
                }
                rest.push(step);
            }
            _ => rest.push(step),
        }
    }
    rest.extend(lookup_deletes);
    Ok(rest)
}

/// legacy `throw-tx-step-validation-err!` (permissioned_transaction.clj:38-42):
/// the offending step, vectorized, rides in `hint.input`.
fn tx_step_validation_err(step: &TxStep, message: String) -> InstantError {
    InstantError::new(
        "validation-failed",
        400,
        format!("Validation failed for tx-step: {message}"),
        Some(json!({
            "data-type": "tx-step",
            "input": step.vectorize(),
            "errors": [{"message": message}],
        })),
    )
}

/// Legacy's system-catalog guards (permissioned_transaction.clj:44-79
/// validate-system-delete-entity! / validate-system-triple-op!), which run
/// while the steps are coerced, before any permission check or write.
pub fn validate_system_steps(attrs: &AttrMap, steps: &[TxStep], opts: &TxOptions) -> Result<()> {
    // legacy validate-system-triple-op! (permissioned_transaction.clj:72-79):
    // stream-backed file paths are never editable, admins included
    if !opts.allow_system_catalog_writes {
        for step in steps {
            if let TxStep::AddTriple { attr_id, value, .. }
            | TxStep::DeepMergeTriple { attr_id, value, .. } = step
            {
                let is_path = attrs
                    .get(attr_id)
                    .map(|a| a.etype == "$files" && a.label == "path")
                    .unwrap_or(false);
                if is_path && value.as_str().is_some_and(|s| s.starts_with("$stream/")) {
                    return Err(tx_step_validation_err(
                        step,
                        "The path for stream files can't be edited.".to_string(),
                    ));
                }
            }
        }
    }
    // Guard system-catalog triple writes unless explicitly allowed.
    if !opts.allow_system_catalog_writes {
        for step in steps {
            let attr_id = match step {
                TxStep::AddTriple { attr_id, .. }
                | TxStep::DeepMergeTriple { attr_id, .. }
                | TxStep::RetractTriple { attr_id, .. } => Some(*attr_id),
                _ => None,
            };
            if let Some(attr_id) = attr_id {
                if let Some(attr) = attrs.get(&attr_id) {
                    // legacy validate-system-triple-op! (permissioned_transaction.clj:49-71)
                    let editable =
                        system_catalog::is_editable_triple_ident(&attr.etype, &attr.label);
                    let admin_ok =
                        opts.admin && !matches!(attr.etype.as_str(), "$files" | "$streams");
                    if attr.is_system && !editable && !admin_ok {
                        let message = format!(
                            "{}.{} is a system column. You aren't allowed to change this directly.",
                            attr.etype, attr.label
                        );
                        return Err(tx_step_validation_err(step, message));
                    }
                }
            }
            if let TxStep::DeleteEntity {
                etype: Some(etype), ..
            } = step
            {
                // legacy validate-system-delete-entity!: only admins delete
                // system entities, except $files
                if etype.starts_with('$') && !(opts.admin || etype == "$files") {
                    let message = format!(
                        "{etype} is a system entity. You aren't allowed to delete this directly."
                    );
                    return Err(tx_step_validation_err(step, message));
                }
            }
        }
    }
    Ok(())
}

/// Execute tx-steps inside the given open DB transaction. The caller commits.
/// `attrs` must be the app's current attr map; it is updated in place with
/// attr-level changes.
pub async fn transact(
    conn: &mut PgConnection,
    app_id: Uuid,
    attrs: &mut AttrMap,
    steps: Vec<TxStep>,
    opts: &TxOptions,
) -> Result<TxReport> {
    // First write: the transactions row (tx-id + WAL ordering anchor).
    // ...and tag the triple writes of this tx for the change-capture trigger
    // (sync tables, topics) in the same round trip.
    let row = sqlx::query(
        "WITH t AS (INSERT INTO transactions (app_id) VALUES ($1) RETURNING id)
         SELECT id, set_config('instant.rust_tx_id', id::text, true) AS tag FROM t",
    )
    .bind(app_id)
    .fetch_one(&mut *conn)
    .await?;
    let tx_id: i64 = row.get("id");

    validate_system_steps(attrs, &steps, opts)?;

    // legacy validate-mode (transaction.clj:283-358): one pre-pass over the
    // pre-tx state before any step runs
    validate_modes(&mut *conn, app_id, attrs, &steps, opts.admin).await?;

    // Legacy computes `ops-order` from the raw input steps before
    // preprocessing (transaction.clj:704-708), then reorders the preprocessed
    // steps by it (tx-steps-order / reorder-tx-steps). A delete-entity lookup
    // that misses is dropped during preprocessing, so deriving the group order
    // afterwards would move a later add group ahead of the delete group when
    // that lookup delete was the first step. Keep the original order.
    let mut ops_order: Vec<&'static str> = vec![];
    for step in &steps {
        let key = step.group_key();
        if !ops_order.contains(&key) {
            ops_order.push(key);
        }
    }

    // legacy resolve-lookups-for-delete-entity (transaction.clj:360-378):
    // delete-entity lookups are resolved before any step runs, and a lookup
    // that misses is dropped. Leaving a miss for the delete group would let
    // it name an entity an earlier step in this same tx created or renamed
    // into that value, which legacy never does.
    let steps = resolve_delete_lookups(&mut *conn, app_id, steps).await?;
    // so are the etypes of an untyped delete and the entities a delete
    // cascades to (resolve-etypes-for-delete-entity,
    // expand-delete-entity-cascade, transaction.clj:380-533): a link this tx
    // writes doesn't pull another entity into the delete, whose delete rule
    // would not have run, and one it moves away doesn't save it
    let mut deletes: Vec<(Uuid, String)> = vec![];
    for step in &steps {
        let TxStep::DeleteEntity {
            eid: EidRef::Id(eid),
            etype,
        } = step
        else {
            continue;
        };
        match etype {
            Some(etype) => deletes.push((*eid, etype.clone())),
            None => {
                let etypes = resolve_etypes_for_delete(&mut *conn, app_id, attrs, *eid).await?;
                deletes.extend(etypes.into_iter().map(|etype| (*eid, etype)));
            }
        }
    }
    if !deletes.is_empty() {
        deletes = expand_delete_cascade(&mut *conn, app_id, attrs, &deletes).await?;
    }

    // Group steps by op, in the order legacy computed before preprocessing.
    // Within a group, keep the order the preprocessed steps arrive in.
    let mut by_op: HashMap<&'static str, Vec<TxStep>> = HashMap::new();
    for step in steps {
        by_op.entry(step.group_key()).or_default().push(step);
    }
    let groups: Vec<(&'static str, Vec<TxStep>)> = ops_order
        .into_iter()
        .filter_map(|key| by_op.remove(key).map(|steps| (key, steps)))
        .collect();

    let mut resolver = LookupResolver::new();
    resolver.validate_namespaces = !opts.admin;
    let mut required_updates: Vec<Uuid> = vec![];
    let mut report = TxReport {
        tx_id,
        created: vec![],
        deleted: vec![],
        touched: vec![],
        id_written: vec![],
        id_merged: vec![],
        id_retracted: vec![],
        attrs_changed: false,
        schema_changed: false,
        requery_all: false,
        changed_attrs: vec![],
        rule_params: HashMap::new(),
        resolved_lookups: HashMap::new(),
    };
    // eid -> etype for entities created in this tx
    let mut created_etypes: HashMap<Uuid, String> = HashMap::new();
    // what legacy feeds validate-required! (transaction.clj:608-616): the
    // rows each op's statement returned. An add-triple that changed nothing
    // (a ref row that already exists, an id-only update of an existing
    // entity) checks nothing.
    let mut required_touched: Vec<(Uuid, String)> = vec![];

    for (op, group) in groups {
        match op {
            "add-attr" => {
                // legacy insert-multi! (attr.clj:352-366) validates the whole
                // batch before it writes: the reserved / `$` identities of
                // every attr (validate-system-ident-names!), then
                // validate-add-required! for every required attr; a duplicate
                // identity only surfaces from the INSERT itself
                for step in &group {
                    if let TxStep::AddAttr { raw, .. } = step {
                        crate::attr::validate_ident_names_input(app_id, raw)?;
                    }
                }
                for step in &group {
                    if let TxStep::AddAttr { attr, raw } = step {
                        if attr.is_required {
                            crate::attr::validate_add_required(&mut *conn, app_id, attr, raw)
                                .await?;
                        }
                    }
                }

                for step in group {
                    let TxStep::AddAttr { attr, raw } = step else {
                        unreachable!()
                    };
                    // A second attr under an existing forward name trips
                    // legacy's `app_ident_uq` (exception.clj:227-240) and the
                    // client sees `record-not-unique`; a later add-triple with
                    // the client's id would fail anyway
                    if let Some(existing) = attrs.by_fwd_name(&attr.etype, &attr.label) {
                        if existing.id != attr.id {
                            return Err(InstantError::new(
                                "record-not-unique",
                                400,
                                format!("`{}` already exists on `{}`", attr.label, attr.etype),
                                Some(json!({
                                    "record-type": "ident",
                                    "etype": attr.etype,
                                    "label": attr.label,
                                })),
                            ));
                        }
                    }
                    // ...and only then the INSERT, which meets each row's
                    // problems in turn: the on-delete cast, then the BEFORE
                    // trigger refusing a required `$` attr (migration 92),
                    // then the cardinality not-null constraint
                    let trigger_first = attr.is_required
                        && attr.etype.starts_with('$')
                        && app_id != crate::system_catalog::SYSTEM_CATALOG_APP_ID;
                    crate::attr::validate_link_values(&raw, !trigger_first)?;
                    crate::attr::insert_from_step(&mut *conn, app_id, &attr, &raw).await?;
                    backfill_nulls_for_new_attr(&mut *conn, app_id, attrs, &attr).await?;
                    report.changed_attrs.push(attr.id);
                    attrs.insert(attr);
                    report.attrs_changed = true;
                    report.schema_changed = true;
                }
            }
            "update-attr" => {
                for step in group {
                    let TxStep::UpdateAttr(patch) = step else {
                        unreachable!()
                    };
                    let id = parse_attr_uuid(patch.get("id"))?;
                    // Legacy update-multi! is a plain UPDATE ... WHERE id IN
                    // (...): an unknown id matches no row and is a no-op, like
                    // delete-attr / restore-attr.
                    let Some(existing) = attrs.get(&id).cloned() else {
                        continue;
                    };
                    if existing.is_system {
                        // legacy update-multi! checks the step's own
                        // identities, then runs an UPDATE scoped to this app,
                        // which matches no row of a system attr (those belong
                        // to the system catalog app): a no-op
                        crate::attr::validate_ident_names_input(app_id, &patch)?;
                        continue;
                    }
                    // legacy update-multi! only writes idents rows when the
                    // step carries an identity (ident-table-values), and
                    // only ident rows count as a schema change
                    let touches_idents = patch.get("forward-identity").is_some()
                        || patch.get("reverse-identity").is_some();
                    let updated =
                        crate::attr::update(&mut *conn, app_id, &existing, &patch).await?;
                    // legacy filters on the step's own `required?`, not on a
                    // flip: a step that repeats it is checked again
                    if patch.get("required?") == Some(&Value::Bool(true)) {
                        required_updates.push(updated.id);
                    }
                    attrs.remove(&id);
                    attrs.insert(updated);
                    report.attrs_changed = true;
                    report.schema_changed |= touches_idents;
                    report.changed_attrs.push(id);
                }
            }
            "delete-attr" => {
                for step in group {
                    let TxStep::DeleteAttr(id) = step else {
                        unreachable!()
                    };
                    // Legacy soft-delete-multi! is a plain UPDATE ... WHERE id IN
                    // (...): an unknown (or already deleted) id is a no-op.
                    let Some(existing) = attrs.get(&id).cloned() else {
                        continue;
                    };
                    if existing.is_system {
                        return Err(InstantError::validation_failed(
                            "attributes",
                            "System attributes cannot be deleted.",
                            json!([]),
                        ));
                    }
                    crate::attr::soft_delete(&mut *conn, app_id, &existing).await?;
                    attrs.remove(&id);
                    report.attrs_changed = true;
                    report.schema_changed = true; // idents are branded
                    report.changed_attrs.push(id);
                }
            }
            "restore-attr" => {
                // Legacy restore-multi! (attr.clj:657-726): un-brand the
                // soft-deleted attr and its idents, clear the snapshot, and
                // leave it un-indexed / not required. Unknown or live ids
                // match nothing (plain UPDATE), like delete-attr.
                let ids: Vec<Uuid> = group
                    .into_iter()
                    .map(|step| {
                        let TxStep::RestoreAttr(id) = step else {
                            unreachable!()
                        };
                        id
                    })
                    .collect();
                let restored = crate::attr::restore(&mut *conn, app_id, &ids).await?;
                for attr in restored {
                    report.requery_all |= attr.value_type != ValueType::Ref;
                    report.changed_attrs.push(attr.id);
                    attrs.remove(&attr.id);
                    attrs.insert(attr);
                    report.attrs_changed = true;
                    report.schema_changed = true; // idents are un-branded
                }
            }
            "add-triple" => {
                let mut items: Vec<(EidRef, Uuid, Value, WriteMode)> = vec![];
                for step in group {
                    let TxStep::AddTriple {
                        eid,
                        attr_id,
                        value,
                        mode,
                    } = step
                    else {
                        unreachable!()
                    };
                    check_ref_value(attrs, &attr_id, &value)?;
                    items.push((eid, attr_id, value, mode));
                }
                let created_before = resolver.created.clone();
                let (resolved, id_lookup_refusal) = resolve_add_batch(
                    &mut *conn,
                    app_id,
                    attrs,
                    &mut resolver,
                    &mut created_etypes,
                    items,
                )
                .await?;
                let outcome = insert_triples(&mut *conn, app_id, attrs, &resolved).await?;
                if let Some(e) = id_lookup_refusal {
                    return Err(e);
                }
                for (eid, aid) in &outcome.written {
                    if let Some(a) = attrs.get(aid) {
                        required_touched.push((*eid, a.etype.clone()));
                    }
                }
                // the `id` rows legacy's statement writes: a new entity's, and
                // an existing entity's when the batch changed something else
                // of it (triple.clj ea-id-inserts)
                let mut id_rows: Vec<(Uuid, String)> = vec![];
                for t in &resolved {
                    report.touched.push((t.entity_id, t.attr.etype.clone()));
                    if t.attr.label == "id"
                        && (outcome.created.contains(&t.entity_id)
                            || outcome.changed.contains(&t.entity_id))
                    {
                        report.id_written.push((t.entity_id, t.attr.etype.clone()));
                        id_rows.push((t.entity_id, t.attr.etype.clone()));
                    }
                }
                // a lookup on the `id` attr inserts the id triple itself
                for ((a, _), e) in &resolver.resolved {
                    if resolver.created.contains(e) && !created_before.contains(e) {
                        if let Some(a) = attrs.get(a).filter(|a| a.label == "id") {
                            id_rows.push((*e, a.etype.clone()));
                        }
                    }
                }
                id_rows.sort_unstable();
                id_rows.dedup();
                for eid in outcome.created {
                    if let Some(t) = resolved.iter().find(|t| t.entity_id == eid) {
                        created_etypes.insert(eid, t.attr.etype.clone());
                    }
                }
                let inferred = resolved
                    .iter()
                    .filter_map(|t| Some((t.attr.id, crate::attr::inferred_type_bit(&t.value)?)))
                    .collect::<Vec<_>>();
                let changed =
                    crate::attr::record_inferred_types(&mut *conn, app_id, attrs, inferred).await?;
                if !changed.is_empty() {
                    report.attrs_changed = true;
                    report.changed_attrs.extend(changed);
                }
                // legacy writes the indexed nulls in the statement that
                // writes the `id` row (insert-multi! indexed-null-inserts):
                // after this group, so a delete-entity later in the tx
                // removes them too, and for every `id` row written, not only
                // a new entity's. An attr whose triple was retracted gets its
                // null back with the entity's next real update (syncfuzz seed
                // 106645). No `id` row, no nulls: not for an entity a lookup
                // on another unique attr creates, nor for a deep-merge
                // (deep-merge-multi! has no such insert)
                backfill_indexed_nulls(&mut *conn, app_id, attrs, &id_rows).await?;
            }
            "deep-merge-triple" => {
                let mut merges: Vec<(Uuid, Attr, Vec<Value>)> = vec![];
                let mut id_merges: Vec<(Uuid, String)> = vec![];
                let mut order: HashMap<(Uuid, Uuid), usize> = HashMap::new();
                for step in group {
                    let TxStep::DeepMergeTriple {
                        eid,
                        attr_id,
                        value,
                        mode,
                    } = step
                    else {
                        unreachable!()
                    };
                    let attr = attrs
                        .get(&attr_id)
                        .cloned()
                        .ok_or_else(|| unknown_attr_raise(attr_id))?;
                    check_ref_value(attrs, &attr_id, &value)?;
                    let eid = resolve_eid(
                        &mut *conn,
                        app_id,
                        attrs,
                        &mut resolver,
                        &mut created_etypes,
                        &eid,
                        mode != WriteMode::Update,
                        &attr.etype,
                    )
                    .await?;
                    report.touched.push((eid, attr.etype.clone()));
                    required_touched.push((eid, attr.etype.clone()));
                    if attr.label == "id" {
                        id_merges.push((eid, attr.etype.clone()));
                    }
                    let key = (eid, attr.id);
                    match order.get(&key) {
                        Some(&i) => merges[i].2.push(value),
                        None => {
                            order.insert(key, merges.len());
                            merges.push((eid, attr, vec![value]));
                        }
                    }
                }
                let newly = deep_merge_triples(&mut *conn, app_id, attrs, &merges).await?;
                for (eid, etype) in id_merges {
                    if newly.contains(&eid) {
                        report.id_written.push((eid, etype));
                    } else {
                        report.id_merged.push((eid, etype));
                    }
                }
                for eid in newly {
                    if let Some((_, attr, _)) = merges.iter().find(|(e, _, _)| *e == eid) {
                        created_etypes.insert(eid, attr.etype.clone());
                    }
                }
                // legacy deep-merge-multi! infers from the PATCH values, not
                // the merged result (transaction_test.clj:4180-4210)
                let inferred = merges
                    .iter()
                    .flat_map(|(_, attr, vals)| {
                        vals.iter().filter_map(move |v| {
                            Some((attr.id, crate::attr::inferred_type_bit(v)?))
                        })
                    })
                    .collect::<Vec<_>>();
                let changed =
                    crate::attr::record_inferred_types(&mut *conn, app_id, attrs, inferred).await?;
                if !changed.is_empty() {
                    report.attrs_changed = true;
                    report.changed_attrs.extend(changed);
                }
            }
            "retract-triple" => {
                let mut dels: Vec<(Uuid, Uuid, Value)> = vec![];
                for step in group {
                    let TxStep::RetractTriple {
                        eid,
                        attr_id,
                        value,
                    } = step
                    else {
                        unreachable!()
                    };
                    let attr = attrs
                        .get(&attr_id)
                        .cloned()
                        .ok_or_else(|| unknown_attr_raise(attr_id))?;
                    check_ref_value(attrs, &attr_id, &value)?;
                    let eid = match eid {
                        EidRef::Id(id) => Some(id),
                        EidRef::Lookup(a, v) => {
                            resolver
                                .resolve(&mut *conn, app_id, attrs, a, &v, false)
                                .await?
                        }
                    };
                    let Some(eid) = eid else { continue };
                    // Value may itself be a lookup ref (unlink by lookup).
                    let value = match value_lookup(&value) {
                        Some((a, v)) if attrs.get(&a).map(|x| x.is_unique).unwrap_or(false) => {
                            match resolver
                                .resolve(&mut *conn, app_id, attrs, a, &v, false)
                                .await?
                            {
                                Some(target) => json!(target),
                                None => continue,
                            }
                        }
                        _ => value,
                    };
                    report.touched.push((eid, attr.etype.clone()));
                    if attr.label == "id" {
                        report.id_retracted.push((eid, attr.etype.clone()));
                    }
                    dels.push((eid, attr_id, value));
                }
                // legacy validates only the rows delete-multi! removed: a
                // retract that matched nothing (an unlink of a link that
                // isn't there) leaves a partial entity unchecked (schema-push
                // seeds 104928 / 610)
                for (eid, aid) in delete_triples(&mut *conn, app_id, &dels).await? {
                    if let Some(a) = attrs.get(&aid) {
                        required_touched.push((eid, a.etype.clone()));
                    }
                }
            }
            "delete-entity" => {
                let expanded = std::mem::take(&mut deletes);
                let referrers = referrers_of(&mut *conn, app_id, attrs, &expanded).await?;
                delete_entities(&mut *conn, app_id, attrs, &expanded).await?;
                required_touched.extend(referrers.iter().cloned());
                report.touched.extend(referrers);
                report.deleted.extend(expanded);
            }
            "rule-params" => {
                for step in group {
                    let TxStep::RuleParams { eid, etype, params } = step else {
                        unreachable!()
                    };
                    let eid = match eid {
                        EidRef::Id(id) => Some(id),
                        EidRef::Lookup(a, v) => {
                            resolver
                                .resolve(&mut *conn, app_id, attrs, a, &v, false)
                                .await?
                        }
                    };
                    if let (Some(eid), Some(etype)) = (eid, etype) {
                        report.rule_params.insert((eid, etype), params);
                    }
                }
            }
            _ => unreachable!(),
        }
    }

    report.created = created_etypes.into_iter().collect();

    validate_required(&mut *conn, app_id, attrs, &required_touched).await?;
    // legacy validate-update-required! (attr.clj:533-580, transaction.clj:627)
    crate::attr::validate_update_required(&mut *conn, app_id, attrs, &required_updates).await?;
    // legacy validate-system-* create guard (permissioned_transaction.clj:589-596)
    if !opts.allow_system_catalog_writes && !opts.admin {
        if let Some((eid, _)) = report.created.iter().find(|(_, et)| et == "$users") {
            return Err(InstantError::validation_failed(
                "tx-step",
                "$users is a system entity. You aren't allowed to create this directly.",
                json!([{"message": "$users is a system entity. You aren't allowed to create this directly.", "eid": eid}]),
            ));
        }
    }

    report.resolved_lookups = resolver.resolved.clone();
    Ok(report)
}

#[allow(clippy::too_many_arguments)]
async fn resolve_eid(
    conn: &mut PgConnection,
    app_id: Uuid,
    attrs: &AttrMap,
    resolver: &mut LookupResolver,
    created_etypes: &mut HashMap<Uuid, String>,
    eid: &EidRef,
    create_missing: bool,
    etype: &str,
) -> Result<Uuid> {
    match eid {
        EidRef::Id(id) => Ok(*id),
        EidRef::Lookup(attr_id, value) => {
            let lookup_attr_etype = attrs.get(attr_id).map(|a| a.etype.clone());
            // legacy validate-lookup-etypes (permissioned_transaction.clj:124-140),
            // non-admin only (:686)
            match &lookup_attr_etype {
                _ if !resolver.validate_namespaces => {}
                None => {
                    let m = "Invalid lookup. Could not determine namespace from lookup attribute.";
                    return Err(InstantError::validation_failed(
                        "lookup",
                        m,
                        json!([{"message": m, "attr-id": attr_id, "value": value.value()}]),
                    ));
                }
                Some(le) if !etype.is_empty() && le != etype => {
                    let m = "Invalid transaction. The namespace in the lookup attribute is different from the namespace of the attribute that is being set";
                    return Err(InstantError::validation_failed(
                        "tx-step",
                        m,
                        json!([{"message": m}]),
                    ));
                }
                _ => {}
            }
            let resolved = resolver
                .resolve(&mut *conn, app_id, attrs, *attr_id, value, create_missing)
                .await?;
            match resolved {
                Some(id) => {
                    if resolver.created.contains(&id) {
                        if let Some(et) = lookup_attr_etype {
                            created_etypes.entry(id).or_insert(et);
                        }
                    }
                    Ok(id)
                }
                None => Err(InstantError::validation_failed_input(
                    "lookup",
                    json!({
                        "attribute-id": attr_id,
                        "namespace": attrs.get(attr_id).map(|a| a.etype.clone()),
                        "label": attrs.get(attr_id).map(|a| a.label.clone()),
                        "value": value.value(),
                    }),
                    json!([{ "message": "The entity for the lookup does not exist." }]),
                )),
            }
        }
    }
}

/// Entities that link *to* any of `targets` (the reverse rows legacy's
/// delete returns, triple.clj:1188-1209), so a required link attr on the
/// referrer is re-validated after the delete.
async fn referrers_of(
    conn: &mut PgConnection,
    app_id: Uuid,
    attrs: &AttrMap,
    targets: &[(Uuid, String)],
) -> Result<Vec<(Uuid, String)>> {
    if targets.is_empty() {
        return Ok(vec![]);
    }
    let ids: Vec<Uuid> = targets.iter().map(|(e, _)| *e).collect();
    let rows = sqlx::query(
        "SELECT DISTINCT entity_id, attr_id FROM triples
         WHERE app_id = $1 AND vae AND json_uuid_to_uuid(value) = ANY($2)",
    )
    .bind(app_id)
    .bind(&ids)
    .fetch_all(&mut *conn)
    .await?;
    let mut out = vec![];
    for r in rows {
        let eid: Uuid = r.get("entity_id");
        let attr_id: Uuid = r.get("attr_id");
        if ids.contains(&eid) {
            continue;
        }
        if let Some(a) = attrs.get(&attr_id) {
            out.push((eid, a.etype.clone()));
        }
    }
    Ok(out)
}

/// Legacy `validate-value-lookup-etypes` (transaction.clj:532-556): a
/// value-position lookup on a ref attr must name an attr of the link's
/// reverse etype.
fn validate_value_lookup_etype(attrs: &AttrMap, attr: &Attr, lookup_attr: Uuid) -> Result<()> {
    let Some(rev_etype) = attr.reverse_etype.as_deref() else {
        return Ok(());
    };
    match attrs.get(&lookup_attr) {
        None => {
            let m = "Invalid lookup. Could not determine namespace from lookup attribute.";
            Err(InstantError::validation_failed(
                "lookup",
                m,
                json!([{"message": m, "attr-id": lookup_attr}]),
            ))
        }
        Some(la) if la.etype != rev_etype => {
            let m = "Invalid transaction. The namespace in the lookup attribute is different from the namespace of the attribute that is being set";
            Err(InstantError::validation_failed(
                "tx-step",
                m,
                json!([{"message": m}]),
            ))
        }
        _ => Ok(()),
    }
}

/// Legacy `validate-mode` (transaction.clj:283-358): every `mode: create` /
/// `mode: update` add-triple and deep-merge-triple step is checked in one
/// pre-pass against the pre-tx state. A uuid entity exists when any triple
/// of the step's etype exists for it; a lookup exists when an `av` triple
/// matches it. Offenders are reported together, in step order, under the
/// singular `tx-step` input type with the offending steps as `input`.
async fn validate_modes(
    conn: &mut PgConnection,
    app_id: Uuid,
    attrs: &AttrMap,
    steps: &[TxStep],
    admin: bool,
) -> Result<()> {
    if !steps.iter().any(|s| {
        matches!(
            s,
            TxStep::AddTriple { mode, .. } | TxStep::DeepMergeTriple { mode, .. }
                if *mode != WriteMode::Upsert
        )
    }) {
        return Ok(());
    }
    // legacy reads etypes off `optimistic-attrs` (transaction.clj:652-666):
    // the catalog plus the attrs this tx's add-attr steps create, so a write
    // to an attr created in the same tx (the admin SDK's new labels) has its
    // etype here and in the error's `input`
    let mut optimistic = attrs.clone();
    for s in steps {
        if let TxStep::AddAttr { attr, .. } = s {
            if optimistic.get(&attr.id).is_none() {
                optimistic.insert(attr.clone());
            }
        }
    }
    let attrs = &optimistic;
    let moded: Vec<(&TxStep, &EidRef, &str, WriteMode)> = steps
        .iter()
        .filter_map(|s| match s {
            TxStep::AddTriple {
                eid, attr_id, mode, ..
            }
            | TxStep::DeepMergeTriple {
                eid, attr_id, mode, ..
            } if *mode != WriteMode::Upsert => Some((
                s,
                eid,
                attrs.get(attr_id).map(|a| a.etype.as_str()).unwrap_or(""),
                *mode,
            )),
            _ => None,
        })
        .collect();
    // uuid eids: any triple of the etype
    let mut by_etype: HashMap<&str, Vec<Uuid>> = HashMap::new();
    let mut lookups: Vec<(Uuid, &CanonicalValue)> = vec![];
    for (_, eid, etype, _) in &moded {
        match eid {
            EidRef::Id(id) => by_etype.entry(etype).or_default().push(*id),
            EidRef::Lookup(a, v) => lookups.push((*a, v)),
        }
    }
    // legacy keys what it found by entity id alone: an entity found under
    // any etype a step asked about counts as existing for every step on it
    let mut existing: HashSet<Uuid> = HashSet::new();
    for (etype, ids) in &by_etype {
        let attr_ids: Vec<Uuid> = attrs.attrs_of_etype(etype).map(|a| a.id).collect();
        if attr_ids.is_empty() {
            continue;
        }
        let rows = sqlx::query(
            "SELECT DISTINCT entity_id FROM triples
             WHERE app_id = $1 AND entity_id = ANY($2) AND attr_id = ANY($3)",
        )
        .bind(app_id)
        .bind(ids)
        .bind(attr_ids)
        .fetch_all(&mut *conn)
        .await?;
        for r in rows {
            existing.insert(r.get::<Uuid, _>("entity_id"));
        }
    }
    // lookups: an av triple with that value
    let mut resolved_lookups: HashMap<(Uuid, CanonicalValue), Uuid> = HashMap::new();
    for (a, v) in &lookups {
        let key = (*a, (*v).clone());
        if resolved_lookups.contains_key(&key) {
            continue;
        }
        let row = sqlx::query(
            "SELECT entity_id FROM triples
             WHERE app_id = $1 AND attr_id = $2 AND av AND value = $3::jsonb LIMIT 1",
        )
        .bind(app_id)
        .bind(a)
        .bind(&v.0)
        .fetch_optional(&mut *conn)
        .await?;
        if let Some(row) = row {
            resolved_lookups.insert(key, row.get("entity_id"));
        }
    }
    let exists = |eid: &EidRef, _etype: &str| -> Option<Uuid> {
        match eid {
            EidRef::Id(id) => existing.contains(id).then_some(*id),
            EidRef::Lookup(a, v) => resolved_lookups.get(&(*a, v.clone())).copied(),
        }
    };
    // how legacy prints the offending eid: a lookup the permissioned path
    // could resolve was rewritten to its uuid (permissioned_transaction.clj
    // :173-190); otherwise the coerced `[#uuid "attr" value]` vector
    let shown = |eid: &EidRef, resolved: Option<Uuid>| -> String {
        match (eid, resolved) {
            (EidRef::Id(id), _) => id.to_string(),
            (EidRef::Lookup(..), Some(id)) if !admin => id.to_string(),
            (EidRef::Lookup(a, v), _) => clj_print(&json!([a.to_string(), v.value()])),
        }
    };
    let err = |offenders: Vec<(&TxStep, String)>, prefix: &str| -> InstantError {
        let message = format!(
            "{prefix}{}",
            offenders
                .iter()
                .map(|(_, e)| e.clone())
                .collect::<Vec<_>>()
                .join(", ")
        );
        InstantError::new(
            "validation-failed",
            400,
            format!("Validation failed for tx-step: {message}"),
            Some(json!({
                "data-type": "tx-step",
                "input": offenders.iter().map(|(s, _)| s.mapify(attrs)).collect::<Vec<_>>(),
                "errors": [{"message": message}],
            })),
        )
    };
    let existing_creates: Vec<(&TxStep, String)> = moded
        .iter()
        .filter(|(_, _, _, mode)| *mode == WriteMode::Create)
        .filter_map(|(s, eid, etype, _)| {
            exists(eid, etype).map(|resolved| (*s, shown(eid, Some(resolved))))
        })
        .collect();
    if !existing_creates.is_empty() {
        return Err(err(existing_creates, "Creating entities that exist: "));
    }
    let missing_updates: Vec<(&TxStep, String)> = moded
        .iter()
        .filter(|(_, eid, etype, mode)| *mode == WriteMode::Update && exists(eid, etype).is_none())
        .map(|(s, eid, _, _)| (*s, shown(eid, None)))
        .collect();
    if !missing_updates.is_empty() {
        return Err(err(missing_updates, "Updating entities that don't exist: "));
    }
    Ok(())
}

async fn resolve_add_batch(
    conn: &mut PgConnection,
    app_id: Uuid,
    attrs: &AttrMap,
    resolver: &mut LookupResolver,
    created_etypes: &mut HashMap<Uuid, String>,
    items: Vec<(EidRef, Uuid, Value, WriteMode)>,
) -> Result<(Vec<ResolvedTriple>, Option<InstantError>)> {
    let mut out = vec![];
    // legacy writes a batch's eid-lookup creations and its triples in one
    // INSERT ... ON CONFLICT DO UPDATE (triple.clj insert-multi!): any
    // triple of the batch on the lookup attr of an entity a lookup creates
    // (through the lookup or the entity's id) hits the row the lookup just
    // inserted, which Postgres refuses ("cannot affect row a second time")
    // and legacy reports as a `lookup` validation error
    // (triple.clj:1128-1139), whatever the value. Every eid lookup of the
    // batch is its `input`.
    let created_before = resolver.created.clone();
    let mut lookup_refs: Vec<Value> = vec![];
    // (entity, lookup attr) of the entities this batch's lookups create
    let mut created_by_lookup: HashSet<(Uuid, Uuid)> = HashSet::new();
    // an unknown attr is a raise in that same INSERT, which a missing link
    // value lookup (resolved in its input rows) beats
    let mut unknown_attr: Option<InstantError> = None;
    for (eid, attr_id, value, mode) in items {
        let Some(attr) = attrs.get(&attr_id).cloned() else {
            unknown_attr.get_or_insert_with(|| unknown_attr_raise(attr_id));
            continue;
        };
        let lookup = match &eid {
            EidRef::Lookup(la, lv) => {
                let r = json!([la, lv.value()]);
                if !lookup_refs.contains(&r) {
                    lookup_refs.push(r);
                }
                Some(*la)
            }
            EidRef::Id(_) => None,
        };
        let eid = resolve_eid(
            &mut *conn,
            app_id,
            attrs,
            resolver,
            created_etypes,
            &eid,
            mode != WriteMode::Update,
            &attr.etype,
        )
        .await?;
        // Ref values (and id-triple values) may be lookup refs to resolve.
        let value = if attr.value_type == crate::attr::ValueType::Ref || attr.label == "id" {
            match value_lookup(&value) {
                Some((a, v)) => {
                    // legacy validate-value-lookup-etypes (transaction.clj:532-556),
                    // non-admin only (permissioned_transaction.clj:687)
                    if resolver.validate_namespaces {
                        validate_value_lookup_etype(attrs, &attr, a)?;
                    }
                    // a value-position lookup only resolves against existing
                    // entities (plus eid-position lookups earlier in this tx);
                    // legacy's `lookups` CTE raises `missing-lookup-value`
                    // otherwise (triple.clj:885-899) instead of forking a
                    // phantom entity
                    let target = resolver
                        .resolve(&mut *conn, app_id, attrs, a, &v, false)
                        .await?;
                    match target {
                        Some(t) => {
                            if resolver.created.contains(&t) {
                                if let Some(la) = attrs.get(&a) {
                                    created_etypes.entry(t).or_insert(la.etype.clone());
                                }
                            }
                            json!(t)
                        }
                        None => {
                            let m = "The entity for the lookup does not exist.";
                            return Err(InstantError::validation_failed_input(
                                "lookup",
                                json!({
                                    "attribute-id": a,
                                    "namespace": attrs.get(&a).map(|la| la.etype.clone()),
                                    "label": attrs.get(&a).map(|la| la.label.clone()),
                                    "value": v.value(),
                                }),
                                json!([{ "message": m }]),
                            ));
                        }
                    }
                }
                None => value,
            }
        } else {
            value
        };
        if let Some(la) = lookup {
            if resolver.created.contains(&eid) && !created_before.contains(&eid) {
                created_by_lookup.insert((eid, la));
            }
        }
        out.push(ResolvedTriple {
            entity_id: eid,
            attr,
            value,
        });
    }
    if let Some(e) = unknown_attr {
        return Err(e);
    }
    let hits = |id_attr: bool| {
        out.iter().any(|t| {
            t.attr.cardinality == crate::attr::Cardinality::One
                && (t.attr.label == "id") == id_attr
                && created_by_lookup.contains(&(t.entity_id, t.attr.id))
        })
    };
    let refusal = || {
        InstantError::validation_failed_input(
            "lookup",
            json!(lookup_refs),
            json!([{"message": "Updates with lookups can only update the lookup attribute if an entity with the unique attribute value already exists."}]),
        )
    };
    if hits(false) {
        return Err(refusal());
    }
    // legacy inserts id triples last (insert-multi!'s `ea-id-inserts`
    // follows the other inserts), so a unique violation elsewhere in the
    // batch wins over an id-lookup refusal: the caller raises it once the
    // insert went through
    let deferred = hits(true).then(refusal);
    Ok((out, deferred))
}

/// Check the app allows writes (status gate).
pub async fn assert_write_allowed(conn: &mut PgConnection, app_id: Uuid) -> Result<()> {
    let row = sqlx::query("SELECT status FROM apps WHERE id = $1")
        .bind(app_id)
        .fetch_optional(&mut *conn)
        .await?;
    let status: String = match row {
        Some(r) => r.get("status"),
        None => return Err(InstantError::record_not_found("app", "app not found")),
    };
    match write_gate_error(&status) {
        Some(e) => Err(e),
        None => Ok(()),
    }
}

/// Legacy `throw-app-read-only!` / `throw-app-disabled!` (util/exception.clj:331-339).
pub fn app_read_only_error() -> InstantError {
    InstantError::new(
        "app-read-only",
        400,
        "This app is in read-only mode.",
        Some(json!({"status": "read-only"})),
    )
}

pub fn app_disabled_error() -> InstantError {
    InstantError::new(
        "app-disabled",
        400,
        "This app is currently disabled.",
        Some(json!({"status": "disabled"})),
    )
}

/// Legacy `assert-write-allowed!` (model/app.clj:375-380): read-only and
/// disabled apps reject writes; anything else (incl. unknown values, which
/// legacy `get-own-status` coerces to active) is writable.
pub fn write_gate_error(status: &str) -> Option<InstantError> {
    match status {
        "read-only" => Some(app_read_only_error()),
        "disabled" => Some(app_disabled_error()),
        _ => None,
    }
}

/// Legacy `assert-read-allowed!` (model/app.clj:382-387): only a disabled
/// app rejects reads.
pub fn read_gate_error(status: &str) -> Option<InstantError> {
    match status {
        "disabled" => Some(app_disabled_error()),
        _ => None,
    }
}
