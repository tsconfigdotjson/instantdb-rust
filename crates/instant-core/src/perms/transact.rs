//! Permission checks of a transaction. Port of legacy
//! `permissioned_transaction.clj` `transact!`:
//!
//! 1. the entities the steps name are read before anything is written, and
//!    the steps are applied to them locally, which approximates the entities
//!    after the tx (`update-entities-map`);
//! 2. the *pre-checks* run, in step order: update / delete / link / unlink
//!    rules of entities that exist, and the fallback `view` of a link target
//!    that exists. They read the pre-tx graph (`ref`), so a tx can't grant
//!    itself a role and then use it, and a denied tx never reaches the
//!    write errors its steps would raise;
//! 3. the steps run;
//! 4. the *post-checks* run, in the order the steps ran: create / link rules
//!    of entities the tx creates, and the fallback `view` of a link target it
//!    creates, against the post-tx graph.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use serde_json::{json, Map, Value};
use sqlx::{PgConnection, Row};
use uuid::Uuid;

use super::{
    build_auth_value, compile_error, eval_program_result, fetch_stored_entity_maps, get_in,
    is_permitted, ref_path_error, resolve_ref_path, AuthCtx, EvalEnv, Program, Rules,
    REFS_PENDING_KEY,
};
use crate::attr::{Attr, AttrMap, ValueType};
use crate::cel_eval::PENDING_REF;
use crate::error::{InstantError, Result};
use crate::triple::{CanonicalValue, EidRef};
use crate::tx::{self, TxOptions, TxReport, TxStep};

/// An entity as the steps name it. Legacy keys its entity maps on
/// `{:eid :etype}`, where the eid stays a lookup ref when nothing matched it
/// before the tx.
type EntityKey = (EidRef, String);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TripleOp {
    Add,
    Merge,
    Retract,
}

/// The other end of a ref step.
struct LinkEnd {
    key: EntityKey,
    /// the reverse label of the link attr
    label: String,
}

struct TripleStep {
    op: TripleOp,
    key: EntityKey,
    label: String,
    value: Value,
    link: Option<LinkEnd>,
}

/// A tx step as the permission checks see it.
enum CheckStep {
    /// update-attr / delete-attr / restore-attr, by action
    AttrChange(&'static str),
    AddAttr(Value),
    Triple(TripleStep),
    Delete(EntityKey),
}

#[derive(Clone)]
enum Verdict {
    /// attr changes: `{:result admin?}`, and this path is only for non-admins
    Denied,
    /// no rule applies (`{:result true}`)
    Allowed,
    Rule(Arc<Program>),
}

struct Check {
    scope: &'static str,
    action: &'static str,
    etype: String,
    eid: Option<Uuid>,
    verdict: Verdict,
    bindings: Bindings,
}

/// What a check's rule sees (cel.clj eval-program! / advance-program!), and
/// what the perms-check sandbox echoes.
#[derive(Default)]
struct Bindings {
    data: Value,
    new_data: Option<Value>,
    linked: Option<Linked>,
    actions: Option<Value>,
    rule_params: Option<Value>,
    modified_fields: Option<Vec<String>>,
}

struct Linked {
    etype: String,
    /// None when the entity doesn't exist where the check runs: `linkedData`
    /// is then unbound
    data: Option<Value>,
}

/// Identifies equal checks (legacy `(distinct checks)`): within one phase the
/// bindings follow from the entity, the rule, the linked entity and the rule
/// params.
type CheckId = (
    &'static str,
    EntityKey,
    Option<(Vec<String>, EntityKey)>,
    Option<String>,
);

#[derive(Default)]
struct CheckList {
    checks: Vec<Check>,
    seen: HashSet<CheckId>,
}

/// `hint.input` of a failed check: legacy `run-checks!`
/// (permissioned_transaction.clj:613-631) asserts with `[etype scope]`.
fn denied(etype: &str, scope: &str) -> InstantError {
    InstantError::permission_denied(json!([etype, scope]), "Permission denied: not perms-pass?")
}

/// Legacy `load-entities-map` + `resolve-lookups-tx-steps`
/// (permissioned_transaction.clj:142-190, :689-691): before any step runs,
/// every eid lookup (and every lookup value of a link) that names an
/// existing entity becomes that entity's id, so the tx writes to the entity
/// as it was found pre-tx even when an earlier step deletes it or renames
/// the lookup attr. Only lookups that still miss are resolved (and, in the
/// eid position, created) while the steps run. A lookup outside the step's
/// namespace is left for the namespace validation that runs with the steps
/// (legacy `validate-lookup-etypes` comes first). Delete-entity lookups are
/// included too: legacy's `load-entities-map` covers every step with an
/// eid/etype, so a delete by a lookup an earlier step renames still names
/// the pre-tx entity (permissioned_transaction.clj:142-190).
async fn pre_resolve_lookups(
    conn: &mut PgConnection,
    app_id: Uuid,
    attrs: &AttrMap,
    steps: Vec<TxStep>,
) -> Result<Vec<TxStep>> {
    async fn existing(
        conn: &mut PgConnection,
        app_id: Uuid,
        attrs: &AttrMap,
        lookup_attr: Uuid,
        value: &str,
        etype: Option<&str>,
    ) -> Result<Option<Uuid>> {
        let in_ns = attrs
            .get(&lookup_attr)
            .is_some_and(|a| a.is_unique && Some(a.etype.as_str()) == etype);
        if !in_ns {
            return Ok(None);
        }
        let row = sqlx::query(
            "SELECT entity_id FROM triples
             WHERE app_id = $1 AND attr_id = $2 AND av
               AND json_null_to_null(value) IS NOT DISTINCT FROM json_null_to_null($3::jsonb)",
        )
        .bind(app_id)
        .bind(lookup_attr)
        .bind(value)
        .fetch_optional(&mut *conn)
        .await?;
        Ok(row.map(|r| r.get("entity_id")))
    }
    let mut out = Vec::with_capacity(steps.len());
    for mut step in steps {
        // the step's namespace, and a link's target namespace
        let (etype, rev_etype) = match &step {
            TxStep::AddTriple { attr_id, .. }
            | TxStep::DeepMergeTriple { attr_id, .. }
            | TxStep::RetractTriple { attr_id, .. } => {
                let a = attrs.get(attr_id);
                (
                    a.map(|a| a.etype.clone()),
                    a.filter(|a| a.value_type == ValueType::Ref)
                        .and_then(|a| a.reverse_etype.clone()),
                )
            }
            TxStep::RuleParams { etype, .. } | TxStep::DeleteEntity { etype, .. } => {
                (etype.clone(), None)
            }
            _ => (None, None),
        };
        let (eid, value) = match &mut step {
            TxStep::AddTriple { eid, value, .. }
            | TxStep::DeepMergeTriple { eid, value, .. }
            | TxStep::RetractTriple { eid, value, .. } => (Some(eid), Some(value)),
            TxStep::RuleParams { eid, .. } | TxStep::DeleteEntity { eid, .. } => (Some(eid), None),
            _ => (None, None),
        };
        if let Some(eid) = eid {
            if let EidRef::Lookup(la, lv) = &*eid {
                let (la, lv) = (*la, lv.0.clone());
                if let Some(id) = existing(conn, app_id, attrs, la, &lv, etype.as_deref()).await? {
                    *eid = EidRef::Id(id);
                }
            }
        }
        if let (Some(value), Some(rev)) = (value, rev_etype.as_deref()) {
            if let Some((la, lv)) = crate::triple::value_lookup(value) {
                if let Some(id) = existing(conn, app_id, attrs, la, &lv.0, Some(rev)).await? {
                    *value = json!(id);
                }
            }
        }
        out.push(step);
    }
    Ok(out)
}

/// `data` of an `attrs.allow.create` check: the attr as the step gave it,
/// without the fields only the stored catalog has.
fn added_attr(attr: &Attr) -> Value {
    let mut wire = attr.to_wire();
    if let Some(m) = wire.as_object_mut() {
        m.remove("catalog");
        m.remove("inferred-types");
        if m.get("required?") == Some(&Value::Bool(false)) {
            m.remove("required?");
        }
    }
    wire
}

/// Legacy `optimistic-attrs` (transaction.clj:652-667): the steps are read
/// with the attrs the tx itself adds, so a write through an attr created in
/// the same tx is checked like any other write to its entity.
fn optimistic_attrs(attrs: &AttrMap, steps: &[TxStep]) -> AttrMap {
    let mut out = attrs.clone();
    for step in steps {
        if let TxStep::AddAttr { attr, .. } = step {
            out.insert(attr.clone());
        }
    }
    out
}

/// The checkable steps with the group key each one runs under, and the rule
/// params of every entity.
struct Plan {
    steps: Vec<(&'static str, CheckStep)>,
    rule_params: HashMap<EntityKey, Map<String, Value>>,
}

/// Legacy `preprocess-tx-steps` (transaction.clj:695-701), on steps whose
/// lookups are already resolved: deletes by lookup move behind the other
/// steps (a miss is dropped), untyped deletes behind those, one per etype of
/// the entity, and the entities a delete cascades to come last, with the rule
/// params of the delete that reached them.
async fn plan_steps(
    conn: &mut PgConnection,
    app_id: Uuid,
    attrs: &AttrMap,
    steps: &[TxStep],
    lookup_deletes: &HashSet<usize>,
) -> Result<Plan> {
    let mut out = vec![];
    let mut late: Vec<&TxStep> = vec![];
    let mut untyped: Vec<Uuid> = vec![];
    let mut delete_seeds: Vec<(Uuid, String)> = vec![];
    let mut rule_params: HashMap<EntityKey, Map<String, Value>> = HashMap::new();
    // legacy's parent-id->rule-params: by eid alone, the last step wins
    let mut params_by_eid: HashMap<Uuid, Map<String, Value>> = HashMap::new();
    let (first, by_lookup): (Vec<_>, Vec<_>) = steps
        .iter()
        .enumerate()
        .partition(|(i, _)| !lookup_deletes.contains(i));
    late.extend(first.into_iter().chain(by_lookup).map(|(_, s)| s));
    for step in late {
        let group = step.group_key();
        match step {
            TxStep::AddAttr { attr, .. } => out.push((group, CheckStep::AddAttr(added_attr(attr)))),
            TxStep::UpdateAttr(_) => out.push((group, CheckStep::AttrChange("update"))),
            TxStep::DeleteAttr(_) => out.push((group, CheckStep::AttrChange("delete"))),
            TxStep::RestoreAttr(_) => out.push((group, CheckStep::AttrChange("restore"))),
            TxStep::AddTriple {
                eid,
                attr_id,
                value,
                ..
            }
            | TxStep::DeepMergeTriple {
                eid,
                attr_id,
                value,
                ..
            }
            | TxStep::RetractTriple {
                eid,
                attr_id,
                value,
            } => {
                // an unknown attr fails the tx when the step runs
                let Some(attr) = attrs.get(attr_id) else {
                    continue;
                };
                let op = match step {
                    TxStep::AddTriple { .. } => TripleOp::Add,
                    TxStep::DeepMergeTriple { .. } => TripleOp::Merge,
                    _ => TripleOp::Retract,
                };
                let link = match (&attr.value_type, &attr.reverse_etype) {
                    (ValueType::Ref, Some(rev_etype)) => {
                        let target = match crate::triple::value_lookup(value) {
                            Some((a, v)) => Some(EidRef::Lookup(a, v)),
                            None => value
                                .as_str()
                                .and_then(|s| Uuid::parse_str(s).ok())
                                .map(EidRef::Id),
                        };
                        target.map(|t| LinkEnd {
                            key: (t, rev_etype.clone()),
                            label: attr.reverse_label.clone().unwrap_or_default(),
                        })
                    }
                    _ => None,
                };
                out.push((
                    group,
                    CheckStep::Triple(TripleStep {
                        op,
                        key: (eid.clone(), attr.etype.clone()),
                        label: attr.label.clone(),
                        value: value.clone(),
                        link,
                    }),
                ));
            }
            TxStep::DeleteEntity { eid, etype } => {
                // a lookup that names nothing deletes nothing
                let EidRef::Id(id) = eid else { continue };
                match etype {
                    Some(etype) => {
                        delete_seeds.push((*id, etype.clone()));
                        out.push((group, CheckStep::Delete((eid.clone(), etype.clone()))));
                    }
                    None => untyped.push(*id),
                }
            }
            TxStep::RuleParams { eid, etype, params } => {
                let Value::Object(params) = params else {
                    continue;
                };
                if let EidRef::Id(id) = eid {
                    params_by_eid.insert(*id, params.clone());
                }
                if let Some(etype) = etype {
                    rule_params
                        .entry((eid.clone(), etype.clone()))
                        .or_default()
                        .extend(params.clone());
                }
            }
        }
    }
    for id in untyped {
        for etype in crate::triple::resolve_etypes_for_delete(&mut *conn, app_id, attrs, id).await?
        {
            delete_seeds.push((id, etype.clone()));
            out.push(("delete-entity", CheckStep::Delete((EidRef::Id(id), etype))));
        }
    }
    if !delete_seeds.is_empty() {
        let expanded =
            crate::triple::expand_delete_cascade(&mut *conn, app_id, attrs, &delete_seeds).await?;
        for (id, etype) in expanded.into_iter().skip(delete_seeds.len()) {
            out.push(("delete-entity", CheckStep::Delete((EidRef::Id(id), etype))));
        }
        for seed in &delete_seeds {
            let Some(params) = params_by_eid.get(&seed.0) else {
                continue;
            };
            let reached = crate::triple::expand_delete_cascade(
                &mut *conn,
                app_id,
                attrs,
                std::slice::from_ref(seed),
            )
            .await?;
            for (id, etype) in reached.into_iter().skip(1) {
                rule_params
                    .entry((EidRef::Id(id), etype))
                    .or_default()
                    .extend(params.clone());
            }
        }
    }
    Ok(Plan {
        steps: out,
        rule_params,
    })
}

/// Legacy `load-entities-map` (permissioned_transaction.clj:142-172): every
/// entity a step writes, links to or deletes, as stored before the tx.
/// Entities without a triple, and lookups that matched nothing, are absent.
async fn load_entities(
    conn: &mut PgConnection,
    app_id: Uuid,
    attrs: &AttrMap,
    keys: &[EntityKey],
) -> Result<HashMap<EntityKey, Map<String, Value>>> {
    let mut wanted: HashMap<&str, HashSet<Uuid>> = HashMap::new();
    for (eid, etype) in keys {
        if let EidRef::Id(id) = eid {
            wanted.entry(etype.as_str()).or_default().insert(*id);
        }
    }
    let mut out = HashMap::new();
    for (etype, ids) in wanted {
        let ids: Vec<Uuid> = ids.into_iter().collect();
        let maps = fetch_stored_entity_maps(&mut *conn, app_id, attrs, etype, &ids).await?;
        for (id, map) in maps {
            out.insert((EidRef::Id(id), etype.to_string()), map);
        }
    }
    Ok(out)
}

/// Legacy `update-entities-map` (permissioned_transaction.clj:219-260): the
/// entities with the triple steps applied in order, ~the entities after the
/// tx. An add sets the label, a merge deep-merges into it, a retract drops
/// the label whatever value it named; an entity written through a lookup
/// that matched nothing has the lookup's own value.
fn apply_steps(
    attrs: &AttrMap,
    entities: &HashMap<EntityKey, Map<String, Value>>,
    steps: &[(&'static str, CheckStep)],
) -> HashMap<EntityKey, Map<String, Value>> {
    let mut out = entities.clone();
    for (_, step) in steps {
        let CheckStep::Triple(t) = step else { continue };
        if t.op == TripleOp::Retract {
            if let Some(m) = out.get_mut(&t.key) {
                m.remove(&t.label);
            }
            continue;
        }
        let m = out.entry(t.key.clone()).or_default();
        if let EidRef::Lookup(attr_id, value) = &t.key.0 {
            if let Some(a) = attrs.get(attr_id) {
                m.insert(a.label.clone(), value.value());
            }
        }
        let value = match (t.op, m.get(&t.label)) {
            (TripleOp::Merge, Some(stored)) => crate::triple::deep_merge(stored, &t.value),
            _ => t.value.clone(),
        };
        m.insert(t.label.clone(), value);
    }
    out
}

/// Legacy `get-modified-fields-for-eid` (permissioned_transaction.clj:262-279):
/// the forward labels of every add-triple / deep-merge-triple step aimed at
/// an eid anywhere in the tx, in step order, distinct, without `id`;
/// retractions contribute nothing and forward link labels are included.
fn modified_fields(steps: &[(&'static str, CheckStep)]) -> HashMap<EidRef, Vec<String>> {
    let mut out: HashMap<EidRef, Vec<String>> = HashMap::new();
    for (_, step) in steps {
        let CheckStep::Triple(t) = step else { continue };
        if t.op == TripleOp::Retract || t.label == "id" {
            continue;
        }
        let fields = out.entry(t.key.0.clone()).or_default();
        if !fields.contains(&t.label) {
            fields.push(t.label.clone());
        }
    }
    out
}

/// (etype, action, link label) of a loaded rule.
type ProgramId = (String, &'static str, Option<String>);

/// A loaded link / unlink rule per side of a ref step.
struct SidePrograms {
    fwd: Option<Arc<Program>>,
    rev: Option<Arc<Program>>,
}

struct Checker<'a> {
    rules: &'a Rules,
    global_rule_params: &'a Value,
    /// keep only the checks that can deny; the sandbox lists all of them
    fail_fast: bool,
    entities: HashMap<EntityKey, Map<String, Value>>,
    updated: HashMap<EntityKey, Map<String, Value>>,
    rule_params: HashMap<EntityKey, Map<String, Value>>,
    programs: HashMap<ProgramId, Option<Arc<Program>>>,
}

impl Checker<'_> {
    /// Legacy `get-program!`: the rule at `allow.<action>` (with its
    /// fallbacks) or, with a `label`, the explicit link / unlink rule. A rule
    /// that doesn't compile fails the transaction when it is loaded.
    fn load(
        &mut self,
        etype: &str,
        action: &'static str,
        label: Option<&str>,
    ) -> Result<Option<Arc<Program>>> {
        let id = (etype.to_string(), action, label.map(str::to_string));
        if let Some(p) = self.programs.get(&id) {
            return Ok(p.clone());
        }
        let program = match label {
            Some(label) => self.rules.link_program(etype, action, label),
            None => {
                let p = self.rules.program(etype, action);
                // no rule and no system default: `{:result true}`
                (!p.path.is_empty() || etype.starts_with('$')).then_some(p)
            }
        };
        if let Some(e) = program.as_ref().and_then(compile_error) {
            return Err(e);
        }
        let program = program.map(Arc::new);
        self.programs.insert(id, program.clone());
        Ok(program)
    }

    fn verdict(&mut self, etype: &str, action: &'static str) -> Result<Verdict> {
        Ok(match self.load(etype, action, None)? {
            Some(p) => Verdict::Rule(p),
            None => Verdict::Allowed,
        })
    }

    /// Both sides' link and unlink programs are loaded for every ref step
    /// (permissioned_transaction.clj:305-329), so one that doesn't compile
    /// fails the transaction whatever the step's own action. Returns
    /// (link, unlink).
    fn link_programs(
        &mut self,
        t: &TripleStep,
        link: &LinkEnd,
    ) -> Result<(SidePrograms, SidePrograms)> {
        let mut side = |action| -> Result<SidePrograms> {
            Ok(SidePrograms {
                fwd: self.load(&t.key.1, action, Some(&t.label))?,
                rev: self.load(&link.key.1, action, Some(&link.label))?,
            })
        };
        Ok((side("link")?, side("unlink")?))
    }

    /// The rule params a check on `own` sees: the tx-wide ones, under the
    /// linked entity's, under its own. None when nothing carried any.
    fn params(&self, own: &EntityKey, linked: Option<&EntityKey>) -> Option<Value> {
        let global = self
            .global_rule_params
            .as_object()
            .filter(|m| !m.is_empty());
        let maps = [
            global,
            linked.and_then(|k| self.rule_params.get(k)),
            self.rule_params.get(own),
        ];
        maps.into_iter()
            .flatten()
            .cloned()
            .reduce(|mut acc, m| {
                acc.extend(m);
                acc
            })
            .map(Value::Object)
    }

    /// Adds a check unless an equal one is listed; `bindings` is only built
    /// for a new one.
    #[allow(clippy::too_many_arguments)]
    fn push(
        &self,
        list: &mut CheckList,
        action: &'static str,
        key: &EntityKey,
        eid: Option<Uuid>,
        verdict: Verdict,
        linked: Option<&EntityKey>,
        rule_params: Option<Value>,
        bindings: impl FnOnce(&Self) -> Bindings,
    ) {
        if self.fail_fast && matches!(verdict, Verdict::Allowed) {
            return;
        }
        let rule = match (&verdict, linked) {
            (Verdict::Rule(p), Some(linked)) => Some((p.path.clone(), linked.clone())),
            _ => None,
        };
        let id = (
            action,
            key.clone(),
            rule,
            rule_params.as_ref().map(Value::to_string),
        );
        if !list.seen.insert(id) {
            return;
        }
        list.checks.push(Check {
            scope: "object",
            action,
            etype: key.1.clone(),
            eid,
            verdict,
            bindings: Bindings {
                rule_params,
                ..bindings(self)
            },
        });
    }

    /// Legacy `pre-checks` (permissioned_transaction.clj:281-476).
    fn pre_checks(&mut self, steps: &[(&'static str, CheckStep)]) -> Result<Vec<Check>> {
        let modified = modified_fields(steps);
        let mut list = CheckList::default();
        for (_, step) in steps {
            match step {
                CheckStep::AddAttr(_) => {}
                CheckStep::AttrChange(action) => list.checks.push(Check {
                    scope: "attr",
                    action,
                    etype: "attrs".to_string(),
                    eid: None,
                    verdict: Verdict::Denied,
                    bindings: Bindings::default(),
                }),
                CheckStep::Delete(key) => {
                    // runs for an entity that doesn't exist too, with no data
                    let verdict = self.verdict(&key.1, "delete")?;
                    let params = self.params(key, None);
                    self.push(
                        &mut list,
                        "delete",
                        key,
                        id_of(key),
                        verdict,
                        None,
                        params,
                        |c| Bindings {
                            data: object(c.entities.get(key)),
                            ..Bindings::default()
                        },
                    );
                }
                CheckStep::Triple(t) => self.pre_check_triple(&mut list, t, &modified)?,
            }
        }
        Ok(list.checks)
    }

    fn pre_check_triple(
        &mut self,
        list: &mut CheckList,
        t: &TripleStep,
        modified: &HashMap<EidRef, Vec<String>>,
    ) -> Result<()> {
        let key = &t.key;
        let exists = self.entities.contains_key(key);
        let update = |c: &Self| Bindings {
            data: object(c.entities.get(key)),
            new_data: Some(object(c.updated.get(key))),
            modified_fields: Some(modified.get(&key.0).cloned().unwrap_or_default()),
            ..Bindings::default()
        };
        let link = match &t.link {
            Some(link) => {
                let (on_link, on_unlink) = self.link_programs(t, link)?;
                match t.op {
                    TripleOp::Add => Some((link, "link", on_link)),
                    TripleOp::Retract => Some((link, "unlink", on_unlink)),
                    // not a link operation: checked as a plain write
                    TripleOp::Merge => None,
                }
            }
            None => None,
        };
        let Some((link, action, programs)) = link else {
            // a plain retract has no check at all
            if t.op != TripleOp::Retract && exists {
                let verdict = self.verdict(&key.1, "update")?;
                let params = self.params(key, None);
                self.push(
                    list,
                    "update",
                    key,
                    id_of(key),
                    verdict,
                    None,
                    params,
                    update,
                );
            }
            return Ok(());
        };
        let rev = &link.key;
        let rev_exists = self.entities.contains_key(rev);
        let params = self.params(key, Some(rev));
        let rev_params = self.params(rev, Some(key));
        // a rule on either side replaces the update + view fallback
        if programs.fwd.is_some() || programs.rev.is_some() {
            let actions = |linked_exists: bool| {
                (action == "link").then(|| link_actions(false, !linked_exists))
            };
            if let (true, Some(p)) = (exists, programs.fwd) {
                let verdict = Verdict::Rule(p);
                self.push(
                    list,
                    action,
                    key,
                    id_of(key),
                    verdict,
                    Some(rev),
                    params,
                    |c| Bindings {
                        data: object(c.entities.get(key)),
                        new_data: Some(object(c.updated.get(key))),
                        linked: Some(Linked::new(&rev.1, c.entities.get(rev))),
                        actions: actions(rev_exists),
                        ..Bindings::default()
                    },
                );
            }
            if let (true, Some(p)) = (rev_exists, programs.rev) {
                let verdict = Verdict::Rule(p);
                self.push(
                    list,
                    action,
                    rev,
                    id_of(rev),
                    verdict,
                    Some(key),
                    rev_params,
                    |c| {
                        // a link rule on the reverse side sees the entity as the
                        // tx leaves it, an unlink rule as it was
                        let linked = if action == "link" {
                            c.updated.get(key)
                        } else {
                            c.entities.get(key)
                        };
                        Bindings {
                            data: object(c.entities.get(rev)),
                            new_data: Some(object(c.updated.get(rev))),
                            linked: Some(Linked::new(&key.1, linked)),
                            actions: actions(exists),
                            ..Bindings::default()
                        }
                    },
                );
            }
            return Ok(());
        }
        if exists {
            let verdict = self.verdict(&key.1, "update")?;
            self.push(
                list,
                "update",
                key,
                id_of(key),
                verdict,
                None,
                params,
                update,
            );
        }
        if rev_exists {
            let verdict = self.verdict(&rev.1, "view")?;
            self.push(
                list,
                "view",
                rev,
                id_of(rev),
                verdict,
                None,
                rev_params,
                |c| Bindings {
                    data: object(c.entities.get(rev)),
                    new_data: Some(object(c.updated.get(rev))),
                    ..Bindings::default()
                },
            );
        }
        Ok(())
    }

    /// Checks the target of a link by a lookup that only matches because
    /// another step of the tx gives the target that value, naming it by id (a
    /// target written through the same lookup is an ordinary one). Legacy has
    /// no entry for the lookup in its entity maps and runs no check on the
    /// target at all, so such a link would get around its `view` and link
    /// rules; here it is checked like a link to the entity by id
    /// (docs/PARITY.md).
    fn post_check_found_target(
        &mut self,
        list: &mut CheckList,
        link: &LinkEnd,
        linked: &EntityKey,
        rev_link_rule: Option<Arc<Program>>,
        resolved: &HashMap<(Uuid, CanonicalValue), Uuid>,
    ) -> Result<()> {
        let EidRef::Lookup(attr_id, value) = &link.key.0 else {
            return Ok(());
        };
        let Some(eid) = resolved.get(&(*attr_id, value.clone())).copied() else {
            return Ok(());
        };
        let key = (EidRef::Id(eid), link.key.1.clone());
        let creates = !self.entities.contains_key(&key);
        let action = if rev_link_rule.is_some() {
            "link"
        } else {
            "view"
        };
        let verdict = match rev_link_rule {
            Some(p) => Verdict::Rule(p),
            None => self.verdict(&key.1, action)?,
        };
        // not one of legacy's checks: the sandbox lists it when it can deny
        if matches!(verdict, Verdict::Allowed) {
            return Ok(());
        }
        // `ruleParams(...)` on the target may name it either way
        let named = if self.rule_params.contains_key(&link.key) {
            &link.key
        } else {
            &key
        };
        let params = self.params(named, Some(linked));
        let linked_key = (action == "link").then_some(linked);
        self.push(
            list,
            action,
            &key,
            Some(eid),
            verdict,
            linked_key,
            params,
            |c| {
                let data = object(c.updated.get(&key));
                Bindings {
                    new_data: Some(data.clone()),
                    data,
                    linked: linked_key.map(|k| Linked::new(&k.1, c.updated.get(k))),
                    actions: linked_key.map(|k| link_actions(creates, !c.entities.contains_key(k))),
                    ..Bindings::default()
                }
            },
        );
        Ok(())
    }

    /// Legacy `post-create-checks` (permissioned_transaction.clj:478-602).
    /// `resolved` has the entities the write found or made for the lookups
    /// that matched nothing before it.
    fn post_checks(
        &mut self,
        steps: &[(&'static str, CheckStep)],
        resolved: &HashMap<(Uuid, CanonicalValue), Uuid>,
    ) -> Result<Vec<Check>> {
        let modified = modified_fields(steps);
        let mut list = CheckList::default();
        for (_, step) in steps {
            match step {
                CheckStep::AddAttr(attr) => {
                    let verdict = self.verdict("attrs", "create")?;
                    if self.fail_fast && matches!(verdict, Verdict::Allowed) {
                        continue;
                    }
                    list.checks.push(Check {
                        scope: "attr",
                        action: "create",
                        etype: "attrs".to_string(),
                        eid: None,
                        verdict,
                        bindings: Bindings {
                            data: attr.clone(),
                            ..Bindings::default()
                        },
                    });
                }
                CheckStep::Triple(t) if t.op != TripleOp::Retract => {
                    let found = self.post_check_triple(&mut list, t, &modified, resolved)?;
                    if let (Some(link), Some(rule)) = (&t.link, found) {
                        self.post_check_found_target(&mut list, link, &t.key, rule, resolved)?;
                    }
                }
                _ => {}
            }
        }
        Ok(list.checks)
    }

    /// Returns the reverse link rule (if any) when the step links to a target
    /// that was not stored and that no step writes under the same name.
    fn post_check_triple(
        &mut self,
        list: &mut CheckList,
        t: &TripleStep,
        modified: &HashMap<EidRef, Vec<String>>,
        resolved: &HashMap<(Uuid, CanonicalValue), Uuid>,
    ) -> Result<Option<Option<Arc<Program>>>> {
        let eid_of = |key: &EntityKey| match &key.0 {
            EidRef::Id(id) => Some(*id),
            EidRef::Lookup(a, v) => resolved.get(&(*a, v.clone())).copied(),
        };
        // the entity as the tx wrote it, under its real id
        let written = |c: &Self, key: &EntityKey| {
            let mut m = c.updated.get(key)?.clone();
            if let Some(id) = eid_of(key) {
                m.insert("id".to_string(), json!(id));
            }
            Some(m)
        };
        let key = &t.key;
        // whether the entity existed is decided before the write: a lookup
        // that matched nothing then is a create, also when the write reuses
        // an entity a concurrent transaction committed meanwhile
        let creates = !self.entities.contains_key(key);
        let create = |c: &Self| {
            let data = object(written(c, key).as_ref());
            Bindings {
                new_data: Some(data.clone()),
                data,
                modified_fields: Some(modified.get(&key.0).cloned().unwrap_or_default()),
                ..Bindings::default()
            }
        };
        let link = match &t.link {
            Some(link) => {
                let (on_link, _) = self.link_programs(t, link)?;
                (t.op == TripleOp::Add).then_some((link, on_link))
            }
            None => None,
        };
        let Some((link, programs)) = link else {
            if creates {
                let verdict = self.verdict(&key.1, "create")?;
                let params = self.params(key, None);
                self.push(
                    list,
                    "create",
                    key,
                    eid_of(key),
                    verdict,
                    None,
                    params,
                    create,
                );
            }
            return Ok(None);
        };
        let rev = &link.key;
        let rev_existed = self.entities.contains_key(rev);
        // a target no step writes stays missing: there is nothing to check
        let creates_rev = !rev_existed && self.updated.contains_key(rev);
        let found = (!rev_existed && !creates_rev).then(|| programs.rev.clone());
        let params = self.params(key, Some(rev));
        let rev_params = self.params(rev, Some(key));
        if programs.fwd.is_some() || programs.rev.is_some() {
            if let (true, Some(p)) = (creates, programs.fwd) {
                let verdict = Verdict::Rule(p);
                self.push(
                    list,
                    "link",
                    key,
                    eid_of(key),
                    verdict,
                    Some(rev),
                    params,
                    |c| {
                        let data = object(written(c, key).as_ref());
                        Bindings {
                            new_data: Some(data.clone()),
                            data,
                            linked: Some(Linked::new(&rev.1, written(c, rev).as_ref())),
                            actions: Some(link_actions(true, !rev_existed)),
                            ..Bindings::default()
                        }
                    },
                );
            }
            if let (true, Some(p)) = (creates_rev, programs.rev) {
                let verdict = Verdict::Rule(p);
                self.push(
                    list,
                    "link",
                    rev,
                    eid_of(rev),
                    verdict,
                    Some(key),
                    rev_params,
                    |c| {
                        let data = object(written(c, rev).as_ref());
                        Bindings {
                            new_data: Some(data.clone()),
                            data,
                            linked: Some(Linked::new(&key.1, written(c, key).as_ref())),
                            actions: Some(link_actions(true, creates)),
                            ..Bindings::default()
                        }
                    },
                );
            }
            return Ok(found);
        }
        if creates {
            let verdict = self.verdict(&key.1, "create")?;
            self.push(
                list,
                "create",
                key,
                eid_of(key),
                verdict,
                None,
                params,
                create,
            );
        }
        if creates_rev {
            let verdict = self.verdict(&rev.1, "view")?;
            self.push(
                list,
                "view",
                rev,
                eid_of(rev),
                verdict,
                None,
                rev_params,
                |c| {
                    let data = object(written(c, rev).as_ref());
                    Bindings {
                        new_data: Some(data.clone()),
                        data,
                        ..Bindings::default()
                    }
                },
            );
        }
        Ok(found)
    }
}

impl Linked {
    fn new(etype: &str, data: Option<&Map<String, Value>>) -> Self {
        Linked {
            etype: etype.to_string(),
            data: data.cloned().map(Value::Object),
        }
    }
}

fn object(m: Option<&Map<String, Value>>) -> Value {
    m.cloned().map_or(Value::Null, Value::Object)
}

fn id_of(key: &EntityKey) -> Option<Uuid> {
    match key.0 {
        EidRef::Id(id) => Some(id),
        EidRef::Lookup(..) => None,
    }
}

fn link_actions(creates_data: bool, creates_linked: bool) -> Value {
    let action = |creates| if creates { "create" } else { "update" };
    json!({"data": action(creates_data), "linkedData": action(creates_linked)})
}

/// The entity a bound map's `ref()` starts from; without an `id` it is `[]`.
fn ref_root(v: &Value) -> Option<Uuid> {
    Uuid::parse_str(v.get("id")?.as_str()?).ok()
}

/// `v` with every `ref()` still to be fetched. Entities that don't exist bind
/// an empty map.
fn with_pending_refs(root: &str, v: &Value) -> Value {
    let mut v = if v.is_null() { json!({}) } else { v.clone() };
    if ref_root(&v).is_some() {
        v["_refs"] = json!({REFS_PENDING_KEY: root});
    }
    v
}

/// A check on its way to a result, with the refs fetched for it so far.
struct Evaluation<'a> {
    check: &'a Check,
    program: &'a Program,
    data: Value,
    linked: Option<Value>,
}

/// Legacy `run-checks!` + `eval-programs!` (cel.clj:679-731). Every check is
/// evaluated before any verdict is looked at, so a rule that throws wins over
/// one that denies. The first round runs without any `ref()` value; the refs
/// that the unfinished checks reached are then fetched, and those checks run
/// again, until none is left. A ref path that names no attribute fails the
/// request when it is fetched, whatever the rest of its rule says. Checks are
/// listed in the order they finished, which also picks the denied check the
/// error names.
async fn run_checks(
    conn: &mut PgConnection,
    app_id: Uuid,
    attrs: &AttrMap,
    auth: &AuthCtx,
    checker: &Checker<'_>,
    checks: Vec<Check>,
) -> Result<Vec<Value>> {
    let rules = checker.rules;
    let no_params = json!({});
    let mut done: Vec<(&Check, Value)> = vec![];
    let mut todo: Vec<Evaluation> = vec![];
    for check in &checks {
        match &check.verdict {
            Verdict::Denied => done.push((check, Value::Bool(false))),
            Verdict::Allowed => done.push((check, Value::Bool(true))),
            Verdict::Rule(program) => todo.push(Evaluation {
                check,
                program,
                data: with_pending_refs("data", &check.bindings.data),
                linked: check
                    .bindings
                    .linked
                    .as_ref()
                    .and_then(|l| l.data.as_ref())
                    .map(|l| with_pending_refs("linkedData", l)),
            }),
        }
    }
    let mut auth_value = Value::Null;
    if !todo.is_empty() && auth.user_id.is_some() {
        auth_value = build_auth_value(conn, app_id, attrs, auth, &[]).await?;
        auth_value = with_pending_refs("auth", &auth_value);
    }
    while !todo.is_empty() {
        let mut unfinished: Vec<(Evaluation, Vec<Value>)> = vec![];
        for eval in todo {
            let b = &eval.check.bindings;
            let env = EvalEnv::new(app_id, rules, &auth.request)
                .with_modified_fields(b.modified_fields.clone().unwrap_or_default());
            let result = eval_program_result(
                eval.program,
                &eval.data,
                b.new_data.as_ref(),
                &auth_value,
                b.rule_params.as_ref().unwrap_or(&no_params),
                eval.linked.as_ref(),
                b.actions.as_ref(),
                &env,
            )
            .await;
            match result {
                Ok(v) => done.push((eval.check, v)),
                Err(e) if e.error_type == PENDING_REF => {
                    let refs = match e.hint {
                        Some(Value::Array(refs)) => refs,
                        _ => vec![],
                    };
                    unfinished.push((eval, refs));
                }
                Err(e) => return Err(e),
            }
        }
        todo = vec![];
        for (mut eval, refs) in unfinished {
            for r in &refs {
                let (Some(root), Some(path)) = (r[0].as_str(), r[1].as_str()) else {
                    continue;
                };
                let (map, etype, walk) = match root {
                    "auth" => (Some(&mut auth_value), "$users", path.strip_prefix("$user.")),
                    "linkedData" => (
                        eval.linked.as_mut(),
                        eval.check
                            .bindings
                            .linked
                            .as_ref()
                            .map_or("", |l| l.etype.as_str()),
                        Some(path),
                    ),
                    _ => (Some(&mut eval.data), eval.check.etype.as_str(), Some(path)),
                };
                let Some(map) = map else { continue };
                if map["_refs"].get(path).is_some() {
                    continue;
                }
                let value = match (ref_root(map), walk) {
                    (Some(eid), Some(walk)) => {
                        if let Some(e) = ref_path_error(attrs, etype, walk) {
                            return Err(e);
                        }
                        resolve_ref_path(conn, app_id, attrs, etype, eid, walk, None).await?
                    }
                    _ => json!([]),
                };
                map["_refs"][path] = value;
            }
            todo.push(eval);
        }
    }
    if checker.fail_fast {
        return match done.iter().find(|(_, v)| !is_permitted(v)) {
            Some((check, _)) => Err(denied(&check.etype, check.scope)),
            None => Ok(vec![]),
        };
    }
    Ok(done
        .into_iter()
        .map(|(check, result)| check_result(rules, check, result))
        .collect())
}

/// A check as the perms-check sandbox shows it (admin/routes.clj:361-374).
fn check_result(rules: &Rules, check: &Check, result: Value) -> Value {
    let program = match &check.verdict {
        Verdict::Rule(p) => {
            // the rule as written, a boolean included
            let path: Vec<&str> = p.path.iter().map(String::as_str).collect();
            let written = (!path.is_empty())
                .then(|| get_in(&rules.code, &path))
                .flatten();
            json!({
                "etype": check.etype,
                "action": check.action,
                "code": p.code(),
                "display-code": written.cloned().unwrap_or_else(|| json!(p.expr)),
            })
        }
        _ => json!({}),
    };
    let mut out = json!({
        "scope": check.scope,
        "etype": check.etype,
        "action": check.action,
        "check-pass?": is_permitted(&result),
        "check-result": result,
        "program": program,
    });
    if let Some(eid) = check.eid {
        out["eid"] = json!(eid);
    }
    if matches!(check.verdict, Verdict::Denied) {
        return out;
    }
    let b = &check.bindings;
    let mut bindings = json!({"data": b.data});
    if check.scope == "object" {
        bindings["rule-params"] = json!(b.rule_params);
    }
    if let Some(new) = &b.new_data {
        bindings["new-data"] = new.clone();
    }
    if let Some(l) = &b.linked {
        bindings["linked-data"] = json!(l.data);
        bindings["linked-etype"] = json!(l.etype);
    }
    if let Some(a) = &b.actions {
        bindings["actions"] = a.clone();
    }
    if let Some(fields) = &b.modified_fields {
        bindings["modified-fields"] = json!(fields);
    }
    out["bindings"] = bindings;
    out
}

/// Run tx-steps with permission checks. Must be called inside an open DB tx;
/// returns Err (aborting) when a check fails.
pub async fn permissioned_transact(
    conn: &mut PgConnection,
    app_id: Uuid,
    attrs: &mut AttrMap,
    steps: Vec<TxStep>,
    rules: &Rules,
    auth: &AuthCtx,
    global_rule_params: &Value,
) -> Result<TxReport> {
    let (report, _checks) = permissioned_transact_checked(
        conn,
        app_id,
        attrs,
        steps,
        rules,
        auth,
        global_rule_params,
        true,
    )
    .await?;
    Ok(report)
}

/// Like permissioned_transact but returns per-check results; with
/// `fail_fast` false, failing checks are recorded instead of aborting
/// (used by /admin/transact_perms_check dry runs). A rule that throws fails
/// the transaction either way.
#[allow(clippy::too_many_arguments)]
pub async fn permissioned_transact_checked(
    conn: &mut PgConnection,
    app_id: Uuid,
    attrs: &mut AttrMap,
    steps: Vec<TxStep>,
    rules: &Rules,
    auth: &AuthCtx,
    global_rule_params: &Value,
    fail_fast: bool,
) -> Result<(TxReport, Vec<Value>)> {
    let step_attrs = optimistic_attrs(attrs, &steps);
    // legacy coerce-value-uuids runs over every step before any pre-check
    // (permissioned_transaction.clj:684-687): a bad link value is a
    // validation-failed even when an attr-scope check would deny the tx
    for step in &steps {
        if let TxStep::AddTriple { attr_id, value, .. }
        | TxStep::DeepMergeTriple { attr_id, value, .. }
        | TxStep::RetractTriple { attr_id, value, .. } = step
        {
            tx::check_ref_value(&step_attrs, attr_id, value)?;
        }
    }
    let lookup_deletes: HashSet<usize> = steps
        .iter()
        .enumerate()
        .filter(|(_, s)| {
            matches!(
                s,
                TxStep::DeleteEntity {
                    eid: EidRef::Lookup(..),
                    ..
                }
            )
        })
        .map(|(i, _)| i)
        .collect();
    let steps = pre_resolve_lookups(conn, app_id, &step_attrs, steps).await?;
    // the system-catalog guards come before any check
    tx::validate_system_steps(&step_attrs, &steps, &TxOptions::default())?;

    let Plan {
        steps: mut check_steps,
        rule_params,
    } = plan_steps(conn, app_id, &step_attrs, &steps, &lookup_deletes).await?;
    let mut named: Vec<EntityKey> = vec![];
    for (_, step) in &check_steps {
        match step {
            CheckStep::Triple(t) => {
                named.push(t.key.clone());
                named.extend(t.link.as_ref().map(|l| l.key.clone()));
            }
            CheckStep::Delete(key) => named.push(key.clone()),
            _ => {}
        }
    }
    let entities = load_entities(conn, app_id, &step_attrs, &named).await?;
    let updated = apply_steps(&step_attrs, &entities, &check_steps);
    let mut checker = Checker {
        rules,
        global_rule_params,
        fail_fast,
        entities,
        updated,
        rule_params,
        programs: HashMap::new(),
    };

    let checks = checker.pre_checks(&check_steps)?;
    let mut results = run_checks(conn, app_id, &step_attrs, auth, &checker, checks).await?;

    // the steps run grouped by op, in the order the ops first appear
    // (reorder-tx-steps), and the post-checks follow that order
    let mut ops_order: Vec<&'static str> = vec![];
    for step in &steps {
        if !ops_order.contains(&step.group_key()) {
            ops_order.push(step.group_key());
        }
    }
    check_steps.sort_by_key(|(op, _)| ops_order.iter().position(|o| o == op));
    let report = tx::transact(conn, app_id, attrs, steps, &TxOptions::default()).await?;

    // a link target that a concurrent tx committed under its lookup after the
    // entities were loaded is an existing entity too
    let mut late: Vec<EntityKey> = vec![];
    for (_, step) in &check_steps {
        let CheckStep::Triple(TripleStep {
            link: Some(link), ..
        }) = step
        else {
            continue;
        };
        let EidRef::Lookup(attr_id, value) = &link.key.0 else {
            continue;
        };
        if let Some(eid) = report.resolved_lookups.get(&(*attr_id, value.clone())) {
            let key = (EidRef::Id(*eid), link.key.1.clone());
            if !checker.updated.contains_key(&link.key) && !checker.updated.contains_key(&key) {
                late.push(key);
            }
        }
    }
    if !late.is_empty() {
        let found = load_entities(conn, app_id, &step_attrs, &late).await?;
        checker.updated.extend(found.clone());
        checker.entities.extend(found);
    }
    let checks = checker.post_checks(&check_steps, &report.resolved_lookups)?;
    results.extend(run_checks(conn, app_id, &step_attrs, auth, &checker, checks).await?);
    Ok((report, results))
}
