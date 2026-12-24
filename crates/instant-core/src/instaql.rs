//! InstaQL query engine over the triples schema.
//! Port of LEGACY db/instaql.clj + db/datalog.clj observable behavior
//! Produces per-entity node trees; the ws layer flattens
//! them to join-rows, the admin layer builds object trees.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::Arc;

use serde_json::{json, Map, Value};
use sqlx::{PgConnection, Postgres, QueryBuilder, Row};
use uuid::Uuid;

use crate::attr::{Attr, AttrMap, CheckedDataType, ValueType};
use crate::error::{InstantError, Result};

// ---------------------------------------------------------------------------
// Query AST

#[derive(Debug, Clone)]
pub enum WhereCond {
    And(Vec<WhereCond>),
    Or(Vec<WhereCond>),
    Cond { path: Vec<String>, op: WhereOp },
}

#[derive(Debug, Clone)]
pub enum WhereOp {
    Eq(Value),
    In(Vec<Value>),
    /// $not / $ne — matches rows != v plus missing/null (expanded at build)
    Not(Value),
    IsNull(bool),
    Cmp(&'static str, Value), // $gt $gte $lt $lte
    Like(Value, bool), // pattern (validated at the leaf, where the attr is known), case-insensitive?
    EntityIdStartsWith(String),
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Dir {
    Asc,
    Desc,
}

#[derive(Debug, Clone)]
pub struct OrderSpec {
    pub key: String, // "serverCreatedAt" or attr label
    pub dir: Dir,
}

#[derive(Debug, Clone, Default)]
pub struct Opts {
    pub where_conds: Option<WhereCond>,
    pub order: Option<OrderSpec>,
    pub limit: Option<i64>,
    pub first: Option<i64>,
    pub last: Option<i64>,
    pub offset: Option<i64>,
    pub before: Option<Cursor>,
    pub after: Option<Cursor>,
    pub before_inclusive: bool,
    pub after_inclusive: bool,
    pub aggregate: bool,
    pub fields: Option<Vec<String>>,
}

impl Opts {
    pub fn is_paginated(&self) -> bool {
        self.limit.is_some()
            || self.first.is_some()
            || self.last.is_some()
            || self.offset.is_some()
            || self.before.is_some()
            || self.after.is_some()
            || self.order.is_some()
    }
    pub fn effective_limit(&self) -> Option<i64> {
        self.limit.or(self.first).or(self.last)
    }
}

#[derive(Debug, Clone)]
pub struct Cursor {
    pub e: Option<Uuid>,
    pub a: Uuid,
    pub v: Value,
    pub t: Option<i64>,
}

#[derive(Debug, Clone)]
pub struct Form {
    pub k: String,
    pub etype: String,
    pub opts: Opts,
    pub children: Vec<Form>,
    /// the form keys from the root down to this form: legacy's `(:in state)`
    /// prefix for validation-error hints
    pub path: Vec<String>,
    /// the whole query, legacy's `(:root state)`: the `input` of every
    /// query validation error
    pub root: Arc<Value>,
}

// ---------------------------------------------------------------------------
// Results

#[derive(Debug, Clone, PartialEq)]
pub struct TripleOut {
    pub e: Uuid,
    pub a: Uuid,
    pub v: Value,
    pub t: i64,
}

impl TripleOut {
    pub fn to_json(&self) -> Value {
        json!([self.e, self.a, self.v, self.t])
    }
}

#[derive(Debug, Clone)]
pub struct EntityNode {
    pub eid: Uuid,
    pub etype: String,
    /// cardinality-one triples of the entity (the "ea fetch")
    pub triples: Vec<TripleOut>,
    /// child form key -> per-child result
    pub children: Vec<ChildResult>,
}

#[derive(Debug, Clone)]
pub struct ChildResult {
    pub k: String,
    pub etype: String,
    /// link triples connecting this parent to the children (stored orientation)
    pub link_triples: Vec<TripleOut>,
    /// legacy's join rows of this child form under this parent: each link
    /// triple followed by one of the child's where-pattern rows (just the
    /// link triple when the child form has no where). Permissions drop
    /// whole rows (instaql.clj permissioned-node).
    pub rows: Vec<Vec<TripleOut>>,
    pub entities: Vec<EntityNode>,
}

#[derive(Debug, Clone)]
pub struct PageInfoOut {
    pub start_cursor: Option<Value>,
    pub end_cursor: Option<Value>,
    pub has_next_page: bool,
    pub has_previous_page: bool,
    /// every row's cursor triple, in display order: permissions re-derive
    /// the start and end cursors from the viewable ones (legacy
    /// page-info-rows, instaql.clj permissioned-node)
    pub rows: Vec<TripleOut>,
}

#[derive(Debug, Clone)]
pub struct FormOut {
    pub k: String,
    pub etype: String,
    /// join rows of the top-level where patterns (see [`where_rows`]); empty
    /// without a where, where legacy's rows are the entities' id triples
    pub where_rows: Vec<Vec<TripleOut>>,
    pub entities: Vec<EntityNode>,
    pub page_info: Option<PageInfoOut>,
    pub aggregate: Option<i64>,
}

#[derive(Debug, Clone)]
pub struct QueryResult {
    pub forms: Vec<FormOut>,
}

impl QueryResult {
    /// Flattened ws-protocol result: one node with all triples in one
    /// join-row, page-info/aggregate keyed by top-level form key.
    pub fn to_ws_result(&self) -> Value {
        let mut triples: Vec<Value> = vec![];
        let mut seen: HashSet<(Uuid, Uuid, String)> = HashSet::new();
        fn walk(
            node: &EntityNode,
            triples: &mut Vec<Value>,
            seen: &mut HashSet<(Uuid, Uuid, String)>,
        ) {
            for t in &node.triples {
                if seen.insert((t.e, t.a, t.v.to_string())) {
                    triples.push(t.to_json());
                }
            }
            for c in &node.children {
                for t in c.link_triples.iter().chain(c.rows.iter().flatten()) {
                    if seen.insert((t.e, t.a, t.v.to_string())) {
                        triples.push(t.to_json());
                    }
                }
                for e in &c.entities {
                    walk(e, triples, seen);
                }
            }
        }
        let mut page_info = Map::new();
        let mut aggregate = Map::new();
        for form in &self.forms {
            for t in form.where_rows.iter().flatten() {
                if seen.insert((t.e, t.a, t.v.to_string())) {
                    triples.push(t.to_json());
                }
            }
            for e in &form.entities {
                walk(e, &mut triples, &mut seen);
            }
            if let Some(pi) = &form.page_info {
                page_info.insert(
                    form.k.clone(),
                    json!({
                        "start-cursor": pi.start_cursor,
                        "end-cursor": pi.end_cursor,
                        "has-next-page?": pi.has_next_page,
                        "has-previous-page?": pi.has_previous_page,
                    }),
                );
            }
            if let Some(count) = form.aggregate {
                aggregate.insert(form.k.clone(), json!({"count": count}));
            }
        }
        let mut data = Map::new();
        data.insert("datalog-result".into(), json!({"join-rows": [triples]}));
        if !page_info.is_empty() {
            data.insert("page-info".into(), Value::Object(page_info));
        }
        if !aggregate.is_empty() {
            data.insert("aggregate".into(), Value::Object(aggregate));
        }
        json!([{"data": Value::Object(data), "child-nodes": []}])
    }
}

// ---------------------------------------------------------------------------
// Parsing

fn verr(message: impl Into<String>) -> InstantError {
    InstantError::validation_failed("query", message, json!([]))
}

/// Legacy `throw-validation-err! :query (:root state) [{expected in message}]`:
/// the whole query as the input and the path of the offending option.
fn qerr(
    root: &Value,
    expected_key: &str,
    expected: &str,
    path: Vec<Value>,
    message: String,
) -> InstantError {
    let mut err = Map::new();
    err.insert(expected_key.to_string(), json!(expected));
    err.insert("in".to_string(), Value::Array(path));
    err.insert("message".to_string(), json!(message));
    InstantError::validation_failed_input(
        "query",
        root.clone(),
        Value::Array(vec![Value::Object(err)]),
    )
}

fn in_path(prefix: &[String], rest: &[&str]) -> Vec<Value> {
    prefix
        .iter()
        .map(|s| json!(s))
        .chain(rest.iter().map(|s| json!(s)))
        .collect()
}

pub fn parse_query(q: &Value) -> Result<Vec<Form>> {
    let obj = q
        .as_object()
        .ok_or_else(|| verr("InstaQL queries must be objects."))?;
    let mut forms = vec![];
    let root = Arc::new(q.clone());
    for (k, v) in obj {
        if k == "$$ruleParams" {
            continue;
        }
        forms.push(parse_form(k, k, v, 0, &[], &root)?);
    }
    Ok(forms)
}

fn parse_form(
    k: &str,
    etype: &str,
    v: &Value,
    level: usize,
    parent_path: &[String],
    root: &Arc<Value>,
) -> Result<Form> {
    let obj = v
        .as_object()
        .ok_or_else(|| verr(format!("Expected an object for `{k}`.")))?;
    let mut path = parent_path.to_vec();
    path.push(k.to_string());
    let mut opts = Opts::default();
    let mut children = vec![];
    for (ck, cv) in obj {
        if ck == "$" {
            opts = parse_opts(cv, level, &path, root)?;
        } else {
            // etype is resolved later against attrs; store the key for now
            children.push(parse_form(ck, ck, cv, level + 1, &path, root)?);
        }
    }
    if opts.aggregate && !children.is_empty() {
        return Err(verr(
            "You can not combine aggregates with child queries at this time.",
        ));
    }
    Ok(Form {
        k: k.to_string(),
        etype: etype.to_string(),
        opts,
        children,
        path,
        root: root.clone(),
    })
}

fn parse_opts(v: &Value, level: usize, path: &[String], root: &Value) -> Result<Opts> {
    let obj = v
        .as_object()
        .ok_or_else(|| verr("`$` must be an object."))?;
    let mut opts = Opts::default();
    for (k, v) in obj {
        match k.as_str() {
            "where" => opts.where_conds = Some(parse_where(v, path, root)?),
            "order" => {
                let m = v.as_object().ok_or_else(|| verr("`order` must be an object."))?;
                if m.is_empty() {
                    // legacy `(case (count order-map) 0 nil ...)`
                    continue;
                }
                if m.len() != 1 {
                    return Err(verr("`order` must have exactly one key."));
                }
                let (key, dir) = m.iter().next().unwrap();
                let dir = match dir.as_str() {
                    Some("asc") => Dir::Asc,
                    Some("desc") => Dir::Desc,
                    _ => return Err(verr("order direction must be \"asc\" or \"desc\".")),
                };
                opts.order = Some(OrderSpec { key: key.clone(), dir });
            }
            "limit" => opts.limit = Some(pos_int(v, "limit")?),
            "first" => opts.first = Some(pos_int(v, "first")?),
            "last" => opts.last = Some(pos_int(v, "last")?),
            "offset" => {
                let n = v.as_i64().filter(|n| *n >= 0).ok_or_else(|| {
                    verr("`offset` must be a non-negative integer.")
                })?;
                opts.offset = Some(n);
            }
            "before" => opts.before = Some(parse_cursor(v)?),
            "after" => opts.after = Some(parse_cursor(v)?),
            // legacy `(when-some [x (:afterInclusive x)] (assert-boolean! ...))`
            // (instaql.clj:346-352, :463-470): null is absent, anything but a
            // boolean is `{expected boolean?}` with no message
            "beforeInclusive" | "afterInclusive" => {
                if v.is_null() {
                    continue;
                }
                let b = v.as_bool().ok_or_else(|| {
                    InstantError::validation_failed_input(
                        "query",
                        root.clone(),
                        json!([{"expected": "boolean?", "in": in_path(path, &["$", k.as_str()])}]),
                    )
                })?;
                if k == "beforeInclusive" {
                    opts.before_inclusive = b;
                } else {
                    opts.after_inclusive = b;
                }
            }
            "aggregate" => {
                if v.as_str() != Some("count") {
                    return Err(verr("only `count` aggregates are supported."));
                }
                opts.aggregate = true;
            }
            "fields" => {
                let arr = v.as_array().ok_or_else(|| verr("`fields` must be an array."))?;
                let mut fields = vec![];
                for f in arr {
                    fields.push(
                        f.as_str()
                            .ok_or_else(|| verr("`fields` must be strings."))?
                            .to_string(),
                    );
                }
                opts.fields = Some(fields);
            }
            other => {
                return Err(verr(format!(
                    "We only support `where`, `order`, `limit`, `offset`, `before`, and `after` clauses. Got `{other}`."
                )))
            }
        }
    }
    if [opts.limit, opts.first, opts.last]
        .iter()
        .filter(|x| x.is_some())
        .count()
        > 1
    {
        return Err(verr(
            "Only one of `limit`, `first`, or `last` can be provided.",
        ));
    }
    if level > 0 && (opts.offset.is_some() || opts.before.is_some() || opts.after.is_some()) {
        return Err(verr(
            "We currently only support `offset`, `before`, and `after` clauses on the top-level field.",
        ));
    }
    Ok(opts)
}

fn pos_int(v: &Value, name: &str) -> Result<i64> {
    v.as_i64()
        .filter(|n| *n > 0)
        .ok_or_else(|| verr(format!("`{name}` must be a positive integer.")))
}

fn parse_cursor(v: &Value) -> Result<Cursor> {
    let arr = v
        .as_array()
        .filter(|a| a.len() == 3 || a.len() == 4)
        .ok_or_else(|| verr("cursors must be [e, a, v, t] join rows."))?;
    let a = arr[1]
        .as_str()
        .and_then(|s| Uuid::parse_str(s).ok())
        .ok_or_else(|| verr("cursor attr must be a uuid."))?;
    let e = arr[0].as_str().and_then(|s| Uuid::parse_str(s).ok());
    let t = arr.get(3).and_then(|t| t.as_i64());
    Ok(Cursor {
        e,
        a,
        v: arr[2].clone(),
        t,
    })
}

fn parse_where(v: &Value, path_prefix: &[String], root: &Value) -> Result<WhereCond> {
    let path = path_prefix;
    let obj = v
        .as_object()
        .ok_or_else(|| verr("`where` must be an object."))?;
    let mut conds = vec![];
    for (k, val) in obj {
        match k.as_str() {
            "or" => {
                let arr = val
                    .as_array()
                    .ok_or_else(|| verr("`or` must be an array."))?;
                if arr.is_empty() {
                    // legacy coerce-where-cond (instaql.clj:258-268)
                    return Err(qerr(
                        root,
                        "expected",
                        "non-empty-list?",
                        in_path(path, &["$", "or"]),
                        "The list of `or` conditions can't be empty.".to_string(),
                    ));
                }
                conds.push(WhereCond::Or(
                    arr.iter()
                        .map(|c| parse_where(c, path, root))
                        .collect::<Result<Vec<_>>>()?,
                ));
            }
            "and" => {
                let arr = val
                    .as_array()
                    .ok_or_else(|| verr("`and` must be an array."))?;
                if arr.is_empty() {
                    return Err(qerr(
                        root,
                        "expected",
                        "non-empty-list?",
                        in_path(path, &["$", "and"]),
                        "The list of `and` conditions can't be empty.".to_string(),
                    ));
                }
                conds.push(WhereCond::And(
                    arr.iter()
                        .map(|c| parse_where(c, path, root))
                        .collect::<Result<Vec<_>>>()?,
                ));
            }
            path => {
                let segs: Vec<String> = path.split('.').map(|s| s.to_string()).collect();
                // legacy's spec failure: its hint carries legacy's internal
                // coerced form as the input; this one carries the query
                // (docs/PARITY.md)
                // `in` is the where path, then legacy's own tail into the
                // where value (`"$in", 1` for the second element of a `$in`)
                let spec_err = |expected: &str, tail: Vec<Value>| {
                    let mut at = in_path(path_prefix, &["$", "where", path]);
                    at.extend(tail);
                    InstantError::validation_failed_input(
                        "coerced-query",
                        root.clone(),
                        json!([{"expected": expected, "in": at}]),
                    )
                };
                let ops = parse_where_value(val, &spec_err)?;
                for op in ops {
                    conds.push(WhereCond::Cond {
                        path: segs.clone(),
                        op,
                    });
                }
            }
        }
    }
    Ok(if conds.len() == 1 {
        conds.pop().unwrap()
    } else {
        WhereCond::And(conds)
    })
}

/// Legacy's `::$in` spec is `(s/coll-of ... :into #{})` (instaql.clj:46-48),
/// so an `$in` list reaches validation as a Clojure `PersistentHashSet`.
/// Coercing it walks the set in hash-trie order, not request order, and
/// names the first invalid value in that order. Reproduce that order here:
/// dedupe like the set, then sort by the 5-bit chunks of Clojure's `hasheq`
/// from least-significant to most-significant (the order `BitmapIndexedNode`
/// and `ArrayNode` iterate; a full hash collision keeps insertion order, as
/// `HashCollisionNode` does).
fn legacy_in_order(vals: &[Value]) -> Vec<Value> {
    let mut seen = HashSet::with_capacity(vals.len());
    let mut deduped: Vec<Value> = Vec::with_capacity(vals.len());
    for v in vals {
        // Serializing is O(size) per value; comparing against every earlier
        // value would make the 70k-value $in probe quadratic.
        if seen.insert(v.to_string()) {
            deduped.push(v.clone());
        }
    }
    deduped.sort_by_cached_key(|v| clojure_hash_route(clojure_hasheq(v)));
    deduped
}

fn clojure_hash_route(hash: i32) -> [u8; 7] {
    let h = hash as u32;
    std::array::from_fn(|i| ((h >> (5 * i)) & 0x1f) as u8)
}

fn clojure_hasheq(v: &Value) -> i32 {
    match v {
        Value::Null => 0,
        // java.lang.Boolean.hashCode
        Value::Bool(true) => 1231,
        Value::Bool(false) => 1237,
        // Util.hasheq: Strings go through Murmur3.hashInt(String.hashCode)
        Value::String(s) => murmur3_hash_int(java_string_hash(s)),
        // Numbers.hasheq: Long -> Murmur3.hashLong, Double -> Double.hashCode,
        // a BigInteger past the long range (an integer token Jackson can't
        // read as a long, e.g. 100000000000000000000 or 2^63) ->
        // BigInteger.hashCode (core fuzz seeds 128236 / 128211: legacy names
        // such a number before a bad date string in a date `$in`)
        Value::Number(n) => {
            let text = n.to_string();
            if let Some(i) = n.as_i64() {
                murmur3_hash_long(i)
            } else if !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit() || b == b'-') {
                java_biginteger_hash(&text)
            } else if let Some(f) = n.as_f64() {
                let bits = f.to_bits();
                (bits ^ (bits >> 32)) as i32
            } else {
                0
            }
        }
        // Not valid $in values in legacy's spec; keep an order anyway.
        _ => murmur3_hash_ordered(v),
    }
}

/// `java.math.BigInteger.hashCode` of a decimal integer token: 31-fold over
/// the magnitude's big-endian 32-bit words, times the signum.
fn java_biginteger_hash(token: &str) -> i32 {
    let (negative, digits) = match token.strip_prefix('-') {
        Some(d) => (true, d),
        None => (false, token),
    };
    // magnitude in base 2^32, least significant word first
    let mut words: Vec<u32> = vec![];
    for d in digits.bytes() {
        let mut carry = u64::from(d - b'0');
        for w in words.iter_mut() {
            let x = u64::from(*w) * 10 + carry;
            *w = x as u32;
            carry = x >> 32;
        }
        if carry > 0 {
            words.push(carry as u32);
        }
    }
    let mut h: i32 = 0;
    for w in words.iter().rev() {
        h = h.wrapping_mul(31).wrapping_add(*w as i32);
    }
    if negative {
        h.wrapping_neg()
    } else {
        h
    }
}

fn java_string_hash(s: &str) -> i32 {
    let mut h: i32 = 0;
    for c in s.encode_utf16() {
        h = h.wrapping_mul(31).wrapping_add(c as i32);
    }
    h
}

fn murmur3_mix_k1(k1: i32) -> i32 {
    let k1 = k1.wrapping_mul(0xcc9e_2d51u32 as i32);
    k1.rotate_left(15).wrapping_mul(0x1b87_3593u32 as i32)
}

fn murmur3_mix_h1(h1: i32, k1: i32) -> i32 {
    let h1 = (h1 ^ k1).rotate_left(13);
    h1.wrapping_mul(5).wrapping_add(0xe654_6b64u32 as i32)
}

fn murmur3_fmix(mut h1: i32, length: i32) -> i32 {
    h1 ^= length;
    h1 ^= ((h1 as u32) >> 16) as i32;
    h1 = h1.wrapping_mul(0x85eb_ca6bu32 as i32);
    h1 ^= ((h1 as u32) >> 13) as i32;
    h1 = h1.wrapping_mul(0xc2b2_ae35u32 as i32);
    h1 ^ ((h1 as u32) >> 16) as i32
}

fn murmur3_hash_int(input: i32) -> i32 {
    if input == 0 {
        return 0;
    }
    let h1 = murmur3_mix_h1(0, murmur3_mix_k1(input));
    murmur3_fmix(h1, 4)
}

fn murmur3_hash_long(input: i64) -> i32 {
    if input == 0 {
        return 0;
    }
    let low = input as i32;
    let high = ((input as u64) >> 32) as i32;
    let mut h1 = murmur3_mix_h1(0, murmur3_mix_k1(low));
    h1 = murmur3_mix_h1(h1, murmur3_mix_k1(high));
    murmur3_fmix(h1, 8)
}

fn murmur3_hash_ordered(v: &Value) -> i32 {
    // Murmur3.hashOrdered over the JSON array; only a fallback for values
    // legacy's `$in` spec doesn't admit.
    let mut hash: i32 = 1;
    let mut n = 0;
    if let Value::Array(xs) = v {
        for x in xs {
            hash = hash.wrapping_mul(31).wrapping_add(clojure_hasheq(x));
            n += 1;
        }
    } else {
        hash = 31i32.wrapping_add(clojure_hasheq(v));
        n = 1;
    }
    let h1 = murmur3_mix_h1(0, murmur3_mix_k1(hash));
    murmur3_fmix(h1, n)
}

/// One where value, checked against legacy's `::where-v` spec
/// (instaql.clj:39-87) first: a bare value must be a string / number /
/// boolean, `$not` / `$ne` one too, a comparator or `$like` bound a string /
/// number / boolean, `$isNull` a boolean and `$in` a vector of those or
/// nulls. Anything else fails the coerced forms' spec (`spec_err`, legacy's
/// `Validation failed for coerced-query`) naming the problem legacy's
/// best-problem picks (see [`where_args_problem`]). An unknown operator
/// keeps this server's own message (docs/PARITY.md: unknown where operator).
fn parse_where_value(
    v: &Value,
    spec_err: &dyn Fn(&str, Vec<Value>) -> InstantError,
) -> Result<Vec<WhereOp>> {
    match v {
        Value::Object(m) => {
            if let Some((expected, tail)) = where_args_problem(m) {
                return Err(spec_err(expected, tail));
            }
            let mut ops = vec![];
            for (k, val) in m {
                let op = match k.as_str() {
                    "$in" | "in" => WhereOp::In(legacy_in_order(val.as_array().unwrap())),
                    "$isNull" => WhereOp::IsNull(val.as_bool().unwrap()),
                    "$not" | "$ne" => WhereOp::Not(val.clone()),
                    "$gt" => WhereOp::Cmp(">", val.clone()),
                    "$gte" => WhereOp::Cmp(">=", val.clone()),
                    "$lt" => WhereOp::Cmp("<", val.clone()),
                    "$lte" => WhereOp::Cmp("<=", val.clone()),
                    "$like" | "$ilike" => WhereOp::Like(val.clone(), k == "$ilike"),
                    other => return Err(verr(format!("Unsupported where operator `{other}`."))),
                };
                ops.push(op);
            }
            if ops.is_empty() {
                // `{}` passes legacy's `::where-args-map` spec (every key is
                // optional) and `(let [[func args-map-val] (first v-value)]
                // {func args-map-val})` (instaql.clj:672-675) turns it into
                // the value `{nil nil}`, compared like any value: a typed
                // attr refuses it as "the value `{\"\":null}` of type
                // `object`", an untyped one matches a stored `{"":null}`
                // (core fuzz seeds 128294 / 128282 / 128341 / 128445 /
                // 128507 / 128579)
                return Ok(vec![WhereOp::Eq(json!({ "": null }))]);
            }
            // legacy `(let [[func args-map-val] (first v-value)] ...)`
            // (instaql.clj:669-675): only the first operator of an args map
            // is applied; the rest are dropped
            ops.truncate(1);
            Ok(ops)
        }
        _ if where_scalar(v) => Ok(vec![WhereOp::Eq(v.clone())]),
        // the `:args-map` branch's `map?` is the longest problem path
        _ => Err(spec_err("map?", vec![])),
    }
}

/// legacy `where-value-valid?`: a string, number or boolean
fn where_scalar(x: &Value) -> bool {
    matches!(x, Value::String(_) | Value::Number(_) | Value::Bool(_))
}

/// The problem legacy reports for a where args map its `::where-args-map`
/// spec refuses, as (`expected`, `in` tail after the where path), or `None`
/// when the spec admits it. Legacy first renames `$ne` to `$not`
/// (`normalize-ne-to-not`, instaql.clj:241-248: a `$not` beside it takes the
/// `$ne` value). The spec is `(s/keys :opt-un [...])` over the known
/// operators, so every operator's own spec runs and each failure is a
/// problem (an unknown key fails only the later `where-value-valid-keys?`,
/// which `s/and` doesn't reach when a key's spec failed):
///
/// - `$in` / `in`: `(s/coll-of in-value-valid? :kind vector?)`, a
///   `vector?` problem at the key for a non-array, else an `in-value-valid?`
///   problem at `[key index]` for every element that is not a string,
///   number, boolean or null (the unresolved predicate symbol `every`
///   quotes, so no namespace);
/// - `$isNull`: `boolean?`; `$not`: `instant.db.instaql/where-value-valid?`;
/// - a comparator or `$like` bound: `::comparator`, an `s/or` whose three
///   branch problems each add the branch to the spec path; the last,
///   `boolean?`, is kept.
///
/// best-problem (exception.clj:543-552) sorts by `[(count path) (count in)
/// (last in)]` and keeps the last: a comparator's problem (one more spec
/// path segment) beats every other, then an element problem (one more `in`
/// segment) beats a key's, the highest index wins among elements and the
/// greatest key (keyword order) among keys, a tie going to the later.
fn where_args_problem(m: &Map<String, Value>) -> Option<(&'static str, Vec<Value>)> {
    // (spec path depth beyond the key, expected, `in` tail)
    let mut problems: Vec<(u8, &'static str, Vec<Value>)> = vec![];
    let has_ne = m.contains_key("$ne");
    for (k, val) in m {
        let key = match k.as_str() {
            "$not" if has_ne => continue,
            "$ne" => "$not",
            k => k,
        };
        match key {
            "$in" | "in" => match val {
                Value::Array(a) => problems.extend(
                    a.iter()
                        .enumerate()
                        .filter(|(_, x)| !(x.is_null() || where_scalar(x)))
                        .map(|(i, _)| (0, "in-value-valid?", vec![json!(key), json!(i)])),
                ),
                _ => problems.push((0, "vector?", vec![json!(key)])),
            },
            "$isNull" if !val.is_boolean() => problems.push((0, "boolean?", vec![json!(key)])),
            "$not" if !where_scalar(val) => {
                problems.push((0, "instant.db.instaql/where-value-valid?", vec![json!(key)]))
            }
            "$gt" | "$gte" | "$lt" | "$lte" | "$like" | "$ilike" if !where_scalar(val) => {
                problems.push((1, "boolean?", vec![json!(key)]))
            }
            _ => {}
        }
    }
    // `max_by` keeps the last of equal maxima, like `(last (sort-by ...))`
    problems
        .into_iter()
        .max_by(|(pa, _, a), (pb, _, b)| {
            pa.cmp(pb)
                .then_with(|| a.len().cmp(&b.len()))
                .then_with(|| match (a.last(), b.last()) {
                    (Some(Value::Number(x)), Some(Value::Number(y))) => x.as_u64().cmp(&y.as_u64()),
                    // keyword names: String.compareTo, UTF-16 code units
                    (Some(Value::String(x)), Some(Value::String(y))) => {
                        x.encode_utf16().cmp(y.encode_utf16())
                    }
                    _ => std::cmp::Ordering::Equal,
                })
        })
        .map(|(_, expected, tail)| (expected, tail))
}

// ---------------------------------------------------------------------------
// SQL building

struct SqlCtx<'a> {
    app_id: Uuid,
    attrs: &'a AttrMap,
    /// the form's whole query + key path, for validation-error hints
    root: &'a Value,
    path: &'a [String],
    /// the where path currently being compiled (set by push_leaf; a Mutex
    /// only so the ctx stays Sync inside the query futures)
    cur_where: std::sync::Mutex<Vec<String>>,
    /// compiling for entities known to have no `id` triple (see
    /// [`idless_matches`]): the leaves legacy anchors on the entity's own id
    /// triple can't match
    idless_top: bool,
}

impl SqlCtx<'_> {
    /// legacy attr_pat.clj assert-checked-attr-data-type! & co: `:query`
    /// validation error with the root query as input and
    /// `[form.. "$" "where" <path>]` as `in`
    fn where_err(&self, expected: &str, message: String) -> InstantError {
        self.where_err_at(expected, message, None)
    }

    /// Like [`SqlCtx::where_err`], with the legacy operator segment
    /// (`$gt`, `$like`, ...) appended: `coerced-type-comparison-value!` /
    /// `assert-like-is-string!` run after the where state adds the operator,
    /// while the equality path does not (attr_pat.clj:349-363).
    fn where_err_at(&self, expected: &str, message: String, tail: Option<&str>) -> InstantError {
        let joined = self.cur_where.lock().unwrap().join(".");
        let mut rest = vec!["$", "where", joined.as_str()];
        if let Some(t) = tail {
            rest.push(t);
        }
        qerr(
            self.root,
            "expected?",
            expected,
            in_path(self.path, &rest),
            message,
        )
    }

    fn link_uuid_error(&self, attr: &Attr, got: Value) -> InstantError {
        let joined = self.cur_where.lock().unwrap().join(".");
        qerr(
            self.root,
            "expected",
            "uuid?",
            in_path(self.path, &["$", "where", joined.as_str()]),
            format!(
                "Expected {} to be a uuid, got {}",
                attr.label,
                serde_json::to_string(&got).unwrap_or_default()
            ),
        )
    }
}

#[derive(Debug)]
struct MissingAttr;

enum PathStep<'a> {
    Forward(&'a Attr),
    Reverse(&'a Attr),
}

/// Resolve one path segment on an etype: forward attr, or reverse link.
fn resolve_seg<'a>(
    attrs: &'a AttrMap,
    etype: &str,
    seg: &str,
) -> std::result::Result<PathStep<'a>, MissingAttr> {
    if seg == "$entityIdStartsWith" {
        // handled by the caller; treat as forward id attr
        return attrs
            .id_attr_of(etype)
            .map(PathStep::Forward)
            .ok_or(MissingAttr);
    }
    if let Some(a) = attrs.by_fwd_name(etype, seg) {
        return Ok(PathStep::Forward(a));
    }
    if let Some(a) = attrs.by_rev_name(etype, seg) {
        return Ok(PathStep::Reverse(a));
    }
    Err(MissingAttr)
}

fn next_etype(step: &PathStep) -> String {
    match step {
        PathStep::Forward(a) => a.reverse_etype.clone().unwrap_or_default(),
        PathStep::Reverse(a) => a.etype.clone(),
    }
}

fn extract_fn(t: CheckedDataType) -> &'static str {
    match t {
        CheckedDataType::String => "triples_extract_string_value",
        CheckedDataType::Number => "triples_extract_number_value",
        CheckedDataType::Boolean => "triples_extract_boolean_value",
        CheckedDataType::Date => "triples_extract_date_value",
    }
}

/// Legacy `page-info-of-form` order checks (instaql.clj:951-969): every
/// reason a non-`serverCreatedAt` order attr cannot be used, in legacy's
/// order. Shared with the sync-table start/resync validation, which legacy
/// runs through `instaql-query->patterns` before `create-sync-process`.
pub fn order_attr_errors(etype: &str, order_key: &str, attr: &Attr) -> Vec<String> {
    let name = format!("{etype}.{order_key}");
    let mut errors = vec![];
    if attr.checking_data_type {
        errors.push(format!(
            "The `{name}` attribute is still in the process of validating its type. It must finish before ordering by the attribute."
        ));
    }
    if attr.indexing {
        errors.push(format!(
            "The `{name}` attribute is still in the process of indexing. It must finish before ordering by the attribute."
        ));
    }
    if !attr.is_indexed {
        errors.push(format!(
            "The `{name}` attribute is not indexed. Only indexed and typed attributes can be used to order by."
        ));
    }
    if attr.checked_data_type.is_none() {
        errors.push(format!(
            "The `{name}` attribute is not typed. Only typed and indexed attributes can be used to order by."
        ));
    }
    if attr.cardinality != crate::attr::Cardinality::One {
        errors.push(format!(
            "The `{name}` attribute has cardinality `many`. Only attributes with cardinality `one` can be used to order by."
        ));
    }
    errors
}

/// Coerce a query value for a typed comparison; returns the SQL-bindable text
/// and validates types roughly like attr_pat.clj.
/// Legacy `json-type-of-clj`.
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

/// Legacy `throw-invalid-data-value!` / `throw-invalid-date-string!` /
/// `throw-invalid-timestamp!` (attr_pat.clj:228-262): the value's type must
/// match the attr's checked type. `op` distinguishes the equality path
/// (`coerce-value-data-value!`, which refuses the relative date keywords)
/// from the comparison path (`coerced-type-comparison-value!`, which parses
/// them); `tail` is the operator segment legacy appends to the hint's `in`
/// only on the comparison / like path.
fn coerce_typed(
    ctx: &SqlCtx<'_>,
    attr: &Attr,
    t: CheckedDataType,
    v: &Value,
    op: &str,
    tail: Option<&str>,
) -> Result<Value> {
    let bad = || {
        ctx.where_err_at(
            &format!("{}?", t.as_str()),
            format!(
                "The data type of `{}.{}` is `{}`, but the query got the value `{}` of type `{}`.",
                attr.etype,
                attr.label,
                t.as_str(),
                crate::client_json::legacy_json_text(v),
                json_type_name(v)
            ),
            tail,
        )
    };
    let bad_date = || {
        ctx.where_err_at(
            "date-string?",
            format!(
                "The data type of `{}.{}` is `date`, but the query got value `{}` of type `{}`.",
                attr.etype,
                attr.label,
                crate::client_json::legacy_json_text(v),
                json_type_name(v)
            ),
            tail,
        )
    };
    let bad_date_value = || {
        ctx.where_err_at(
            "date?",
            format!(
                "The data type of `{}.{}` is `date`, but the query got the value `{}` of type `{}`.",
                attr.etype,
                attr.label,
                crate::client_json::legacy_json_text(v),
                json_type_name(v)
            ),
            tail,
        )
    };
    match t {
        CheckedDataType::Number => {
            if !v.is_number() {
                return Err(bad());
            }
            Ok(v.clone())
        }
        CheckedDataType::Boolean => {
            if !v.is_boolean() {
                return Err(bad());
            }
            Ok(v.clone())
        }
        CheckedDataType::String => {
            if !v.is_string() {
                return Err(bad());
            }
            // legacy binds a comparison bound as jsonb, which cannot hold
            // `\u0000` (its untranslatable-character 400); bound as text
            // here, Postgres would refuse it with another error
            if tail.is_some_and(|op| matches!(op, "$gt" | "$gte" | "$lt" | "$lte"))
                && v.as_str().is_some_and(|s| s.contains('\0'))
            {
                return Err(InstantError::null_bytes(None, None));
            }
            Ok(v.clone())
        }
        CheckedDataType::Date => match v {
            // `(Instant/ofEpochMilli x)`: Clojure casts the number to a long
            // first (a double truncated, one past the long range refused)
            Value::Number(n) if epoch_millis(n).is_none() => Err(ctx.where_err_at(
                "timestamp?",
                format!(
                    "The data type of `{}.{}` is `date`, but the query got value `{}` of type `number`.",
                    attr.etype,
                    attr.label,
                    crate::client_json::legacy_json_text(v),
                ),
                tail,
            )),
            Value::Number(_) => Ok(v.clone()),
            Value::String(s) => {
                // equality refuses the relative keywords legacy can parse but
                // the client can't agree on (attr_pat.clj:286-293); comparison
                // parses them (verified live: `{$gt: "now"}` is a valid
                // query). Anything `parse-date-value` rejects is a 400 either
                // way, also strings Postgres would have read (`2024-13-45`
                // is a datetime overflow there, a 500).
                let keyword = matches!(s.as_str(), "now" | "today" | "tomorrow" | "yesterday");
                if keyword && matches!(op, "$eq" | "$not") {
                    return Err(bad_date());
                }
                if !keyword && date_sql_text(s).is_none() {
                    return Err(bad_date());
                }
                Ok(v.clone())
            }
            // equality-path non-string/non-number values are
            // throw-invalid-data-value! (`date?`, "the value"); the
            // comparison path crashes legacy for them (the documented
            // date-comparison-with-boolean exception), so the 400 message
            // here is only the fuzz exception's rust side.
            _ if tail.is_none() => Err(bad_date_value()),
            _ => Err(bad_date()),
        },
    }
}

/// Legacy `parse-date-value` (triple.clj:1630-1642) for a where / cursor
/// value of a `date` attr: the string as the instant legacy binds, in a form
/// Postgres reads back exactly (RFC 3339, UTC), so the instant doesn't
/// depend on Postgres' own, different date grammar or the session time
/// zone. Its special strings (`special-str->instant`) stay Postgres' own,
/// which reads them alike (`now` is the statement's clock instead of the
/// JVM's). `None` when legacy can't parse the string.
fn date_sql_text(s: &str) -> Option<String> {
    if let Some(t) = crate::legacy_dates::parse_legacy_date(s) {
        return Some(t.sql_text());
    }
    matches!(
        s,
        "epoch" | "infinity" | "-infinity" | "now" | "today" | "tomorrow" | "yesterday"
    )
    .then(|| s.to_string())
}

/// A where number as the double Postgres compares (`float8`): one past the
/// double range is an infinity of its sign (serde_json's `as_f64` has no
/// value for it under `arbitrary_precision`).
fn number_f64(v: &Value) -> f64 {
    match v {
        Value::Number(n) => n
            .as_f64()
            .or_else(|| n.to_string().parse::<f64>().ok())
            .unwrap_or(0.0),
        _ => 0.0,
    }
}

/// A where value's epoch milliseconds as legacy reads it: Clojure's long
/// cast for `Instant/ofEpochMilli` (`RT.longCast`), which truncates a double
/// toward zero and refuses a number outside the long range. The double 2^63
/// is not outside: `longCast` compares with `Long/MAX_VALUE` widened to a
/// double, which is 2^63 itself, and Java's cast saturates (`as i64` too).
fn epoch_millis(n: &serde_json::Number) -> Option<i64> {
    if let Some(i) = n.as_i64() {
        return Some(i);
    }
    let text = n.to_string();
    if !text.contains(['.', 'e', 'E']) {
        return None; // a BigInteger past the long range
    }
    let f: f64 = text.parse().ok()?;
    // `(long d)` throws for d outside [Long/MIN_VALUE, Long/MAX_VALUE]
    (-9.223_372_036_854_776e18..=9.223_372_036_854_776e18)
        .contains(&f)
        .then(|| f.trunc() as i64)
}

/// The instant `ms` milliseconds after the epoch as timestamptz input text
/// (exact at any magnitude, unlike `to_timestamp(double)`). Postgres refuses
/// an instant past its range with `datetime-field-overflow`, as it does
/// legacy's.
fn epoch_millis_sql_text(ms: i64) -> String {
    crate::legacy_dates::LegacyInstant {
        secs: ms.div_euclid(1000),
        nanos: (ms.rem_euclid(1000) * 1_000_000) as u32,
    }
    .sql_text()
}

/// Push SQL for a date/number/boolean/string extract-value expression of `v`.
fn push_typed_value(qb: &mut QueryBuilder<Postgres>, t: CheckedDataType, v: &Value) {
    match t {
        CheckedDataType::Number => {
            qb.push_bind(number_f64(v));
        }
        CheckedDataType::Boolean => {
            qb.push_bind(v.as_bool().unwrap_or(false));
        }
        CheckedDataType::String => {
            qb.push_bind(v.as_str().unwrap_or("").to_string());
        }
        CheckedDataType::Date => match v {
            Value::Number(n) => {
                qb.push("(");
                qb.push_bind(epoch_millis_sql_text(epoch_millis(n).unwrap_or(0)));
                qb.push(")::timestamptz");
            }
            _ => {
                let s = v.as_str().unwrap_or("");
                qb.push("(");
                qb.push_bind(date_sql_text(s).unwrap_or_else(|| s.to_string()));
                qb.push(")::timestamptz");
            }
        },
    }
}

/// `(<extract>(alias.value) = ANY(<array>) AND alias.checked_data_type = t)`
/// for a set of non-null typed values; `push_typed_value`'s per-value
/// conversions, applied element-wise.
fn push_typed_any(
    qb: &mut QueryBuilder<Postgres>,
    t: CheckedDataType,
    alias: &str,
    vals: &[&Value],
) {
    let lhs = format!("{}({}.value)", extract_fn(t), alias);
    qb.push("(");
    match t {
        CheckedDataType::Number => {
            qb.push(format!("{lhs} = ANY("));
            qb.push_bind(vals.iter().map(|v| number_f64(v)).collect::<Vec<f64>>());
            qb.push("::float8[])");
        }
        CheckedDataType::Boolean => {
            qb.push(format!("{lhs} = ANY("));
            qb.push_bind(
                vals.iter()
                    .map(|v| v.as_bool().unwrap_or(false))
                    .collect::<Vec<bool>>(),
            );
            qb.push("::boolean[])");
        }
        CheckedDataType::String => {
            qb.push(format!("{lhs} = ANY("));
            qb.push_bind(
                vals.iter()
                    .map(|v| v.as_str().unwrap_or("").to_string())
                    .collect::<Vec<_>>(),
            );
            qb.push("::text[])");
        }
        CheckedDataType::Date => {
            // numbers and strings alike as exact timestamptz text
            let texts: Vec<String> = vals
                .iter()
                .map(|v| match v {
                    Value::Number(n) => epoch_millis_sql_text(epoch_millis(n).unwrap_or(0)),
                    _ => {
                        let s = v.as_str().unwrap_or("");
                        date_sql_text(s).unwrap_or_else(|| s.to_string())
                    }
                })
                .collect();
            qb.push(format!("{lhs} = ANY("));
            qb.push_bind(texts);
            qb.push("::text[]::timestamptz[])");
        }
    }
    qb.push(format!(
        " AND {}.checked_data_type = '{}'::checked_data_type)",
        alias,
        t.as_str()
    ));
}

/// How a where pattern's triple (`alias`) is tied to the SQL row it filters.
#[derive(Clone, Copy)]
enum Tie<'s> {
    /// Some triple matching the pattern has `col` equal to the entity
    /// expression `ent`: emitted by [`open_member`] as a membership test.
    Member { ent: &'s str, col: &'s str },
    /// The pattern is the row `alias` itself (chain_rows already selects the
    /// candidate triples as `alias`): its conditions apply to that row.
    Row,
}

/// Open "some triple `alias` of `attr_id` with `col = ent` satisfies the
/// pattern" (negated: no such triple). The caller pushes the pattern's own
/// conditions on `alias` (each preceded by nothing: this ends with `AND `)
/// and then calls [`close_tie`].
///
/// The pattern used to be a correlated `EXISTS (SELECT 1 FROM triples alias
/// WHERE ... AND col = ent AND ...)`. Postgres pulls such a sublink up into a
/// semi/anti join and picks the join method from row estimates; with sqlx's
/// cached statements a generic plan estimates ~1 row for every
/// `(app_id, attr_id)` scan and picks a nested loop whose inner side rescans
/// the attr's triples for each outer row, N×M work (issue #146). The
/// membership test below cannot be pulled up (the `IS TRUE` wraps the
/// sublink) and does not reference the outer query, so it is an
/// uncorrelated SubPlan: its set is computed once per execution and probed
/// through a hash table. Postgres hashes an uncorrelated `IN` whenever the
/// set's *estimated* size fits in hash_mem; `unnest(ARRAY(...))` pins that
/// estimate to a constant (10 rows) so the hashed form is chosen whatever
/// the statistics say. No join is left for a misestimate to turn quadratic.
///
/// The two forms agree on every row, NOT included: when `ent` is NULL the
/// `EXISTS` is false (`col = NULL` never holds) and `NULL IN (...)` is NULL
/// or false, which `IS TRUE` makes false; otherwise both are true exactly
/// when a triple satisfying the conditions has `col = ent` (`IN` is NULL
/// rather than false when the set holds a NULL `col`, false again after
/// `IS TRUE`). The pattern's conditions never reference the outer query
/// (nested patterns are membership tests of their own), so moving them
/// into an uncorrelated set changes nothing else.
fn open_member(
    qb: &mut QueryBuilder<Postgres>,
    negate: bool,
    tie: Tie,
    alias: &str,
    app_id: Uuid,
    attr_id: Uuid,
) {
    if negate {
        qb.push("NOT ");
    }
    match tie {
        Tie::Member { ent, col } => {
            qb.push(format!(
                "((({ent}) IN (SELECT unnest(ARRAY(SELECT {col} FROM triples {alias} WHERE "
            ));
        }
        Tie::Row => {
            qb.push("(");
        }
    }
    qb.push(format!("{alias}.app_id = "));
    qb.push_bind(app_id);
    qb.push(format!(" AND {alias}.attr_id = "));
    qb.push_bind(attr_id);
    qb.push(" AND ");
}

/// Close what [`open_member`] opened.
fn close_tie(qb: &mut QueryBuilder<Postgres>, tie: Tie) {
    match tie {
        Tie::Member { .. } => qb.push(")))) IS TRUE)"),
        Tie::Row => qb.push(")"),
    };
}

impl<'a> SqlCtx<'a> {
    /// Push SQL boolean expression testing `cond` for the entity id expression
    /// `ent` (SQL text) of type `etype`.
    fn push_cond(
        &self,
        qb: &mut QueryBuilder<Postgres>,
        etype: &str,
        ent: &str,
        cond: &WhereCond,
        depth: usize,
    ) -> std::result::Result<Result<()>, MissingAttr> {
        match cond {
            WhereCond::And(cs) => {
                qb.push("(");
                for (i, c) in cs.iter().enumerate() {
                    if i > 0 {
                        qb.push(" AND ");
                    }
                    match self.push_cond(qb, etype, ent, c, depth) {
                        Ok(Ok(())) => {}
                        other => return other,
                    }
                }
                if cs.is_empty() {
                    qb.push("TRUE");
                }
                qb.push(")");
                Ok(Ok(()))
            }
            WhereCond::Or(cs) => {
                qb.push("(");
                for (i, c) in cs.iter().enumerate() {
                    if i > 0 {
                        qb.push(" OR ");
                    }
                    // legacy combine-or-where-conds (instaql.clj:204-230):
                    // inside an `or`, `{$isNull: true}` on an indexed attr
                    // folds into `{in [nil]}`, i.e. matches the entity's
                    // null triple rather than "no non-null triple"
                    let folded;
                    let c = match c {
                        WhereCond::Cond {
                            path,
                            op: WhereOp::IsNull(true),
                        } if self.final_attr_indexed(etype, path) => {
                            folded = WhereCond::Cond {
                                path: path.clone(),
                                op: WhereOp::In(vec![Value::Null]),
                            };
                            &folded
                        }
                        other => other,
                    };
                    match self.push_cond(qb, etype, ent, c, depth) {
                        Ok(Ok(())) => {}
                        other => return other,
                    }
                }
                if cs.is_empty() {
                    qb.push("FALSE");
                }
                qb.push(")");
                Ok(Ok(()))
            }
            WhereCond::Cond { path, op } => self.push_leaf(qb, etype, ent, path, op, depth),
        }
    }

    /// Expand $not / multi-segment $isNull like the legacy coercion, then emit.
    fn push_leaf(
        &self,
        qb: &mut QueryBuilder<Postgres>,
        etype: &str,
        ent: &str,
        path: &[String],
        op: &WhereOp,
        depth: usize,
    ) -> std::result::Result<Result<()>, MissingAttr> {
        *self.cur_where.lock().unwrap() = path.to_vec();
        // $entityIdStartsWith special label
        if path.len() == 1 && path[0] == "$entityIdStartsWith" {
            if self.idless_top && depth == 0 {
                // legacy's pattern is on the entity's id triple
                qb.push("FALSE");
                return Ok(Ok(()));
            }
            if let WhereOp::Eq(Value::String(prefix)) = op {
                let clean: String = prefix
                    .chars()
                    .filter(|c| c.is_ascii_hexdigit() || *c == '-')
                    .collect();
                let lo = pad_uuid(&clean, '0');
                let hi = pad_uuid(&clean, 'f');
                match (lo, hi) {
                    (Some(lo), Some(hi)) => {
                        qb.push("(");
                        qb.push(ent);
                        qb.push(" BETWEEN ");
                        qb.push_bind(lo);
                        qb.push(" AND ");
                        qb.push_bind(hi);
                        qb.push(")");
                        return Ok(Ok(()));
                    }
                    _ => return Ok(Err(verr("Invalid $entityIdStartsWith prefix."))),
                }
            }
            return Ok(Err(verr("$entityIdStartsWith expects a string.")));
        }

        match op {
            WhereOp::Not(v) => {
                // {or [[path {not-raw v}] [p1 isNull] [p1.p2 isNull] ... ]}
                qb.push("(");
                match self.push_path(qb, etype, ent, path, &LeafEmit::NotRaw(v.clone()), depth) {
                    Ok(Ok(())) => {}
                    other => return other,
                }
                // isNull prefixes: every proper prefix; the full path too unless
                // its final attr is indexed.
                let mut prefixes: Vec<Vec<String>> = vec![];
                for i in 1..path.len() {
                    prefixes.push(path[..i].to_vec());
                }
                let full_indexed = self.final_attr_indexed(etype, path);
                if !full_indexed {
                    prefixes.push(path.to_vec());
                }
                for p in prefixes {
                    qb.push(" OR ");
                    match self.push_path(qb, etype, ent, &p, &LeafEmit::IsNull(true), depth) {
                        Ok(Ok(())) => {}
                        other => return other,
                    }
                }
                qb.push(")");
                Ok(Ok(()))
            }
            WhereOp::IsNull(true) if path.len() > 1 => {
                qb.push("(");
                for i in 1..=path.len() {
                    if i > 1 {
                        qb.push(" OR ");
                    }
                    match self.push_path(qb, etype, ent, &path[..i], &LeafEmit::IsNull(true), depth)
                    {
                        Ok(Ok(())) => {}
                        other => return other,
                    }
                }
                qb.push(")");
                Ok(Ok(()))
            }
            WhereOp::IsNull(b) => {
                self.push_path(qb, etype, ent, path, &LeafEmit::IsNull(*b), depth)
            }
            WhereOp::Eq(v) => {
                self.push_path(qb, etype, ent, path, &LeafEmit::Eq(vec![v.clone()]), depth)
            }
            WhereOp::In(vs) => {
                self.push_path(qb, etype, ent, path, &LeafEmit::Eq(vs.clone()), depth)
            }
            WhereOp::Cmp(op, v) => {
                self.push_path(qb, etype, ent, path, &LeafEmit::Cmp(op, v.clone()), depth)
            }
            WhereOp::Like(p, ci) => {
                self.push_path(qb, etype, ent, path, &LeafEmit::Like(p.clone(), *ci), depth)
            }
            WhereOp::EntityIdStartsWith(_) => Ok(Err(verr("unexpected"))),
        }
    }

    /// The attrs through which an entity without an `id` triple can match
    /// `cond`, as (attr id, reverse?): a leaf matches through its first path
    /// segment's triple, except `$isNull` and `$entityIdStartsWith` on the
    /// entity itself, which legacy anchors on its id triple (None: nothing
    /// without an id triple can match).
    fn idless_anchors(&self, etype: &str, cond: &WhereCond) -> Option<Vec<(Uuid, bool)>> {
        let first_hop = |seg: &str| match resolve_seg(self.attrs, etype, seg) {
            Ok(PathStep::Forward(a)) => vec![(a.id, false)],
            Ok(PathStep::Reverse(a)) => vec![(a.id, true)],
            Err(_) => vec![],
        };
        match cond {
            // every clause must match; any one clause's anchors bound the set
            WhereCond::And(cs) => {
                let mut anchors = None;
                for c in cs {
                    let a = self.idless_anchors(etype, c)?;
                    anchors.get_or_insert(a);
                }
                Some(anchors.unwrap_or_default())
            }
            WhereCond::Or(cs) => {
                let mut out = vec![];
                let mut any = false;
                for c in cs {
                    // push_cond's `{$isNull: true}` -> `{in [nil]}` fold: a
                    // value pattern, not an id one
                    let a = match c {
                        WhereCond::Cond {
                            path,
                            op: WhereOp::IsNull(true),
                        } if self.final_attr_indexed(etype, path) => Some(first_hop(&path[0])),
                        c => self.idless_anchors(etype, c),
                    };
                    if let Some(a) = a {
                        any = true;
                        out.extend(a);
                    }
                }
                any.then_some(out)
            }
            WhereCond::Cond { path, op } => {
                if path.len() == 1
                    && (path[0] == "$entityIdStartsWith" || matches!(op, WhereOp::IsNull(_)))
                {
                    return None;
                }
                Some(first_hop(&path[0]))
            }
        }
    }

    fn final_attr_indexed(&self, etype: &str, path: &[String]) -> bool {
        let mut etype = etype.to_string();
        for (i, seg) in path.iter().enumerate() {
            match resolve_seg(self.attrs, &etype, seg) {
                Ok(step) => {
                    if i == path.len() - 1 {
                        return match step {
                            PathStep::Forward(a) => a.indexed_for_query(),
                            PathStep::Reverse(_) => false,
                        };
                    }
                    etype = next_etype(&step);
                }
                Err(_) => return false,
            }
        }
        false
    }

    /// Walk `path` from `ent` emitting nested membership tests (see
    /// [`open_member`]); the innermost emit compares the final attr.
    fn push_path(
        &self,
        qb: &mut QueryBuilder<Postgres>,
        etype: &str,
        ent: &str,
        path: &[String],
        emit: &LeafEmit,
        depth: usize,
    ) -> std::result::Result<Result<()>, MissingAttr> {
        let seg = &path[0];
        let step = resolve_seg(self.attrs, etype, seg)?;
        let alias = format!("w{depth}");
        if path.len() == 1 {
            if self.idless_top && depth == 0 && matches!(emit, LeafEmit::IsNull(_)) {
                // legacy's `$isNull` pattern is on the entity's id triple
                // (instaql.clj where-cond->patterns)
                qb.push("FALSE");
                return Ok(Ok(()));
            }
            // Final segment
            match step {
                PathStep::Forward(attr) if attr.value_type == ValueType::Blob => {
                    let tie = Tie::Member {
                        ent,
                        col: &format!("{alias}.entity_id"),
                    };
                    return Ok(self.push_blob_leaf(qb, attr, tie, emit, &alias));
                }
                // Link leaf: compare linked entity ids
                step => return Ok(self.push_link_leaf(qb, &step, ent, emit, &alias)),
            }
        }
        // Traverse a link hop; the rest of the path applies to the next entity.
        let (attr, next_ent_expr, here, flag) = match &step {
            PathStep::Forward(a) => {
                if a.value_type != ValueType::Ref {
                    return Ok(Err(verr(format!(
                        "`{}` on `{}` is not a link, but the query tries to traverse it.",
                        seg, etype
                    ))));
                }
                (
                    *a,
                    format!("json_uuid_to_uuid({alias}.value)"),
                    format!("{alias}.entity_id"),
                    "eav",
                )
            }
            PathStep::Reverse(a) => (
                *a,
                format!("{alias}.entity_id"),
                format!("json_uuid_to_uuid({alias}.value)"),
                "vae",
            ),
        };
        let netype = next_etype(&step);
        let tie = Tie::Member { ent, col: &here };
        open_member(qb, false, tie, &alias, self.app_id, attr.id);
        qb.push(format!("{alias}.{flag} AND "));
        match self.push_path(qb, &netype, &next_ent_expr, &path[1..], emit, depth + 1) {
            Ok(Ok(())) => {}
            other => return other,
        }
        close_tie(qb, tie);
        Ok(Ok(()))
    }

    fn push_blob_leaf(
        &self,
        qb: &mut QueryBuilder<Postgres>,
        attr: &Attr,
        tie: Tie,
        emit: &LeafEmit,
        alias: &str,
    ) -> Result<()> {
        // legacy best-index: the typed `ave` path needs index? AND
        // checked-data-type with neither job still in flight (a running
        // index / check-data-type job has only flagged part of the triples)
        let typed = if attr.indexed_for_query() {
            attr.checked_type_for_query()
        } else {
            None
        };
        // legacy coerces against the checked type whether or not the attr is
        // indexed (attr_pat.clj:366-372: the coerced value is only *used*
        // when indexed, but a mismatch always throws)
        if let Some(t) = attr.checked_type_for_query() {
            match emit {
                LeafEmit::Eq(vals) => {
                    for v in vals.iter().filter(|v| !v.is_null()) {
                        coerce_typed(self, attr, t, v, "$eq", None)?;
                    }
                }
                LeafEmit::NotRaw(v) if !v.is_null() => {
                    coerce_typed(self, attr, t, v, "$not", None)?;
                }
                _ => {}
            }
        }
        let base = |qb: &mut QueryBuilder<Postgres>, negate: bool| {
            open_member(qb, negate, tie, alias, self.app_id, attr.id);
            // legacy best-index puts a typed indexed attr's value patterns
            // on `ave` (attr_pat.clj best-index {:idx-key :ave :data-type}).
            // Only on that typed path, where neither the index nor the
            // check-data-type job is in flight: both jobs have then flagged
            // every triple, so the flag never changes the matches (an attr
            // row can say indexed before its triples are flagged:
            // indexing_flags_test). It lets the planner use the ave indexes
            // (ave_with_e_index, triples_*_type_idx) for the pattern's set.
            if typed.is_some() {
                qb.push(format!("{alias}.ave AND "));
            }
        };
        match emit {
            // legacy binds a `$in` set as one array parameter (datalog.clj
            // in-any / data-type-comparison), so its size is not bounded by
            // the 65,535 bind parameters of a statement
            LeafEmit::Eq(vals) if vals.len() > 1 => {
                base(qb, false);
                qb.push("(");
                let (typed_vals, raw_vals): (Vec<&Value>, Vec<&Value>) = match typed {
                    Some(t) if t != CheckedDataType::String => {
                        vals.iter().partition(|v| !v.is_null())
                    }
                    _ => (vec![], vals.iter().collect()),
                };
                if let Some(t) = typed.filter(|_| !typed_vals.is_empty()) {
                    for v in &typed_vals {
                        coerce_typed(self, attr, t, v, "$eq", None)?;
                    }
                    push_typed_any(qb, t, alias, &typed_vals);
                }
                if !raw_vals.is_empty() {
                    if !typed_vals.is_empty() {
                        qb.push(" OR ");
                    }
                    qb.push(format!("{}.value = ANY(", alias));
                    qb.push_bind(raw_vals.iter().map(|v| v.to_string()).collect::<Vec<_>>());
                    qb.push("::jsonb[])");
                }
                qb.push(")");
                close_tie(qb, tie);
                Ok(())
            }
            LeafEmit::Eq(vals) => {
                base(qb, false);
                qb.push("(");
                let mut first = true;
                for v in vals {
                    if !first {
                        qb.push(" OR ");
                    }
                    first = false;
                    match typed {
                        Some(t) if t != CheckedDataType::String && !v.is_null() => {
                            coerce_typed(self, attr, t, v, "$eq", None)?;
                            qb.push(format!("({}({}.value) = ", extract_fn(t), alias));
                            push_typed_value(qb, t, v);
                            qb.push(format!(
                                " AND {}.checked_data_type = '{}'::checked_data_type)",
                                alias,
                                t.as_str()
                            ));
                        }
                        _ => {
                            qb.push(format!("{}.value = ", alias));
                            qb.push_bind(v.to_string());
                            qb.push("::jsonb");
                        }
                    }
                }
                if vals.is_empty() {
                    qb.push("FALSE");
                }
                qb.push(")");
                close_tie(qb, tie);
                Ok(())
            }
            LeafEmit::NotRaw(v) => {
                base(qb, false);
                match typed {
                    Some(t) if t != CheckedDataType::String => {
                        qb.push(format!(
                            "{}.checked_data_type = '{}'::checked_data_type AND {}({}.value) IS DISTINCT FROM ",
                            alias,
                            t.as_str(),
                            extract_fn(t),
                            alias
                        ));
                        push_typed_value(qb, t, v);
                    }
                    _ => {
                        qb.push(format!("{}.value != ", alias));
                        qb.push_bind(v.to_string());
                        qb.push("::jsonb");
                    }
                }
                close_tie(qb, tie);
                Ok(())
            }
            LeafEmit::IsNull(is_null) => {
                base(qb, *is_null);
                qb.push(format!("{}.value != 'null'::jsonb", alias));
                close_tie(qb, tie);
                Ok(())
            }
            LeafEmit::Cmp(op, v) => {
                let t = self.require_indexed_checked(attr)?;
                // WhereOp stores the SQL comparison for the query builder;
                // legacy's hint `in` path carries the InstaQL operator name.
                let where_op = match *op {
                    ">" => "$gt",
                    ">=" => "$gte",
                    "<" => "$lt",
                    "<=" => "$lte",
                    other => other,
                };
                let v = coerce_typed(self, attr, t, v, where_op, Some(where_op))?;
                base(qb, false);
                if t == CheckedDataType::String {
                    // legacy data-type-comparison (datalog.clj:608-627) has no
                    // extract function for a string comparator: it compares
                    // the jsonb value itself, `value <op> '"x"'::jsonb`, where
                    // a stored null sorts below every string, so `$lt` /
                    // `$lte` match the attr's null rows too (the order's
                    // nulls-first)
                    qb.push(format!("{alias}.value {op} to_jsonb("));
                    qb.push_bind(v.as_str().unwrap_or("").to_string());
                    qb.push("::text)");
                    close_tie(qb, tie);
                    return Ok(());
                }
                qb.push(format!("{}({}.value) {} ", extract_fn(t), alias, op));
                push_typed_value(qb, t, &v);
                qb.push(format!(
                    " AND {}.checked_data_type = '{}'::checked_data_type",
                    alias,
                    t.as_str()
                ));
                close_tie(qb, tie);
                Ok(())
            }
            LeafEmit::Like(pattern, ci) => {
                let t = self.require_indexed_checked(attr)?;
                let op = if *ci { "$ilike" } else { "$like" };
                // legacy coerced-type-comparison-value! (attr_pat.clj:319-363)
                // runs for a like pattern on a non-string attr, after the
                // operator was pushed onto the where state.
                if t != CheckedDataType::String {
                    coerce_typed(self, attr, t, pattern, op, Some(op))?;
                }
                // legacy assert-like-is-string! (attr_pat.clj:307-317), after
                // the attr checks; the message says `$like` for `$ilike` too
                let pattern = pattern.as_str().ok_or_else(|| {
                    self.where_err_at(
                        "string?",
                        format!(
                            "The $like value for `{}.{}` must be a string, but the query got the value `{}` of type `{}`.",
                            attr.etype,
                            attr.label,
                            pattern,
                            json_type_name(pattern)
                        ),
                        Some(op),
                    )
                })?;
                base(qb, false);
                qb.push(format!(
                    "triples_extract_string_value({}.value) {} ",
                    alias,
                    if *ci { "ILIKE" } else { "LIKE" }
                ));
                qb.push_bind(pattern.to_string());
                qb.push(format!(
                    " AND {}.checked_data_type = 'string'::checked_data_type",
                    alias
                ));
                close_tie(qb, tie);
                Ok(())
            }
        }
    }

    fn require_indexed_checked(&self, attr: &Attr) -> Result<CheckedDataType> {
        // legacy assert-checked-attr-data-type! (attr_pat.clj:183-224), in
        // its order, with its `expected?` keys
        if attr.checking_data_type {
            return Err(self.where_err(
                "checked-data-type?",
                format!(
                    "The `{}.{}` attribute is still in the process of checking its data type. It must finish before using comparison operators.",
                    attr.etype, attr.label
                ),
            ));
        }
        if attr.indexing {
            return Err(self.where_err(
                "indexed?",
                format!(
                    "The `{}.{}` attribute is still in the process of indexing. It must finish before using comparison operators.",
                    attr.etype, attr.label
                ),
            ));
        }
        if !attr.is_indexed {
            return Err(self.where_err(
                "indexed?",
                format!(
                    "The `{}.{}` attribute must be indexed to use comparison operators.",
                    attr.etype, attr.label
                ),
            ));
        }
        attr.checked_data_type.ok_or_else(|| {
            self.where_err(
                "checked-data-type?",
                format!(
                    "The `{}.{}` attribute must have an enforced type to use comparison operators.",
                    attr.etype, attr.label
                ),
            )
        })
    }

    /// Leaf on a link label: compare linked entity ids (uuid values), or isNull.
    fn push_link_leaf(
        &self,
        qb: &mut QueryBuilder<Postgres>,
        step: &PathStep,
        ent: &str,
        emit: &LeafEmit,
        alias: &str,
    ) -> Result<()> {
        let (attr, here, flag, other_expr) = match step {
            PathStep::Forward(a) => (
                *a,
                format!("{alias}.entity_id"),
                "eav",
                format!("json_uuid_to_uuid({alias}.value)"),
            ),
            PathStep::Reverse(a) => (
                *a,
                format!("json_uuid_to_uuid({alias}.value)"),
                "vae",
                format!("{alias}.entity_id"),
            ),
        };
        let tie = Tie::Member { ent, col: &here };
        let base = |qb: &mut QueryBuilder<Postgres>, negate: bool| {
            open_member(qb, negate, tie, alias, self.app_id, attr.id);
            qb.push(format!("{alias}.{flag}"));
        };
        match emit {
            LeafEmit::Eq(vals) => {
                let mut uuids = vec![];
                for v in vals {
                    let u = v
                        .as_str()
                        .and_then(|s| Uuid::parse_str(s).ok())
                        .ok_or_else(|| {
                            verr(format!(
                                "Query value for link `{}` must be a uuid.",
                                attr.label
                            ))
                        })?;
                    uuids.push(u);
                }
                base(qb, false);
                qb.push(" AND ");
                qb.push(other_expr);
                qb.push(" = ANY(");
                qb.push_bind(uuids);
                qb.push(")");
                close_tie(qb, tie);
                Ok(())
            }
            LeafEmit::NotRaw(v) => {
                // legacy coerce-value-uuid (attr_pat.clj:410-419)
                let u = v
                    .as_str()
                    .and_then(|s| Uuid::parse_str(s).ok())
                    .ok_or_else(|| {
                        verr(format!(
                            "Expected {} to be a uuid, got {{\"$not\":{}}}",
                            attr.label, v
                        ))
                    })?;
                base(qb, false);
                qb.push(" AND ");
                qb.push(other_expr);
                qb.push(" != ");
                qb.push_bind(u);
                close_tie(qb, tie);
                Ok(())
            }
            LeafEmit::IsNull(is_null) => {
                base(qb, *is_null);
                close_tie(qb, tie);
                Ok(())
            }
            LeafEmit::Cmp(op, v) => {
                // Legacy has no link-specific comparison branch: the map is
                // handed to coerce-value-uuid, which reports the same
                // expected-uuid error as any other non-uuid link value (with
                // the parsed map shown as [json-type value]).
                let wire_op = match *op {
                    ">" => "$gt",
                    ">=" => "$gte",
                    "<" => "$lt",
                    "<=" => "$lte",
                    other => other,
                };
                let mut got = Map::new();
                got.insert(wire_op.to_string(), json!([json_type_name(v), v]));
                Err(self.link_uuid_error(attr, Value::Object(got)))
            }
            LeafEmit::Like(pattern, ci) => {
                let op = if *ci { "$ilike" } else { "$like" };
                let mut got = Map::new();
                got.insert(op.to_string(), json!(["string", pattern]));
                Err(self.link_uuid_error(attr, Value::Object(got)))
            }
        }
    }
}

enum LeafEmit {
    Eq(Vec<Value>),
    NotRaw(Value),
    IsNull(bool),
    Cmp(&'static str, Value),
    Like(Value, bool),
}

fn pad_uuid(prefix: &str, fill: char) -> Option<Uuid> {
    let hex: String = prefix.chars().filter(|c| *c != '-').collect();
    if hex.len() > 32 {
        return None;
    }
    let padded: String = hex
        .chars()
        .chain(std::iter::repeat(fill))
        .take(32)
        .collect();
    Uuid::parse_str(&padded).ok()
}

// ---------------------------------------------------------------------------
// Execution

pub struct QueryCtx<'a> {
    pub app_id: Uuid,
    pub attrs: &'a AttrMap,
    pub admin: bool,
}

/// Query execution options callers can change without changing the wire
/// query. Registered sessions turn off [`Self::include_idless`] on refresh:
/// the reactive client keys entity state by id, and legacy's refresh path
/// cannot admit a new root entity that has no id triple (it only learns
/// about entities through the id attr's invalidation topic). A full query
/// still matches such an entity through its where patterns, so the refresh
/// result must not keep where-only rows a subscription never had.
#[derive(Debug, Clone, Copy)]
pub struct QueryOptions {
    pub include_idless: bool,
    /// Keep only id-less entities whose where match includes a direct
    /// scalar (blob) attr on the root entity. An id-less entity reached only
    /// through a link/where path (a link step alone created it) cannot be
    /// announced by the id attr topic, so a session refresh must not keep
    /// those nested where rows. A direct scalar match, like an update that
    /// races a delete and leaves only `[e, v, 30]`, is a real row the
    /// session can and must track.
    pub idless_scalar_only: bool,
}

impl Default for QueryOptions {
    fn default() -> Self {
        QueryOptions {
            include_idless: true,
            idless_scalar_only: false,
        }
    }
}

pub async fn query(conn: &mut PgConnection, ctx: &QueryCtx<'_>, q: &Value) -> Result<QueryResult> {
    query_with_options(conn, ctx, q, QueryOptions::default()).await
}

pub async fn query_with_options(
    conn: &mut PgConnection,
    ctx: &QueryCtx<'_>,
    q: &Value,
    opts: QueryOptions,
) -> Result<QueryResult> {
    let forms = parse_query(q)?;
    let mut out = vec![];
    for form in &forms {
        out.push(run_top_form(conn, ctx, form, opts).await?);
    }
    Ok(QueryResult { forms: out })
}

struct MatchedRow {
    eid: Uuid,
    order_v: Value,
    order_t: i64,
}

async fn run_top_form(
    conn: &mut PgConnection,
    ctx: &QueryCtx<'_>,
    form: &Form,
    opts: QueryOptions,
) -> Result<FormOut> {
    if form.opts.aggregate && !ctx.admin {
        // legacy instaql.clj:1183-1190
        return Err(qerr(
            &form.root,
            "expected",
            "admin?",
            in_path(&form.path, &["$", "aggregate"]),
            "Aggregates are currently only available for admin queries.".to_string(),
        ));
    }
    let sql_ctx = SqlCtx {
        app_id: ctx.app_id,
        attrs: ctx.attrs,
        root: &form.root,
        path: &form.path,
        cur_where: Default::default(),
        idless_top: false,
    };
    let id_attr = match ctx.attrs.id_attr_of(&form.etype) {
        Some(a) => a.clone(),
        None => {
            return Ok(FormOut {
                k: form.k.clone(),
                etype: form.etype.clone(),
                where_rows: vec![],
                entities: vec![],
                page_info: None,
                // legacy: no aggregate key for an unknown namespace
                aggregate: None,
            });
        }
    };

    if form.opts.aggregate {
        let mut qb = QueryBuilder::new("SELECT count(*) AS n FROM triples idt WHERE idt.app_id = ");
        qb.push_bind(ctx.app_id);
        qb.push(" AND idt.attr_id = ");
        qb.push_bind(id_attr.id);
        qb.push(" AND idt.ea");
        if let Some(w) = &form.opts.where_conds {
            qb.push(" AND ");
            match sql_ctx.push_cond(&mut qb, &form.etype, "idt.entity_id", w, 0) {
                Ok(r) => r?,
                Err(MissingAttr) => {
                    return Ok(FormOut {
                        k: form.k.clone(),
                        etype: form.etype.clone(),
                        where_rows: vec![],
                        entities: vec![],
                        page_info: None,
                        aggregate: Some(0),
                    })
                }
            }
        }
        let row = qb.build().fetch_one(&mut *conn).await?;
        let n: i64 = row.get("n");
        return Ok(FormOut {
            k: form.k.clone(),
            etype: form.etype.clone(),
            where_rows: vec![],
            entities: vec![],
            page_info: None,
            aggregate: Some(n),
        });
    }

    // Legacy coerces/validates the where clause before it validates the
    // order attr, so a query with both an unusable comparison and an
    // unorderable attr reports the comparison error first. Build the where
    // expression into a throwaway builder to get that precedence without
    // running it (the real builder below emits the same expression).
    if let Some(w) = &form.opts.where_conds {
        let mut probe = QueryBuilder::<Postgres>::new("");
        if let Ok(r) = sql_ctx.push_cond(&mut probe, &form.etype, "NULL", w, 0) {
            r?;
        }
    }

    // ---- matching + ordering + pagination ----
    let paginated = form.opts.is_paginated();
    let order = form.opts.order.clone().unwrap_or(OrderSpec {
        key: "serverCreatedAt".to_string(),
        dir: Dir::Asc,
    });

    // Resolve order attr
    let (order_attr, order_type): (Attr, Option<CheckedDataType>) =
        if order.key == "serverCreatedAt" {
            (id_attr.clone(), None)
        } else {
            let a = ctx
                .attrs
                .by_fwd_name(&form.etype, &order.key)
                .cloned()
                .ok_or_else(|| {
                    // legacy message (LEGACY instaql.clj:945-949)
                    verr(format!(
                        "There is no `{}` attribute for {}.",
                        order.key, form.etype
                    ))
                })?;
            // legacy per-condition messages (LEGACY instaql.clj:951-969)
            let order_errors = order_attr_errors(&form.etype, &order.key, &a);
            if !order_errors.is_empty() {
                let errors: Vec<Value> = order_errors
                    .iter()
                    .map(|m| {
                        json!({
                            "expected": "supported-order?",
                            "in": [form.k, "$", "order"],
                            "message": m,
                        })
                    })
                    .collect();
                return Err(InstantError::validation_failed_input(
                    "query",
                    (*form.root).clone(),
                    Value::Array(errors),
                ));
            }
            let t = a.checked_data_type.unwrap();
            (a, Some(t))
        };

    // Validate cursors reference the order attr — legacy message format
    // (LEGACY instaql.clj:911-922, 979-997): an attr's order label is its
    // fwd label except `id`, which reads as `serverCreatedAt`.
    let order_label = |attr: &Attr| -> String {
        if attr.label == "id" {
            "serverCreatedAt".to_string()
        } else {
            attr.label.clone()
        }
    };
    for (cursor, which) in [(&form.opts.before, "before"), (&form.opts.after, "after")] {
        let Some(cursor) = cursor else { continue };
        if cursor.a != order_attr.id {
            let tail = match ctx.attrs.get(&cursor.a) {
                Some(ca) => format!(
                    "The query orders by `{}`, but the query that returned the cursor orders by `{}`.",
                    order_label(&order_attr),
                    order_label(ca)
                ),
                None => format!(
                    "The query orders by `{}`, but the query that returned the cursor orders by a missing attribute.",
                    order_label(&order_attr)
                ),
            };
            return Err(verr(format!("Invalid {which} cursor. {tail}")));
        }
    }

    let last = form.opts.last.is_some();
    // SQL direction: reversed for `last`
    let sql_dir = match (order.dir, last) {
        (Dir::Asc, false) | (Dir::Desc, true) => Dir::Asc,
        _ => Dir::Desc,
    };
    let limit = form.opts.effective_limit();
    let offset = form.opts.offset.unwrap_or(0);

    // order value + t exprs
    let by_created = order.key == "serverCreatedAt";
    let ent_col = if by_created {
        "idt.entity_id"
    } else {
        "ord.entity_id"
    };
    let mut qb = QueryBuilder::new(format!("SELECT {ent_col} AS eid, "));
    if by_created {
        qb.push("idt.value AS order_v, idt.created_at AS order_t, idt.created_at AS sort_t, NULL::float8 AS sort_n, NULL::text AS sort_s, NULL::boolean AS sort_b, NULL::timestamptz AS sort_d");
    } else {
        let t = order_type.unwrap();
        // the id triple's created_at only when the order triple has none
        // (COALESCE evaluates the subquery lazily; ea_index keeps it to one
        // row)
        qb.push("ord.value AS order_v, coalesce(ord.created_at, (SELECT i.created_at FROM triples i WHERE i.app_id = ");
        qb.push_bind(ctx.app_id);
        qb.push(" AND i.attr_id = ");
        qb.push_bind(id_attr.id);
        qb.push(" AND i.entity_id = ord.entity_id AND i.ea)) AS order_t, NULL::bigint AS sort_t, ");
        for st in [
            CheckedDataType::Number,
            CheckedDataType::String,
            CheckedDataType::Boolean,
            CheckedDataType::Date,
        ] {
            let col = match st {
                CheckedDataType::Number => "sort_n",
                CheckedDataType::String => "sort_s",
                CheckedDataType::Boolean => "sort_b",
                CheckedDataType::Date => "sort_d",
            };
            if st == t {
                qb.push(format!("{}(ord.value) AS {col}", extract_fn(t)));
            } else {
                let sql_t = match st {
                    CheckedDataType::Number => "float8",
                    CheckedDataType::String => "text",
                    CheckedDataType::Boolean => "boolean",
                    CheckedDataType::Date => "timestamptz",
                };
                qb.push(format!("NULL::{sql_t} AS {col}"));
            }
            if st != CheckedDataType::Date {
                qb.push(", ");
            }
        }
    }
    push_match_base(
        &mut qb,
        ctx.app_id,
        id_attr.id,
        (!by_created).then_some(order_attr.id),
    );
    let mut missing = false;
    if let Some(w) = &form.opts.where_conds {
        qb.push(" AND ");
        match sql_ctx.push_cond(&mut qb, &form.etype, ent_col, w, 0) {
            Ok(r) => r?,
            Err(MissingAttr) => missing = true,
        }
    }
    if missing {
        return Ok(FormOut {
            k: form.k.clone(),
            etype: form.etype.clone(),
            where_rows: vec![],
            entities: vec![],
            // legacy emits neither page-info nor aggregate for a form whose
            // attrs don't exist (instaql.clj:1171-1172)
            page_info: None,
            aggregate: None,
        });
    }

    // Cursor comparisons
    let sort_col = if by_created {
        "idt.created_at"
    } else {
        match order_type.unwrap() {
            CheckedDataType::Number => "triples_extract_number_value(ord.value)",
            CheckedDataType::String => "triples_extract_string_value(ord.value)",
            CheckedDataType::Boolean => "triples_extract_boolean_value(ord.value)",
            CheckedDataType::Date => "triples_extract_date_value(ord.value)",
        }
    };
    for (cursor, is_after) in [(&form.opts.after, true), (&form.opts.before, false)] {
        let Some(cursor) = cursor else { continue };
        let inclusive = if is_after {
            form.opts.after_inclusive
        } else {
            form.opts.before_inclusive
        };
        // after = rows later in display order; before = rows earlier
        let forward = is_after;
        push_cursor_filter(
            &mut qb, sort_col, ent_col, by_created, order_type, cursor, order.dir, forward,
            inclusive, false,
        )?;
    }

    // ORDER BY: nulls first under asc, last under desc (of the DISPLAY order),
    // applied to the SQL direction accordingly.
    let dir_sql = match sql_dir {
        Dir::Asc => "ASC",
        Dir::Desc => "DESC",
    };
    // display-nulls-first == asc display; when sql_dir is reversed (last),
    // nulls must flip too so the un-reversed output keeps nulls-first.
    let nulls = match (order.dir, sql_dir) {
        (Dir::Asc, Dir::Asc) => "NULLS FIRST",
        (Dir::Asc, Dir::Desc) => "NULLS LAST",
        (Dir::Desc, Dir::Desc) => "NULLS LAST",
        (Dir::Desc, Dir::Asc) => "NULLS FIRST",
    };
    qb.push(format!(
        " ORDER BY {sort_col} {dir_sql} {nulls}, {ent_col} {dir_sql}"
    ));
    if offset > 0 {
        qb.push(" OFFSET ");
        qb.push_bind(offset);
    }
    if let Some(l) = limit {
        qb.push(" LIMIT ");
        qb.push_bind(l + 1);
    }

    let rows = qb.build().fetch_all(&mut *conn).await?;
    let mut matched: Vec<MatchedRow> = rows
        .iter()
        .map(|r| MatchedRow {
            eid: r.get("eid"),
            order_v: r.try_get::<Value, _>("order_v").unwrap_or(Value::Null),
            order_t: r.get::<i64, _>("order_t"),
        })
        .collect();

    let mut has_extra = false;
    if let Some(l) = limit {
        if matched.len() as i64 > l {
            matched.truncate(l as usize);
            has_extra = true;
        }
    }
    if last {
        matched.reverse();
    }

    // page-info
    let page_info = if paginated {
        let mk_cursor = |row: &MatchedRow| -> Value {
            json!([row.eid, order_attr.id, row.order_v, row.order_t])
        };
        let start = matched.first().map(mk_cursor);
        let end = matched.last().map(mk_cursor);
        // has-next / has-prev relative to display order
        let (has_next, has_prev);
        if matched.is_empty() {
            has_next = false;
            has_prev = offset > 0 || form.opts.after.is_some();
        } else if last {
            // SQL was reversed: extra row lies before the displayed start
            has_prev = has_extra;
            has_next = cursor_row_exists(
                conn,
                ctx,
                &sql_ctx,
                form,
                &id_attr,
                &order_attr,
                order_type,
                by_created,
                &order,
                matched.last().unwrap(),
                true,
            )
            .await?;
        } else {
            has_next = has_extra
                || cursor_row_exists(
                    conn,
                    ctx,
                    &sql_ctx,
                    form,
                    &id_attr,
                    &order_attr,
                    order_type,
                    by_created,
                    &order,
                    matched.last().unwrap(),
                    true,
                )
                .await?;
            has_prev = offset > 0
                || cursor_row_exists(
                    conn,
                    ctx,
                    &sql_ctx,
                    form,
                    &id_attr,
                    &order_attr,
                    order_type,
                    by_created,
                    &order,
                    matched.first().unwrap(),
                    false,
                )
                .await?;
        }
        Some(PageInfoOut {
            start_cursor: start,
            end_cursor: end,
            has_next_page: has_next,
            has_previous_page: has_prev,
            rows: matched
                .iter()
                .map(|row| TripleOut {
                    e: row.eid,
                    a: order_attr.id,
                    v: row.order_v.clone(),
                    t: row.order_t,
                })
                .collect(),
        })
    } else {
        None
    };

    // ---- entity fetch + children ----
    let mut eids: Vec<Uuid> = matched.iter().map(|m| m.eid).collect();
    if let (Some(w), false, true) = (&form.opts.where_conds, paginated, opts.include_idless) {
        eids.extend(
            idless_matches(
                conn,
                &sql_ctx,
                &form.etype,
                &id_attr,
                w,
                opts.idless_scalar_only,
            )
            .await?,
        );
    }
    let where_rows = match &form.opts.where_conds {
        Some(w) if !eids.is_empty() => {
            let mut by_eid = where_rows(conn, &sql_ctx, &form.etype, w, &eids).await?;
            // a paginated form keeps one where row per entity: legacy's page
            // cte is a SELECT DISTINCT ON (order-val, order-eid) over the
            // where ctes (datalog.clj add-page-info), and a top-level `or`
            // gathers its branches as disjoint rows (or-gather-cte's
            // FULL JOIN ON 0 = 1), so only the first matching branch's
            // triples come back
            let per_entity = if paginated { 1 } else { usize::MAX };
            eids.iter()
                .flat_map(|e| {
                    by_eid
                        .remove(e)
                        .unwrap_or_default()
                        .into_iter()
                        .take(per_entity)
                })
                .collect()
        }
        _ => vec![],
    };
    let entities = fetch_entities(conn, ctx, form, &eids).await?;

    Ok(FormOut {
        k: form.k.clone(),
        etype: form.etype.clone(),
        where_rows,
        entities,
        page_info,
        aggregate: None,
    })
}

/// ` FROM .. WHERE ..` of a form's match query, before its where clause: the
/// entities of the etype (those with an `id` triple), returning the column
/// holding the entity id.
///
/// Ordered by an attr, the scan runs over that attr's triples (`ord`): an
/// entity with no triple at all for the order attr is left out of an
/// ordered query (verified against legacy in differential step 25: the row
/// is neither first nor last, it is absent); explicit null triples, which
/// the backfills write, still sort as nulls. The `id` triple is then a
/// membership test (see [`open_member`]) rather than a join: a join's method
/// comes from row estimates, and a generic plan's ~1-row estimates picked a
/// nested loop rescanning the order attr for every entity (issue #146).
fn push_match_base(
    qb: &mut QueryBuilder<Postgres>,
    app_id: Uuid,
    id_attr: Uuid,
    order_attr: Option<Uuid>,
) -> &'static str {
    let Some(order_attr) = order_attr else {
        qb.push(" FROM triples idt WHERE idt.app_id = ");
        qb.push_bind(app_id);
        qb.push(" AND idt.attr_id = ");
        qb.push_bind(id_attr);
        qb.push(" AND idt.ea");
        return "idt.entity_id";
    };
    qb.push(" FROM triples ord WHERE ord.app_id = ");
    qb.push_bind(app_id);
    qb.push(" AND ord.attr_id = ");
    qb.push_bind(order_attr);
    qb.push(" AND ord.ea AND ");
    let tie = Tie::Member {
        ent: "ord.entity_id",
        col: "idt.entity_id",
    };
    open_member(qb, false, tie, "idt", app_id, id_attr);
    qb.push("idt.ea");
    close_tie(qb, tie);
    "ord.entity_id"
}

#[allow(clippy::too_many_arguments)]
fn push_cursor_filter(
    qb: &mut QueryBuilder<Postgres>,
    sort_col: &str,
    ent_col: &str,
    by_created: bool,
    order_type: Option<CheckedDataType>,
    cursor: &Cursor,
    display_dir: Dir,
    forward: bool,
    inclusive: bool,
    from_row: bool,
) -> Result<()> {
    // forward means "rows after the cursor in display order".
    // Display order: asc => bigger later, nulls first; desc => smaller later, nulls last.
    let cmp = match (display_dir, forward) {
        (Dir::Asc, true) | (Dir::Desc, false) => ">",
        _ => "<",
    };
    let e_cmp = if inclusive {
        format!("{cmp}=")
    } else {
        cmp.to_string()
    };
    let v_is_null = cursor.v.is_null();
    qb.push(" AND (");
    if v_is_null && !by_created {
        // Cursor at a null order value. Nulls sort first (asc display).
        // forward+asc: (null AND e > ce) OR NOT NULL; backward+asc: (null AND e < ce)
        let null_first = display_dir == Dir::Asc;
        let beyond_nulls = forward == null_first;
        qb.push(format!("({sort_col} IS NULL AND {ent_col} {e_cmp} "));
        qb.push_bind(cursor.e.unwrap_or_default());
        qb.push(")");
        if beyond_nulls {
            qb.push(format!(" OR {sort_col} IS NOT NULL"));
        }
    } else {
        qb.push(format!("({sort_col} {cmp} "));
        push_cursor_value(qb, by_created, order_type, cursor, from_row)?;
        qb.push(format!(") OR ({sort_col} = "));
        push_cursor_value(qb, by_created, order_type, cursor, from_row)?;
        qb.push(format!(" AND {ent_col} {e_cmp} "));
        qb.push_bind(cursor.e.unwrap_or_default());
        qb.push(")");
        // moving backward from a non-null cursor never reaches nulls under
        // nulls-first-asc when forward, but backward it does:
        let null_first = display_dir == Dir::Asc;
        if forward != null_first && !by_created {
            qb.push(format!(" OR {sort_col} IS NULL"));
        }
    }
    qb.push(")");
    Ok(())
}

/// A cursor's order value as SQL. A client's cursor is read as legacy reads
/// it (`parse-date-value` for a date: the exact instant). A page row's own
/// cursor (`from_row`, the has-next / has-previous checks) is its stored
/// value through the same extract function as every other row, as legacy's
/// in-SQL check compares the row's column (datalog.clj: a keyword
/// cursor-val gets `[order-col-value-fn cursor-val]`): a stored number date
/// reads through `to_timestamp(double / 1000)`, which can land past the
/// exact millisecond (8640000000000001 reads as ...00.001024), and the row
/// must not count as beyond itself.
fn push_cursor_value(
    qb: &mut QueryBuilder<Postgres>,
    by_created: bool,
    order_type: Option<CheckedDataType>,
    cursor: &Cursor,
    from_row: bool,
) -> Result<()> {
    if by_created {
        qb.push_bind(cursor.t.unwrap_or(0));
        return Ok(());
    }
    let t = order_type.unwrap();
    if from_row {
        qb.push(format!("{}(", extract_fn(t)));
        qb.push_bind(cursor.v.clone());
        qb.push("::jsonb)");
        return Ok(());
    }
    push_typed_value(qb, t, &cursor.v);
    Ok(())
}

/// Does a row exist beyond (forward=true) / before (forward=false) this row?
#[allow(clippy::too_many_arguments)]
async fn cursor_row_exists(
    conn: &mut PgConnection,
    ctx: &QueryCtx<'_>,
    sql_ctx: &SqlCtx<'_>,
    form: &Form,
    id_attr: &Attr,
    order_attr: &Attr,
    order_type: Option<CheckedDataType>,
    by_created: bool,
    order: &OrderSpec,
    row: &MatchedRow,
    forward: bool,
) -> Result<bool> {
    let cursor = Cursor {
        e: Some(row.eid),
        a: order_attr.id,
        v: row.order_v.clone(),
        t: Some(row.order_t),
    };
    let mut qb = QueryBuilder::new("SELECT 1 AS x");
    let ent_col = push_match_base(
        &mut qb,
        ctx.app_id,
        id_attr.id,
        (!by_created).then_some(order_attr.id),
    );
    if let Some(w) = &form.opts.where_conds {
        qb.push(" AND ");
        match sql_ctx.push_cond(&mut qb, &form.etype, ent_col, w, 0) {
            Ok(r) => r?,
            Err(MissingAttr) => return Ok(false),
        }
    }
    let sort_col = if by_created {
        "idt.created_at"
    } else {
        match order_type.unwrap() {
            CheckedDataType::Number => "triples_extract_number_value(ord.value)",
            CheckedDataType::String => "triples_extract_string_value(ord.value)",
            CheckedDataType::Boolean => "triples_extract_boolean_value(ord.value)",
            CheckedDataType::Date => "triples_extract_date_value(ord.value)",
        }
    };
    push_cursor_filter(
        &mut qb, sort_col, ent_col, by_created, order_type, &cursor, order.dir, forward, false,
        true,
    )?;
    qb.push(" LIMIT 1");
    let row = qb.build().fetch_optional(&mut *conn).await?;
    Ok(row.is_some())
}

/// Fetch entity nodes (ea triples) + children recursively for a set of eids.
async fn fetch_entities(
    conn: &mut PgConnection,
    ctx: &QueryCtx<'_>,
    form: &Form,
    eids: &[Uuid],
) -> Result<Vec<EntityNode>> {
    if eids.is_empty() {
        return Ok(vec![]);
    }
    // ea attr ids: cardinality-one attrs of the etype (fields restrict)
    let mut ea_ids: Vec<Uuid> = vec![];
    for a in ctx.attrs.attrs_of_etype(&form.etype) {
        if a.cardinality != crate::attr::Cardinality::One {
            continue;
        }
        if let Some(fields) = &form.opts.fields {
            // legacy keeps the order attr in a fields projection on the socket
            // result (the client orders by it): instaql.clj fields + order
            // handling. The admin object tree below drops it again unless the
            // caller asked for it.
            let keep = a.label == "id"
                || fields.contains(&a.label)
                || form
                    .opts
                    .order
                    .as_ref()
                    .map(|o| o.key == a.label)
                    .unwrap_or(false)
                || (form.etype == "$files"
                    && a.label == "location-id"
                    && fields.contains(&"url".to_string()));
            if !keep {
                continue;
            }
        }
        ea_ids.push(a.id);
    }

    // ordered so the result (and the refresh-suppression hash of it) does
    // not depend on the plan: an entity's triples otherwise come back in
    // whatever order the chosen scan yields, which changes when a cached
    // statement switches to its generic plan (issue #146)
    let rows = sqlx::query(
        "SELECT entity_id, attr_id, value, created_at FROM triples
         WHERE app_id = $1 AND entity_id = ANY($2) AND attr_id = ANY($3) AND ea
         ORDER BY entity_id, attr_id",
    )
    .bind(ctx.app_id)
    .bind(eids)
    .bind(&ea_ids)
    .fetch_all(&mut *conn)
    .await?;

    let mut by_eid: BTreeMap<Uuid, Vec<TripleOut>> = BTreeMap::new();
    for row in rows {
        let t = TripleOut {
            e: row.get("entity_id"),
            a: row.get("attr_id"),
            v: row.get("value"),
            t: row.get::<Option<i64>, _>("created_at").unwrap_or(0),
        };
        by_eid.entry(t.e).or_default().push(t);
    }

    let mut nodes: Vec<EntityNode> = eids
        .iter()
        .map(|eid| EntityNode {
            eid: *eid,
            etype: form.etype.clone(),
            triples: by_eid.remove(eid).unwrap_or_default(),
            children: vec![],
        })
        .collect();

    // children
    for child in &form.children {
        attach_children(conn, ctx, form, child, &mut nodes).await?;
    }
    Ok(nodes)
}

fn attach_children<'a>(
    conn: &'a mut PgConnection,
    ctx: &'a QueryCtx<'_>,
    parent_form: &'a Form,
    child_form: &'a Form,
    parents: &'a mut [EntityNode],
) -> futures::future::BoxFuture<'a, Result<()>> {
    Box::pin(async move {
        let parent_ids: Vec<Uuid> = parents.iter().map(|p| p.eid).collect();
        // Resolve link
        let fwd = ctx
            .attrs
            .by_fwd_name(&parent_form.etype, &child_form.k)
            .cloned();
        let (link_attr, forward, child_etype) = match fwd {
            Some(a) if a.value_type == ValueType::Ref => {
                let child_etype = a.reverse_etype.clone().unwrap_or_default();
                (Some(a), true, child_etype)
            }
            _ => match ctx
                .attrs
                .by_rev_name(&parent_form.etype, &child_form.k)
                .cloned()
            {
                Some(a) => {
                    let child_etype = a.etype.clone();
                    (Some(a), false, child_etype)
                }
                None => (None, true, String::new()),
            },
        };
        let Some(link_attr) = link_attr else {
            // missing link attr: empty child results per parent
            for p in parents.iter_mut() {
                p.children.push(ChildResult {
                    k: child_form.k.clone(),
                    etype: child_form.k.clone(),
                    link_triples: vec![],
                    rows: vec![],
                    entities: vec![],
                });
            }
            return Ok(());
        };

        // Fetch link triples for all parents, in a plan-independent order
        // (link creation, then the primary key): the children, their rows
        // and so the refresh-suppression hash follow it (issue #146)
        let rows = if forward {
            sqlx::query(
                "SELECT entity_id, attr_id, value, created_at FROM triples
                 WHERE app_id = $1 AND attr_id = $2 AND eav AND entity_id = ANY($3)
                 ORDER BY created_at, entity_id, value_md5",
            )
            .bind(ctx.app_id)
            .bind(link_attr.id)
            .bind(&parent_ids)
            .fetch_all(&mut *conn)
            .await?
        } else {
            sqlx::query(
                "SELECT entity_id, attr_id, value, created_at FROM triples
                 WHERE app_id = $1 AND attr_id = $2 AND vae AND json_uuid_to_uuid(value) = ANY($3)
                 ORDER BY created_at, entity_id, value_md5",
            )
            .bind(ctx.app_id)
            .bind(link_attr.id)
            .bind(&parent_ids)
            .fetch_all(&mut *conn)
            .await?
        };

        // parent -> (link triples, child ids)
        let mut per_parent: HashMap<Uuid, Vec<(TripleOut, Uuid)>> = HashMap::new();
        let mut all_children: HashSet<Uuid> = HashSet::new();
        for row in rows {
            let t = TripleOut {
                e: row.get("entity_id"),
                a: row.get("attr_id"),
                v: row.get("value"),
                t: row.get::<Option<i64>, _>("created_at").unwrap_or(0),
            };
            let (parent, child) = if forward {
                let child =
                    t.v.as_str()
                        .and_then(|s| Uuid::parse_str(s).ok())
                        .unwrap_or_default();
                (t.e, child)
            } else {
                let parent =
                    t.v.as_str()
                        .and_then(|s| Uuid::parse_str(s).ok())
                        .unwrap_or_default();
                (parent, t.e)
            };
            all_children.insert(child);
            per_parent.entry(parent).or_default().push((t, child));
        }

        // Apply the child's where filter over candidate children
        let kept: HashSet<Uuid> = if let Some(w) = &child_form.opts.where_conds {
            let sql_ctx = SqlCtx {
                app_id: ctx.app_id,
                attrs: ctx.attrs,
                root: &child_form.root,
                path: &child_form.path,
                cur_where: Default::default(),
                idless_top: false,
            };
            let candidates: Vec<Uuid> = all_children.iter().cloned().collect();
            if candidates.is_empty() {
                HashSet::new()
            } else {
                let mut qb = QueryBuilder::new(
                    "SELECT DISTINCT t.entity_id AS eid FROM triples t WHERE t.app_id = ",
                );
                qb.push_bind(ctx.app_id);
                qb.push(" AND t.entity_id = ANY(");
                qb.push_bind(candidates);
                qb.push(") AND t.attr_id = ");
                let child_id_attr = ctx
                    .attrs
                    .id_attr_of(&child_etype)
                    .ok_or_else(|| verr(format!("no id attr for {child_etype}")))?;
                qb.push_bind(child_id_attr.id);
                qb.push(" AND ");
                match sql_ctx.push_cond(&mut qb, &child_etype, "t.entity_id", w, 0) {
                    Ok(r) => r?,
                    Err(MissingAttr) => {
                        for p in parents.iter_mut() {
                            p.children.push(ChildResult {
                                k: child_form.k.clone(),
                                etype: child_etype.clone(),
                                link_triples: vec![],
                                rows: vec![],
                                entities: vec![],
                            });
                        }
                        return Ok(());
                    }
                }
                let rows = qb.build().fetch_all(&mut *conn).await?;
                let mut kept: HashSet<Uuid> =
                    rows.iter().map(|r| r.get::<Uuid, _>("eid")).collect();
                kept.extend(
                    idless_children(
                        conn,
                        &sql_ctx,
                        &child_etype,
                        child_id_attr,
                        w,
                        all_children.iter().cloned().collect(),
                    )
                    .await?,
                );
                kept
            }
        } else {
            all_children.clone()
        };

        // Recurse: fetch child entity nodes for all kept children at once
        let kept_vec: Vec<Uuid> = {
            let mut v: Vec<Uuid> = kept.iter().cloned().collect();
            v.sort();
            v
        };
        let child_form_resolved = Form {
            k: child_form.k.clone(),
            etype: child_etype.clone(),
            opts: child_form.opts.clone(),
            children: child_form.children.clone(),
            path: child_form.path.clone(),
            root: child_form.root.clone(),
        };
        // the child's where patterns join its link pattern (instaql.clj
        // form->child-forms + where-query), so each row is a link triple
        // followed by one of the child's where rows
        let child_where_rows = match &child_form.opts.where_conds {
            Some(w) if !kept_vec.is_empty() => {
                let sql_ctx = SqlCtx {
                    app_id: ctx.app_id,
                    attrs: ctx.attrs,
                    root: &child_form.root,
                    path: &child_form.path,
                    cur_where: Default::default(),
                    idless_top: false,
                };
                Some(where_rows(conn, &sql_ctx, &child_etype, w, &kept_vec).await?)
            }
            _ => None,
        };
        let child_nodes = fetch_entities(conn, ctx, &child_form_resolved, &kept_vec).await?;
        let node_by_id: HashMap<Uuid, EntityNode> =
            child_nodes.into_iter().map(|n| (n.eid, n)).collect();

        for p in parents.iter_mut() {
            let pairs = per_parent.remove(&p.eid).unwrap_or_default();
            let mut link_triples = vec![];
            let mut rows = vec![];
            let mut entities = vec![];
            let mut seen = HashSet::new();
            for (t, child) in pairs {
                if !kept.contains(&child) {
                    continue;
                }
                match &child_where_rows {
                    Some(by_child) => {
                        for wr in by_child.get(&child).into_iter().flatten() {
                            let mut row = Vec::with_capacity(wr.len() + 1);
                            row.push(t.clone());
                            row.extend(wr.iter().cloned());
                            rows.push(row);
                        }
                    }
                    None => rows.push(vec![t.clone()]),
                }
                link_triples.push(t);
                if seen.insert(child) {
                    if let Some(n) = node_by_id.get(&child) {
                        entities.push(n.clone());
                    }
                }
            }
            p.children.push(ChildResult {
                k: child_form.k.clone(),
                etype: child_etype.clone(),
                link_triples,
                rows,
                entities,
            });
        }
        Ok(())
    })
}

// ---------------------------------------------------------------------------
// Entities without an id triple

/// The entities without an `id` triple that match `cond`.
///
/// Without a where, legacy scans the etype's id attr (instaql.clj
/// ->all-ids-attr-pat), but a where clause's patterns stand alone
/// (where-query), so an entity that has no `id` triple (one a link step
/// brought into being, say) matches a value or link leaf all the same. The
/// main match anchors every entity on its id triple; this finds the rest,
/// starting from the triples a where leaf could match through.
async fn idless_matches(
    conn: &mut PgConnection,
    sql_ctx: &SqlCtx<'_>,
    etype: &str,
    id_attr: &Attr,
    cond: &WhereCond,
    scalar_only: bool,
) -> Result<Vec<Uuid>> {
    let anchors = match sql_ctx.idless_anchors(etype, cond) {
        Some(a) if !a.is_empty() => a,
        _ => return Ok(vec![]),
    };
    let scalar_anchors: Vec<Uuid> = if scalar_only {
        anchors
            .iter()
            .filter(|(a, reverse)| {
                !*reverse
                    && sql_ctx
                        .attrs
                        .get(a)
                        .is_some_and(|attr| attr.value_type != ValueType::Ref)
            })
            .map(|(a, _)| *a)
            .collect()
    } else {
        vec![]
    };
    if scalar_only && scalar_anchors.is_empty() {
        return Ok(vec![]);
    }
    let ctx = SqlCtx {
        app_id: sql_ctx.app_id,
        attrs: sql_ctx.attrs,
        root: sql_ctx.root,
        path: sql_ctx.path,
        cur_where: Default::default(),
        idless_top: true,
    };
    let mut qb = QueryBuilder::new("SELECT DISTINCT c.eid FROM (");
    for (i, (attr_id, reverse)) in anchors.iter().enumerate() {
        if i > 0 {
            qb.push(" UNION ");
        }
        qb.push(if *reverse {
            "SELECT json_uuid_to_uuid(a.value) AS eid FROM triples a WHERE a.vae AND a.app_id = "
        } else {
            "SELECT a.entity_id AS eid FROM triples a WHERE a.app_id = "
        });
        qb.push_bind(ctx.app_id);
        qb.push(" AND a.attr_id = ");
        qb.push_bind(*attr_id);
    }
    qb.push(") c WHERE c.eid IS NOT NULL AND ");
    // no id triple: a membership test, not a NOT EXISTS anti join (see
    // open_member, issue #146)
    let id_tie = Tie::Member {
        ent: "c.eid",
        col: "i.entity_id",
    };
    open_member(&mut qb, true, id_tie, "i", ctx.app_id, id_attr.id);
    qb.push("i.ea");
    close_tie(&mut qb, id_tie);
    qb.push(" AND ");
    if scalar_only {
        qb.push(
            "((c.eid IN (SELECT unnest(ARRAY(SELECT s.entity_id FROM triples s WHERE s.app_id = ",
        );
        qb.push_bind(ctx.app_id);
        qb.push(" AND s.attr_id = ANY(");
        qb.push_bind(scalar_anchors);
        qb.push("))))) IS TRUE) AND ");
    }
    match ctx.push_cond(&mut qb, etype, "c.eid", cond, 0) {
        Ok(r) => r?,
        Err(MissingAttr) => return Ok(vec![]),
    }
    qb.push(" ORDER BY c.eid");
    let rows = qb.build().fetch_all(&mut *conn).await?;
    Ok(rows.iter().map(|r| r.get("eid")).collect())
}

/// The link-reached children without an `id` triple that match a child
/// form's where `cond`. Legacy joins the child's where patterns to its link
/// pattern (instaql.clj form->child-forms + where-query) without the id
/// attr, so a child a link step alone brought into being matches a value or
/// link leaf like any other (core fuzz seed 128235: `{owner: {items: {$:
/// {where: {"tags.label": "red"}}}}}` over an item whose id triple a delete
/// removed before a later step linked it again). As for a top-level form
/// ([`idless_matches`]), the leaves legacy anchors on the entity's own id
/// triple (`$isNull`, `$entityIdStartsWith`) can't match it.
async fn idless_children(
    conn: &mut PgConnection,
    sql_ctx: &SqlCtx<'_>,
    etype: &str,
    id_attr: &Attr,
    cond: &WhereCond,
    candidates: Vec<Uuid>,
) -> Result<Vec<Uuid>> {
    if candidates.is_empty() {
        return Ok(vec![]);
    }
    let ctx = SqlCtx {
        app_id: sql_ctx.app_id,
        attrs: sql_ctx.attrs,
        root: sql_ctx.root,
        path: sql_ctx.path,
        cur_where: Default::default(),
        idless_top: true,
    };
    let mut qb = QueryBuilder::new("SELECT c.eid FROM unnest(");
    qb.push_bind(candidates);
    qb.push("::uuid[]) AS c(eid) WHERE ");
    // no id triple: a membership test, not a NOT EXISTS anti join (see
    // open_member, issue #146)
    let id_tie = Tie::Member {
        ent: "c.eid",
        col: "i.entity_id",
    };
    open_member(&mut qb, true, id_tie, "i", ctx.app_id, id_attr.id);
    qb.push("i.ea");
    close_tie(&mut qb, id_tie);
    qb.push(" AND ");
    match ctx.push_cond(&mut qb, etype, "c.eid", cond, 0) {
        Ok(r) => r?,
        Err(MissingAttr) => return Ok(vec![]),
    }
    let rows = qb.build().fetch_all(&mut *conn).await?;
    Ok(rows.iter().map(|r| r.get("eid")).collect())
}

// ---------------------------------------------------------------------------
// Where-pattern join rows

/// Rows per entity above which an `and` stops multiplying: a guard against
/// pathological fan-out. Clients read the union of the triples, never the
/// row multiplicity.
const MAX_WHERE_ROWS: usize = 256;

type RowsByEid = HashMap<Uuid, Vec<Vec<TripleOut>>>;

/// The join rows legacy's where patterns contribute for the matched `eids`.
///
/// Legacy compiles the where clause into datalog patterns of the form's own
/// query, and every pattern's matched triple is a column of the join row
/// (datalog.clj accumulate-results), so the triples a where clause matched
/// reach the client even when a `fields` projection leaves the attr out, or
/// when they belong to a linked entity. Per entity: a leaf's rows are its
/// matching chains of triples along the path, `and` multiplies its
/// children's rows, `or` unions them (or-gather-cte: one row per matching
/// branch).
fn where_rows<'a, 'b: 'a>(
    conn: &'a mut PgConnection,
    sql_ctx: &'a SqlCtx<'b>,
    etype: &'a str,
    cond: &'a WhereCond,
    eids: &'a [Uuid],
) -> futures::future::BoxFuture<'a, Result<RowsByEid>> {
    Box::pin(async move {
        match cond {
            WhereCond::And(cs) => {
                let mut acc: RowsByEid = eids.iter().map(|e| (*e, vec![vec![]])).collect();
                for c in cs {
                    let live: Vec<Uuid> = eids
                        .iter()
                        .filter(|e| acc.contains_key(*e))
                        .cloned()
                        .collect();
                    if live.is_empty() {
                        break;
                    }
                    let mut child = where_rows(&mut *conn, sql_ctx, etype, c, &live).await?;
                    acc = acc
                        .into_iter()
                        .filter_map(|(e, rows)| {
                            let crows = child.remove(&e)?;
                            let mut out = vec![];
                            'outer: for r in &rows {
                                for cr in &crows {
                                    if out.len() >= MAX_WHERE_ROWS {
                                        break 'outer;
                                    }
                                    let mut row = r.clone();
                                    row.extend(cr.iter().cloned());
                                    out.push(row);
                                }
                            }
                            (!out.is_empty()).then_some((e, out))
                        })
                        .collect();
                }
                Ok(acc)
            }
            WhereCond::Or(cs) => {
                let mut acc: RowsByEid = HashMap::new();
                for c in cs {
                    // the same `{$isNull: true}` -> `{in [nil]}` fold as
                    // push_cond (instaql.clj combine-or-where-conds)
                    let folded;
                    let c = match c {
                        WhereCond::Cond {
                            path,
                            op: WhereOp::IsNull(true),
                        } if sql_ctx.final_attr_indexed(etype, path) => {
                            folded = WhereCond::Cond {
                                path: path.clone(),
                                op: WhereOp::In(vec![Value::Null]),
                            };
                            &folded
                        }
                        other => other,
                    };
                    for (e, rows) in where_rows(&mut *conn, sql_ctx, etype, c, eids).await? {
                        acc.entry(e).or_default().extend(rows);
                    }
                }
                Ok(acc)
            }
            WhereCond::Cond { path, op } => leaf_rows(conn, sql_ctx, etype, path, op, eids).await,
        }
    })
}

/// A where leaf as the or-branches legacy's coercion expands it into (see
/// push_leaf), each a path ending in one comparison.
async fn leaf_rows(
    conn: &mut PgConnection,
    sql_ctx: &SqlCtx<'_>,
    etype: &str,
    path: &[String],
    op: &WhereOp,
    eids: &[Uuid],
) -> Result<RowsByEid> {
    if path.len() == 1 && path[0] == "$entityIdStartsWith" {
        // [?e id-attr {:$entityIdStartsWith prefix}]: the entity's id triple
        let Some(id_attr) = sql_ctx.attrs.id_attr_of(etype) else {
            return Ok(HashMap::new());
        };
        let mut qb = select_triples(sql_ctx.app_id, id_attr.id);
        qb.push(" AND t.ea AND t.entity_id = ANY(");
        qb.push_bind(eids.to_vec());
        qb.push(") AND ");
        match sql_ctx.push_leaf(&mut qb, etype, "t.entity_id", path, op, 1) {
            Ok(r) => r?,
            Err(MissingAttr) => return Ok(HashMap::new()),
        }
        let mut out: RowsByEid = HashMap::new();
        for t in fetch_triples(conn, qb).await? {
            out.entry(t.e).or_default().push(vec![t]);
        }
        return Ok(out);
    }
    let branches: Vec<(&[String], LeafEmit)> = match op {
        WhereOp::Not(v) => {
            let mut b = vec![(path, LeafEmit::NotRaw(v.clone()))];
            for i in 1..path.len() {
                b.push((&path[..i], LeafEmit::IsNull(true)));
            }
            if !sql_ctx.final_attr_indexed(etype, path) {
                b.push((path, LeafEmit::IsNull(true)));
            }
            b
        }
        WhereOp::IsNull(true) if path.len() > 1 => (1..=path.len())
            .map(|i| (&path[..i], LeafEmit::IsNull(true)))
            .collect(),
        WhereOp::IsNull(b) => vec![(path, LeafEmit::IsNull(*b))],
        WhereOp::Eq(v) => vec![(path, LeafEmit::Eq(vec![v.clone()]))],
        WhereOp::In(vs) => vec![(path, LeafEmit::Eq(vs.clone()))],
        WhereOp::Cmp(o, v) => vec![(path, LeafEmit::Cmp(o, v.clone()))],
        WhereOp::Like(p, ci) => vec![(path, LeafEmit::Like(p.clone(), *ci))],
        WhereOp::EntityIdStartsWith(_) => vec![],
    };
    let mut acc: RowsByEid = HashMap::new();
    for (p, emit) in branches {
        for (e, rows) in chain_rows(conn, sql_ctx, etype, p, &emit, eids).await? {
            acc.entry(e).or_default().extend(rows);
        }
    }
    Ok(acc)
}

/// Chains of triples from each of `eids` along `path` whose last segment
/// satisfies `emit`: the link triples of every hop (legacy ->ref-attr-pats)
/// and the value pattern's triple — the matched value triple, the link
/// triple for a link label, or the entity's id triple for `$isNull`
/// (legacy puts `$isNull` on the id attr, instaql.clj ->where-cond-attr-pats).
async fn chain_rows(
    conn: &mut PgConnection,
    sql_ctx: &SqlCtx<'_>,
    etype: &str,
    path: &[String],
    emit: &LeafEmit,
    eids: &[Uuid],
) -> Result<RowsByEid> {
    // (root entity, entity reached so far, triples along the way)
    let mut frontier: Vec<(Uuid, Uuid, Vec<TripleOut>)> =
        eids.iter().map(|e| (*e, *e, vec![])).collect();
    let mut cur_etype = etype.to_string();
    let parse = |v: &Value| v.as_str().and_then(|s| Uuid::parse_str(s).ok());
    for (i, seg) in path.iter().enumerate() {
        if frontier.is_empty() {
            break;
        }
        let Ok(step) = resolve_seg(sql_ctx.attrs, &cur_etype, seg) else {
            return Ok(HashMap::new());
        };
        let mut currents: Vec<Uuid> = frontier.iter().map(|f| f.1).collect();
        currents.sort();
        currents.dedup();
        // (from entity, entity the chain continues at, triple)
        let mut found: Vec<(Uuid, Uuid, TripleOut)> = vec![];
        if i + 1 == path.len() {
            match (emit, &step) {
                (LeafEmit::IsNull(_), _) => {
                    let Some(id_attr) = sql_ctx.attrs.id_attr_of(&cur_etype) else {
                        return Ok(HashMap::new());
                    };
                    let mut qb = select_triples(sql_ctx.app_id, id_attr.id);
                    qb.push(" AND t.ea AND t.entity_id = ANY(");
                    qb.push_bind(currents);
                    qb.push(") AND ");
                    match sql_ctx.push_path(&mut qb, &cur_etype, "t.entity_id", &path[i..], emit, 1)
                    {
                        Ok(r) => r?,
                        Err(MissingAttr) => return Ok(HashMap::new()),
                    }
                    for t in fetch_triples(conn, qb).await? {
                        found.push((t.e, t.e, t));
                    }
                }
                (_, PathStep::Forward(attr)) if attr.value_type == ValueType::Blob => {
                    let mut qb = select_triples(sql_ctx.app_id, attr.id);
                    qb.push(" AND t.entity_id = ANY(");
                    qb.push_bind(currents);
                    qb.push(") AND ");
                    // the comparison on this very row (it used to be an
                    // EXISTS pinned to the row by its primary key, a semi
                    // join a misestimate can turn quadratic: issue #146)
                    sql_ctx.push_blob_leaf(&mut qb, attr, Tie::Row, emit, "t")?;
                    for t in fetch_triples(conn, qb).await? {
                        found.push((t.e, t.e, t));
                    }
                }
                (_, step) => {
                    // a link label: the link triple to a matching entity
                    let (attr, forward) = match step {
                        PathStep::Forward(a) => (*a, true),
                        PathStep::Reverse(a) => (*a, false),
                    };
                    let (here, there) = if forward {
                        ("t.eav AND t.entity_id", "json_uuid_to_uuid(t.value)")
                    } else {
                        ("t.vae AND json_uuid_to_uuid(t.value)", "t.entity_id")
                    };
                    let mut qb = select_triples(sql_ctx.app_id, attr.id);
                    qb.push(format!(" AND {here} = ANY("));
                    qb.push_bind(currents);
                    qb.push(")");
                    match emit {
                        LeafEmit::Eq(vals) => {
                            let uuids: Vec<Uuid> = vals.iter().filter_map(parse).collect();
                            qb.push(format!(" AND {there} = ANY("));
                            qb.push_bind(uuids);
                            qb.push(")");
                        }
                        LeafEmit::NotRaw(v) => {
                            let Some(u) = parse(v) else {
                                return Ok(HashMap::new());
                            };
                            qb.push(format!(" AND {there} != "));
                            qb.push_bind(u);
                        }
                        _ => return Ok(HashMap::new()),
                    }
                    for t in fetch_triples(conn, qb).await? {
                        let from = if forward { Some(t.e) } else { parse(&t.v) };
                        if let Some(from) = from {
                            found.push((from, from, t));
                        }
                    }
                }
            }
        } else {
            // a hop through a link; the rest of the path must hold from its
            // far end
            let (attr, here, there) = match &step {
                PathStep::Forward(a) if a.value_type == ValueType::Ref => {
                    (*a, "t.eav AND t.entity_id", "json_uuid_to_uuid(t.value)")
                }
                PathStep::Reverse(a) => (*a, "t.vae AND json_uuid_to_uuid(t.value)", "t.entity_id"),
                _ => return Ok(HashMap::new()),
            };
            let next = next_etype(&step);
            let mut qb = select_triples(sql_ctx.app_id, attr.id);
            qb.push(format!(" AND {here} = ANY("));
            qb.push_bind(currents);
            qb.push(") AND ");
            match sql_ctx.push_path(&mut qb, &next, there, &path[i + 1..], emit, 1) {
                Ok(r) => r?,
                Err(MissingAttr) => return Ok(HashMap::new()),
            }
            let forward = matches!(step, PathStep::Forward(_));
            for t in fetch_triples(conn, qb).await? {
                let ends = if forward {
                    parse(&t.v).map(|to| (t.e, to))
                } else {
                    parse(&t.v).map(|from| (from, t.e))
                };
                if let Some((from, to)) = ends {
                    found.push((from, to, t));
                }
            }
            cur_etype = next;
        }
        let mut by_current: HashMap<Uuid, Vec<usize>> = HashMap::new();
        for (idx, f) in frontier.iter().enumerate() {
            by_current.entry(f.1).or_default().push(idx);
        }
        let mut advanced = vec![];
        for (from, to, t) in found {
            for idx in by_current.get(&from).into_iter().flatten() {
                let (root, _, chain) = &frontier[*idx];
                let mut chain = chain.clone();
                chain.push(t.clone());
                advanced.push((*root, to, chain));
            }
        }
        frontier = advanced;
    }
    let mut out: RowsByEid = HashMap::new();
    for (root, _, chain) in frontier {
        let rows = out.entry(root).or_default();
        if rows.len() < MAX_WHERE_ROWS {
            rows.push(chain);
        }
    }
    Ok(out)
}

/// `SELECT <triple cols> FROM triples t WHERE t.app_id = .. AND t.attr_id = ..`
fn select_triples(app_id: Uuid, attr_id: Uuid) -> QueryBuilder<'static, Postgres> {
    let mut qb = QueryBuilder::new(
        "SELECT t.entity_id, t.attr_id, t.value, t.created_at FROM triples t WHERE t.app_id = ",
    );
    qb.push_bind(app_id);
    qb.push(" AND t.attr_id = ");
    qb.push_bind(attr_id);
    qb
}

async fn fetch_triples(
    conn: &mut PgConnection,
    mut qb: QueryBuilder<'_, Postgres>,
) -> Result<Vec<TripleOut>> {
    // a stable order keeps the result hash (and so refresh suppression)
    // independent of the plan
    qb.push(" ORDER BY t.entity_id, t.value_md5");
    let rows = qb.build().fetch_all(&mut *conn).await?;
    Ok(rows
        .iter()
        .map(|row| TripleOut {
            e: row.get("entity_id"),
            a: row.get("attr_id"),
            v: row.get("value"),
            t: row.get::<Option<i64>, _>("created_at").unwrap_or(0),
        })
        .collect())
}

#[cfg(test)]
mod in_order_tests {
    use super::legacy_in_order;
    use serde_json::json;

    #[test]
    fn dollar_in_uses_legacy_set_iteration_order() {
        // `#{"2024-13-45" true}` iterates `true` first: Boolean.hashCode is
        // 1231, while the string's Clojure hasheq is
        // Murmur3.hashInt("2024-13-45".hashCode()) = 0x5058ac5a.
        assert_eq!(
            legacy_in_order(&[json!("2024-13-45"), json!(true)]),
            vec![json!(true), json!("2024-13-45")]
        );
        // The set conversion ignores request order and dedupes.
        assert_eq!(
            legacy_in_order(&[json!(true), json!("2024-13-45"), json!(true)]),
            vec![json!(true), json!("2024-13-45")]
        );
    }

    #[test]
    fn integers_past_the_long_range_hash_as_java_bigintegers() {
        // Jackson reads these as java.math.BigInteger; Numbers.hasheq falls
        // back to BigInteger.hashCode for them (not Double.hashCode)
        for (token, hash) in [
            ("100000000000000000000", 1882487352),
            ("9223372036854775808", -2147483648),
            ("-9223372036854775809", 2147483647),
            ("18446744073709551617", 962),
        ] {
            let v: serde_json::Value = serde_json::from_str(token).unwrap();
            assert_eq!(super::clojure_hasheq(&v), hash, "{token}");
        }
        // core fuzz seeds 128236 / 128211: legacy's date `$in` set iterates
        // the BigInteger before the string, so its error names the number
        let big: serde_json::Value = serde_json::from_str("100000000000000000000").unwrap();
        for s in ["2024-06-15T10:00:00+19:00", "2024-06-15T10:00:00 PST"] {
            assert_eq!(
                legacy_in_order(&[json!(s), big.clone()]),
                vec![big.clone(), json!(s)]
            );
        }
    }
}

#[cfg(test)]
mod date_millis_tests {
    use super::{epoch_millis, epoch_millis_sql_text};
    use serde_json::Number;

    fn num(text: &str) -> Number {
        serde_json::from_str(text).unwrap()
    }

    #[test]
    fn where_numbers_are_long_millis_like_legacy() {
        assert_eq!(epoch_millis(&num("1718445600000")), Some(1718445600000));
        // a double truncates toward zero
        assert_eq!(epoch_millis(&num("1.5")), Some(1));
        assert_eq!(epoch_millis(&num("-0.5")), Some(0));
        assert_eq!(epoch_millis(&num("1e3")), Some(1000));
        assert_eq!(epoch_millis(&num("9223372036854775807")), Some(i64::MAX));
        // past the long range: refused (legacy's validation error)
        assert_eq!(epoch_millis(&num("9223372036854775808")), None);
        assert_eq!(epoch_millis(&num("100000000000000000000")), None);
        assert_eq!(epoch_millis(&num("1e19")), None);
        // the doubles 2^63 and -2^63 are the ends of legacy's range (the
        // cast saturates), the next ones past them are refused
        assert_eq!(epoch_millis(&num("9223372036854775807.0")), Some(i64::MAX));
        assert_eq!(epoch_millis(&num("9223372036854775808.0")), Some(i64::MAX));
        assert_eq!(epoch_millis(&num("-9223372036854775808.0")), Some(i64::MIN));
        assert_eq!(epoch_millis(&num("9223372036854777856.0")), None);
        assert_eq!(epoch_millis(&num("-9223372036854777856.0")), None);
    }

    #[test]
    fn millis_print_as_exact_timestamps() {
        assert_eq!(epoch_millis_sql_text(0), "1970-01-01 00:00:00.000000000+00");
        assert_eq!(
            epoch_millis_sql_text(-1),
            "1969-12-31 23:59:59.999000000+00"
        );
        assert_eq!(
            epoch_millis_sql_text(253402300799999),
            "9999-12-31 23:59:59.999000000+00"
        );
        assert_eq!(
            epoch_millis_sql_text(8640000000000000),
            "275760-09-13 00:00:00.000000000+00"
        );
        assert_eq!(
            epoch_millis_sql_text(-62135596800000),
            "0001-01-01 00:00:00.000000000+00"
        );
        assert_eq!(
            epoch_millis_sql_text(-62135596800001),
            "0001-12-31 23:59:59.999000000+00 BC"
        );
        assert_eq!(
            epoch_millis_sql_text(1718445600123),
            "2024-06-15 10:00:00.123000000+00"
        );
        // the extremes print (Postgres then refuses them as out of range)
        assert!(epoch_millis_sql_text(i64::MAX).starts_with("292278994-08-17"));
        assert!(epoch_millis_sql_text(i64::MIN).ends_with(" BC"));
    }
}
