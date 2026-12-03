//! Issue #146: where filters must not depend on Postgres row estimates.
//!
//! sqlx caches prepared statements per connection, and after five
//! executions Postgres may switch a statement to its generic plan, which
//! estimates ~1 row for every `(app_id, attr_id)` scan of `triples`. A where
//! leaf compiled as a correlated `EXISTS` was pulled up into a semi join, and
//! with that estimate the planner picked a nested loop whose inner side
//! rescanned the whole attr for every entity: N×N rows (1.3 s at 2k rows,
//! 15 s at 8k). This test seeds a few thousand entities, forces the generic
//! plan (`plan_cache_mode = force_generic_plan`), runs where queries of every
//! shape through the real query path, and reads the plan of every statement
//! it executed from `auto_explain` (EXPLAIN ANALYZE, sent back as NOTICEs).
//! It asserts on row counts, not timings: no scan of `triples` may be
//! re-executed per row with more than a handful of rows per loop, and no
//! nested loop may use a join filter over a rescanned inner side. The same
//! queries must return the same results under generic and custom plans, and
//! the results expected from the seed.

mod common;

use std::collections::BTreeSet;
use std::fmt::Debug;
use std::sync::{Arc, Mutex};

use common::*;
use instant_core::instaql::{query, QueryCtx, QueryResult};
use serde_json::{json, Value};
use sqlx::{Connection, PgConnection};
use tracing::field::{Field, Visit};
use tracing::span;
use uuid::Uuid;

const N: usize = 2000;
const OWNERS: usize = 20;

// ---------------------------------------------------------------------------
// auto_explain capture

/// Collects the messages of Postgres NOTICEs, which sqlx re-emits as
/// tracing events with target `sqlx::postgres::notice`.
struct NoticeCapture(Arc<Mutex<Vec<String>>>);

struct MessageVisitor(Option<String>);

impl Visit for MessageVisitor {
    fn record_str(&mut self, field: &Field, value: &str) {
        if field.name() == "message" {
            self.0 = Some(value.to_string());
        }
    }
    fn record_debug(&mut self, field: &Field, value: &dyn Debug) {
        if field.name() == "message" && self.0.is_none() {
            self.0 = Some(format!("{value:?}"));
        }
    }
}

impl tracing::Subscriber for NoticeCapture {
    fn enabled(&self, metadata: &tracing::Metadata<'_>) -> bool {
        metadata.target() == "sqlx::postgres::notice"
    }
    fn new_span(&self, _: &span::Attributes<'_>) -> span::Id {
        span::Id::from_u64(1)
    }
    fn record(&self, _: &span::Id, _: &span::Record<'_>) {}
    fn record_follows_from(&self, _: &span::Id, _: &span::Id) {}
    fn event(&self, event: &tracing::Event<'_>) {
        let mut v = MessageVisitor(None);
        event.record(&mut v);
        if let Some(m) = v.0 {
            self.0.lock().unwrap().push(m);
        }
    }
    fn enter(&self, _: &span::Id) {}
    fn exit(&self, _: &span::Id) {}
}

/// The JSON plans auto_explain reported (`duration: .. ms  plan:\n{...}`).
fn take_plans(buf: &Arc<Mutex<Vec<String>>>) -> Vec<Value> {
    let msgs = std::mem::take(&mut *buf.lock().unwrap());
    msgs.iter()
        .filter_map(|m| {
            let i = m.find("plan:")?;
            let j = i + m[i..].find('{')?;
            serde_json::from_str::<Value>(&m[j..]).ok()
        })
        .collect()
}

fn num(node: &Value, key: &str) -> f64 {
    node.get(key).and_then(|v| v.as_f64()).unwrap_or(0.0)
}

/// One line per plan node, for failure messages and PR evidence.
fn plan_text(node: &Value, depth: usize, out: &mut String) {
    let mut line = format!(
        "{:indent$}{}",
        "",
        node["Node Type"].as_str().unwrap_or("?"),
        indent = depth * 2
    );
    if let Some(r) = node.get("Parent Relationship").and_then(|v| v.as_str()) {
        line.push_str(&format!(" <{r}>"));
    }
    if let Some(r) = node.get("Relation Name").and_then(|v| v.as_str()) {
        line.push_str(&format!(" on {r}"));
        if let Some(a) = node.get("Alias").and_then(|v| v.as_str()) {
            line.push_str(&format!(" {a}"));
        }
    }
    if let Some(i) = node.get("Index Name").and_then(|v| v.as_str()) {
        line.push_str(&format!(" using {i}"));
    }
    line.push_str(&format!(
        " (rows={} loops={}",
        num(node, "Actual Rows"),
        num(node, "Actual Loops")
    ));
    for k in [
        "Rows Removed by Filter",
        "Rows Removed by Join Filter",
        "Rows Removed by Index Recheck",
    ] {
        if node.get(k).is_some() {
            line.push_str(&format!(
                " {}={}",
                k.trim_start_matches("Rows "),
                num(node, k)
            ));
        }
    }
    line.push(')');
    for k in [
        "Join Filter",
        "Filter",
        "Index Cond",
        "Hash Cond",
        "Subplan Name",
    ] {
        if let Some(c) = node.get(k).and_then(|v| v.as_str()) {
            let c: String = c.chars().take(160).collect();
            line.push_str(&format!(" [{k}: {c}]"));
        }
    }
    out.push_str(&line);
    out.push('\n');
    for child in node["Plans"].as_array().into_iter().flatten() {
        plan_text(child, depth + 1, out);
    }
}

/// Rows read by scans of `triples` that ran more than once (a scan re-run
/// per outer row), and the nested loops that filtered a rescanned inner side
/// with a join filter: the issue #146 shape.
fn rescans(node: &Value, work: &mut f64, offenders: &mut Vec<String>) {
    let loops = num(node, "Actual Loops");
    if node.get("Relation Name").and_then(|v| v.as_str()) == Some("triples") && loops > 1.0 {
        let per_loop = num(node, "Actual Rows")
            + num(node, "Rows Removed by Filter")
            + num(node, "Rows Removed by Index Recheck");
        *work += per_loop * loops;
    }
    if node["Node Type"] == "Nested Loop" && node.get("Join Filter").is_some() {
        if let Some(inner) = node["Plans"].as_array().and_then(|p| p.get(1)) {
            if num(inner, "Actual Loops") > 1.0 {
                offenders.push(format!(
                    "Nested Loop with Join Filter {} over an inner side run {} times",
                    node["Join Filter"],
                    num(inner, "Actual Loops")
                ));
            }
        }
    }
    for child in node["Plans"].as_array().into_iter().flatten() {
        rescans(child, work, offenders);
    }
}

// ---------------------------------------------------------------------------
// fixture

struct Seed {
    app: Uuid,
    items: Vec<Uuid>,
    owners: Vec<Uuid>,
    ghost: Uuid,
}

fn blob(id: Uuid, etype: &str, label: &str, unique: bool, index: bool, cdt: Option<&str>) -> Value {
    let mut attr = json!({
        "id": id,
        "forward-identity": [Uuid::new_v4(), etype, label],
        "value-type": "blob", "cardinality": "one",
        "unique?": unique, "index?": index
    });
    if let Some(c) = cdt {
        attr["checked-data-type"] = json!(c);
    }
    json!(["add-attr", attr])
}

/// items (N): id, tag `t-{i%100}` (plain), name `item-{i}` (unique indexed
/// string), num i (indexed number), note on even items (plain), owner (link
/// to owners[i % OWNERS], reverse `items`). owners: id, name `owner-{k}`.
/// One id-less entity with only `tag = ghost-tag`.
async fn seed(pool: &sqlx::PgPool) -> Seed {
    let app = mk_app(pool).await;
    let [items_id, tag, name, numa, note, owner, owners_id, owners_name] =
        [(); 8].map(|_| Uuid::new_v4());
    transact_json(
        pool,
        app,
        json!([
            blob(items_id, "items", "id", true, false, None),
            blob(tag, "items", "tag", false, false, None),
            blob(name, "items", "name", true, true, Some("string")),
            blob(numa, "items", "num", false, true, Some("number")),
            blob(note, "items", "note", false, false, None),
            blob(owners_id, "owners", "id", true, false, None),
            blob(owners_name, "owners", "name", false, false, None),
            ["add-attr", {
                "id": owner,
                "forward-identity": [Uuid::new_v4(), "items", "owner"],
                "reverse-identity": [Uuid::new_v4(), "owners", "items"],
                "value-type": "ref", "cardinality": "one", "unique?": false, "index?": false
            }]
        ]),
    )
    .await
    .unwrap();

    let owners: Vec<Uuid> = (0..OWNERS).map(|_| Uuid::new_v4()).collect();
    let mut steps = vec![];
    for (k, o) in owners.iter().enumerate() {
        steps.push(json!(["add-triple", o, owners_id, o]));
        steps.push(json!(["add-triple", o, owners_name, format!("owner-{k}")]));
    }
    transact_json(pool, app, Value::Array(steps)).await.unwrap();

    let items: Vec<Uuid> = (0..N).map(|_| Uuid::new_v4()).collect();
    for chunk in items.chunks(200).enumerate() {
        let (c, ids) = chunk;
        let mut steps = vec![];
        for (j, e) in ids.iter().enumerate() {
            let i = c * 200 + j;
            steps.push(json!(["add-triple", e, items_id, e]));
            steps.push(json!(["add-triple", e, tag, format!("t-{}", i % 100)]));
            steps.push(json!(["add-triple", e, name, format!("item-{i}")]));
            steps.push(json!(["add-triple", e, numa, i]));
            if i % 2 == 0 {
                steps.push(json!(["add-triple", e, note, "n"]));
            }
            steps.push(json!(["add-triple", e, owner, owners[i % OWNERS]]));
        }
        transact_json(pool, app, Value::Array(steps)).await.unwrap();
    }
    let ghost = Uuid::new_v4();
    transact_json(pool, app, json!([["add-triple", ghost, tag, "ghost-tag"]]))
        .await
        .unwrap();

    // Other apps and attrs, so the table-wide statistics look like a shared
    // server's: many apps, many attrs, so a generic plan's estimate for one
    // (app_id, attr_id) is ~1 row (the reporter's case: 38k triples, 107
    // apps, 304 attrs).
    for _ in 0..40 {
        let other = mk_app(pool).await;
        let mut steps = vec![];
        let attrs: Vec<Uuid> = (0..4).map(|_| Uuid::new_v4()).collect();
        for (j, a) in attrs.iter().enumerate() {
            steps.push(blob(*a, "noise", &format!("a{j}"), false, false, None));
        }
        transact_json(pool, other, Value::Array(steps))
            .await
            .unwrap();
        let mut steps = vec![];
        for _ in 0..5 {
            let e = Uuid::new_v4();
            for a in &attrs {
                steps.push(json!(["add-triple", e, a, "x"]));
            }
        }
        transact_json(pool, other, Value::Array(steps))
            .await
            .unwrap();
    }
    sqlx::query("ANALYZE triples").execute(pool).await.unwrap();
    Seed {
        app,
        items,
        owners,
        ghost,
    }
}

fn eids(res: &QueryResult) -> Vec<Uuid> {
    res.forms[0].entities.iter().map(|e| e.eid).collect()
}

fn set(v: impl IntoIterator<Item = Uuid>) -> BTreeSet<Uuid> {
    v.into_iter().collect()
}

#[tokio::test]
async fn where_filters_never_rescan_triples_per_row() {
    let pool = pool().await;
    let s = seed(&pool).await;
    let attrs = attrs_of(&pool, s.app).await;
    let ctx = QueryCtx {
        app_id: s.app,
        attrs: &attrs,
        admin: true,
    };
    let items = |pred: &dyn Fn(usize) -> bool| -> BTreeSet<Uuid> {
        set((0..N).filter(|i| pred(*i)).map(|i| s.items[i]))
    };

    // (name, query, check)
    type Check<'a> = Box<dyn Fn(&QueryResult) + 'a>;
    let expect_items = |want: BTreeSet<Uuid>| -> Check {
        Box::new(move |res: &QueryResult| assert_eq!(set(eids(res)), want))
    };
    let mut with_ghost = items(&|i| i % 100 != 1);
    with_ghost.insert(s.ghost);
    let cases: Vec<(&str, Value, Check)> = vec![
        (
            "top-level eq, no match (the issue's query)",
            json!({"items": {"$": {"where": {"tag": "does-not-exist"}}}}),
            expect_items(set([])),
        ),
        (
            "top-level eq, plain attr",
            json!({"items": {"$": {"where": {"tag": "t-7"}}}}),
            expect_items(items(&|i| i % 100 == 7)),
        ),
        (
            "top-level eq, unique indexed string",
            json!({"items": {"$": {"where": {"name": "item-42"}}}}),
            expect_items(items(&|i| i == 42)),
        ),
        (
            "top-level eq, indexed number",
            json!({"items": {"$": {"where": {"num": 42}}}}),
            expect_items(items(&|i| i == 42)),
        ),
        (
            "top-level eq on id",
            json!({"items": {"$": {"where": {"id": s.items[9]}}}}),
            expect_items(items(&|i| i == 9)),
        ),
        (
            "comparison",
            json!({"items": {"$": {"where": {"num": {"$gt": 1990}}}}}),
            expect_items(items(&|i| i > 1990)),
        ),
        (
            "$in",
            json!({"items": {"$": {"where": {"tag": {"$in": ["t-1", "t-2"]}}}}}),
            expect_items(items(&|i| i % 100 == 1 || i % 100 == 2)),
        ),
        (
            "$not (an id-less entity matches through its tag)",
            json!({"items": {"$": {"where": {"tag": {"$not": "t-1"}}}}}),
            expect_items(with_ghost),
        ),
        (
            "id-less entity",
            json!({"items": {"$": {"where": {"tag": "ghost-tag"}}}}),
            expect_items(set([s.ghost])),
        ),
        (
            "$isNull true",
            json!({"items": {"$": {"where": {"note": {"$isNull": true}}}}}),
            expect_items(items(&|i| i % 2 == 1)),
        ),
        (
            "$isNull false",
            json!({"items": {"$": {"where": {"note": {"$isNull": false}}}}}),
            expect_items(items(&|i| i % 2 == 0)),
        ),
        (
            "or",
            json!({"items": {"$": {"where": {"or": [{"tag": "t-1"}, {"num": 5}]}}}}),
            expect_items(items(&|i| i % 100 == 1 || i == 5)),
        ),
        (
            "nested path through a forward link",
            json!({"items": {"$": {"where": {"owner.name": "owner-3"}}}}),
            expect_items(items(&|i| i % OWNERS == 3)),
        ),
        (
            "link leaf",
            json!({"items": {"$": {"where": {"owner": s.owners[3]}}}}),
            expect_items(items(&|i| i % OWNERS == 3)),
        ),
        (
            "nested path through a reverse link",
            json!({"owners": {"$": {"where": {"items.tag": "t-7"}}}}),
            Box::new(|res: &QueryResult| assert_eq!(set(eids(res)), set([s.owners[7]]))),
        ),
        (
            "and with a NOT through a link",
            json!({"items": {"$": {"where": {"and": [
                {"tag": "t-7"},
                {"owner.name": {"$not": "owner-3"}}
            ]}}}}),
            expect_items(items(&|i| i % 100 == 7)),
        ),
        (
            "NOT through a link excludes",
            json!({"items": {"$": {"where": {"owner.name": {"$not": "owner-3"}}}}}),
            expect_items(items(&|i| i % OWNERS != 3)),
        ),
        (
            "aggregate",
            json!({"items": {"$": {"aggregate": "count", "where": {"tag": "t-7"}}}}),
            Box::new(|res: &QueryResult| assert_eq!(res.forms[0].aggregate, Some(20))),
        ),
        (
            "paginated + ordered + cursors",
            json!({"items": {"$": {"where": {"tag": "t-7"}, "order": {"num": "asc"}, "first": 5}}}),
            Box::new(|res: &QueryResult| {
                let want: Vec<Uuid> = [7, 107, 207, 307, 407]
                    .iter()
                    .map(|i| s.items[*i])
                    .collect();
                assert_eq!(eids(res), want);
                let pi = res.forms[0].page_info.as_ref().unwrap();
                assert!(pi.has_next_page && !pi.has_previous_page);
            }),
        ),
        (
            "ordered by an attr, no where",
            json!({"items": {"$": {"order": {"num": "desc"}, "first": 3}}}),
            Box::new(|res: &QueryResult| {
                let want: Vec<Uuid> = [1999, 1998, 1997].iter().map(|i| s.items[*i]).collect();
                assert_eq!(eids(res), want);
                let pi = res.forms[0].page_info.as_ref().unwrap();
                assert!(pi.has_next_page && !pi.has_previous_page);
            }),
        ),
        (
            "ordered by an attr, last page",
            json!({"items": {"$": {"order": {"num": "desc"}, "last": 3}}}),
            Box::new(|res: &QueryResult| {
                let want: Vec<Uuid> = [2, 1, 0].iter().map(|i| s.items[*i]).collect();
                assert_eq!(eids(res), want);
                let pi = res.forms[0].page_info.as_ref().unwrap();
                assert!(!pi.has_next_page && pi.has_previous_page);
            }),
        ),
        (
            "child form where",
            json!({"owners": {"items": {"$": {"where": {"tag": "t-7"}}}}}),
            Box::new(|res: &QueryResult| {
                let form = &res.forms[0];
                assert_eq!(form.entities.len(), OWNERS);
                for (k, o) in s.owners.iter().enumerate() {
                    let node = form.entities.iter().find(|e| e.eid == *o).unwrap();
                    let kids = set(node.children[0].entities.iter().map(|e| e.eid));
                    let want = items(&|i| i % OWNERS == k && i % 100 == 7);
                    assert_eq!(kids, want, "children of owner-{k}");
                }
            }),
        ),
    ];

    let buf = Arc::new(Mutex::new(vec![]));
    let _guard = tracing::subscriber::set_default(NoticeCapture(buf.clone()));
    let mut conn = PgConnection::connect(&db_url()).await.unwrap();
    for stmt in [
        "LOAD 'auto_explain'",
        "SET auto_explain.log_min_duration = 0",
        "SET auto_explain.log_analyze = on",
        "SET auto_explain.log_timing = off",
        "SET auto_explain.log_format = json",
        "SET auto_explain.log_level = notice",
        "SET client_min_messages = notice",
    ] {
        sqlx::query(stmt).execute(&mut conn).await.unwrap();
    }

    let mut failures = vec![];
    let mut evidence = String::new();
    for (name, q, check) in &cases {
        let mut results = vec![];
        for mode in ["force_generic_plan", "force_custom_plan"] {
            sqlx::query(&format!("SET plan_cache_mode = {mode}"))
                .execute(&mut conn)
                .await
                .unwrap();
            take_plans(&buf);
            let res = query(&mut conn, &ctx, q).await.unwrap();
            let plans = take_plans(&buf);
            assert!(
                !plans.is_empty(),
                "auto_explain reported no plans for {name}: is it loaded?"
            );
            check(&res);
            results.push(res.to_ws_result());
            for plan in &plans {
                let mut work = 0.0;
                let mut offenders = vec![];
                rescans(&plan["Plan"], &mut work, &mut offenders);
                let mut text = String::new();
                plan_text(&plan["Plan"], 1, &mut text);
                if mode == "force_generic_plan" {
                    evidence.push_str(&format!("-- {name} [{mode}]\n{text}"));
                }
                // A per-row lookup (one row per outer entity) reads ~N rows;
                // a rescan of the attr per entity reads ~N² (4,000,000 here).
                if work > 4.0 * N as f64 || !offenders.is_empty() {
                    failures.push(format!(
                        "{name} [{mode}]: {work} rows read by re-executed triples scans{}\n{}\n{text}",
                        offenders
                            .iter()
                            .map(|o| format!("\n  {o}"))
                            .collect::<String>(),
                        plan["Query Text"].as_str().unwrap_or("")
                    ));
                }
            }
        }
        assert_eq!(
            results[0], results[1],
            "{name}: generic and custom plans returned different results"
        );
    }
    if std::env::var("WHERE_PLAN_EVIDENCE").is_ok() {
        eprintln!("{evidence}");
    }
    assert!(failures.is_empty(), "{}", failures.join("\n\n"));
}
