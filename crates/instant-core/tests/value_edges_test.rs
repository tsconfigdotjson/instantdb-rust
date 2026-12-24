//! Extreme JSON numbers round-trip through a transact and a query exactly as
//! Postgres stores them (legacy parses integers as Long / BigInteger, so an
//! integer token keeps every digit). Before serde_json's
//! `arbitrary_precision`, `Number.MAX_VALUE` came back from Postgres as a
//! 309-digit integer that the f64 parser rejected ("number out of range"),
//! which panicked every query and refresh reading it, and integers past
//! 2^64 lost digits. The differential fuzz's value-edge battery
//! (scripts/differential/value-edges.mjs) compares the same values against
//! the legacy server at the wire level.

mod common;

use common::*;
use instant_core::instaql::{query, QueryCtx};
use serde_json::{json, Value};
use std::collections::HashMap;
use uuid::Uuid;

/// A step value parsed from raw JSON text, as a socket / HTTP frame is.
fn raw(text: &str) -> Value {
    instant_core::client_json::parse_client_json(text).unwrap()
}

#[tokio::test]
async fn extreme_numbers_round_trip_exactly() {
    let pool = pool().await;
    let app = mk_app(&pool).await;
    let (id_attr, num_attr, any_attr) = (Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4());
    let blob = |id: Uuid, label: &str, index: bool, cdt: Option<&str>| {
        let mut a = json!({
            "id": id, "forward-identity": [Uuid::new_v4(), "vedge", label],
            "value-type": "blob", "cardinality": "one", "unique?": label == "id", "index?": index
        });
        if let Some(c) = cdt {
            a["checked-data-type"] = json!(c);
        }
        json!(["add-attr", a])
    };
    transact_json(
        &pool,
        app,
        json!([
            blob(id_attr, "id", true, None),
            blob(num_attr, "num", true, Some("number")),
            blob(any_attr, "any", false, None),
        ]),
    )
    .await
    .unwrap();

    let max = format!("17976931348623157{}", "0".repeat(292));
    // (what the client sends, what Postgres keeps and every read returns)
    let cases: Vec<(&str, String)> = vec![
        ("1.7976931348623157e308", max.clone()),
        ("-1.7976931348623157e+308", format!("-{max}")),
        ("18446744073709551617", "18446744073709551617".into()),
        (
            "123456789012345678901234567890",
            "123456789012345678901234567890".into(),
        ),
        ("1e+21", "1000000000000000000000".into()),
        ("100000000000000000000", "100000000000000000000".into()),
        ("9007199254740993", "9007199254740993".into()),
        ("-0", "0".into()),
        ("5.0", "5.0".into()),
        ("1e-7", "0.0000001".into()),
        ("0.30000000000000004", "0.30000000000000004".into()),
        // float tokens read as doubles, stored with legacy's numeric scale
        ("1E2", "100.0".into()),
        ("12345678.0", "12345678".into()),
        ("1e-400", "0.0".into()),
        ("0.1000000000000000055511151231257827", "0.1".into()),
    ];
    let mut want: HashMap<Uuid, (Uuid, String)> = HashMap::new();
    for (text, stored) in &cases {
        for attr in [num_attr, any_attr] {
            let e = Uuid::new_v4();
            let steps = format!(
                r#"[["add-triple","{e}","{id_attr}","{e}"],["add-triple","{e}","{attr}",{text}]]"#
            );
            transact_json(&pool, app, raw(&steps)).await.unwrap();
            want.insert(e, (attr, stored.clone()));
        }
    }

    let attrs = attrs_of(&pool, app).await;
    let ctx = QueryCtx {
        app_id: app,
        attrs: &attrs,
        admin: true,
    };
    let mut conn = pool.acquire().await.unwrap();
    let res = query(&mut conn, &ctx, &json!({"vedge": {}})).await.unwrap();
    let mut got: HashMap<Uuid, (Uuid, String)> = HashMap::new();
    for ent in &res.forms[0].entities {
        for t in &ent.triples {
            // an entity created with an `id` triple gets a null for each
            // indexed attr it lacks (legacy triple.clj
            // indexed-null-triples): `num` on the `any` entities
            if t.a == num_attr && t.v.is_null() {
                assert_eq!(want[&t.e].0, any_attr, "only a backfilled num is null");
                continue;
            }
            if t.a != id_attr {
                assert!(
                    got.insert(t.e, (t.a, t.v.to_string())).is_none(),
                    "one value triple per entity"
                );
            }
        }
    }
    assert_eq!(got, want);

    // comparisons on a typed number attr read the same rows (the panic was
    // in this path too)
    let res = query(
        &mut conn,
        &ctx,
        &json!({"vedge": {"$": {"where": {"num": {"$gt": 1e300}}}}}),
    )
    .await
    .unwrap();
    assert_eq!(
        res.forms[0].entities.len(),
        1,
        "only MAX_VALUE is above 1e300"
    );

    // a bound past the double range compares as infinity (it used to bind
    // as 0 and match the zeros)
    let res = query(
        &mut conn,
        &ctx,
        &raw(r#"{"vedge": {"$": {"where": {"num": {"$gte": 1e400}}}}}"#),
    )
    .await
    .unwrap();
    assert_eq!(res.forms[0].entities.len(), 0);
    let res = query(
        &mut conn,
        &ctx,
        &raw(r#"{"vedge": {"$": {"where": {"num": {"$lt": -1e400}}}}}"#),
    )
    .await
    .unwrap();
    assert_eq!(res.forms[0].entities.len(), 0);

    // and a typed number attr refuses such a value with a 400, not a
    // Postgres range error
    let e = Uuid::new_v4();
    let steps = format!(
        r#"[["add-triple","{e}","{id_attr}","{e}"],["add-triple","{e}","{num_attr}",1e400]]"#
    );
    let err = transact_json(&pool, app, raw(&steps)).await.unwrap_err();
    assert_eq!(
        (err.error_type.as_str(), err.status),
        ("validation-failed", 400),
        "{err:?}"
    );
}

/// An overwrite that only changes a number's token kind is stored: jsonb
/// equality says `0.0 = 0`, but a client reads another number token, and
/// legacy (which compares `value_md5`, a hash of the text) writes it. Core
/// fuzz seed 131581 (scheduled run 49255438917): `num` written as `-0.0`,
/// then `-0`, stayed `0.0` here where legacy served `0`.
#[tokio::test]
async fn overwriting_a_number_with_an_equal_one_stores_the_new_token() {
    let pool = pool().await;
    let app = mk_app(&pool).await;
    let (id_attr, num_attr, unum_attr, any_attr) = (
        Uuid::new_v4(),
        Uuid::new_v4(),
        Uuid::new_v4(),
        Uuid::new_v4(),
    );
    let blob = |id: Uuid, label: &str, unique: bool, cdt: Option<&str>| {
        let mut a = json!({
            "id": id, "forward-identity": [Uuid::new_v4(), "vr", label],
            "value-type": "blob", "cardinality": "one", "unique?": unique, "index?": cdt.is_some()
        });
        if let Some(c) = cdt {
            a["checked-data-type"] = json!(c);
        }
        json!(["add-attr", a])
    };
    transact_json(
        &pool,
        app,
        json!([
            blob(id_attr, "id", true, None),
            blob(num_attr, "num", false, Some("number")),
            blob(unum_attr, "unum", true, Some("number")),
            blob(any_attr, "any", false, None),
        ]),
    )
    .await
    .unwrap();

    // (attr, step op, first write, overwrite, what every read returns)
    for (attr, op, first, then, want) in [
        (num_attr, "add-triple", "-0.0", "-0", "0"),
        (num_attr, "add-triple", "0", "0.0", "0.0"),
        (num_attr, "add-triple", "5.0", "5", "5"),
        (num_attr, "add-triple", "5", "5.0", "5.0"),
        (num_attr, "add-triple", "1E2", "100", "100"),
        (unum_attr, "add-triple", "7.0", "7", "7"),
        (any_attr, "add-triple", "[1,2.0]", "[1,2]", "[1,2]"),
        (
            any_attr,
            "deep-merge-triple",
            r#"{"a":{"n":5.0}}"#,
            r#"{"a":{"n":5}}"#,
            r#"{"a":{"n":5}}"#,
        ),
    ] {
        let e = Uuid::new_v4();
        let base = format!(
            r#"[["add-triple","{e}","{id_attr}","{e}"],["add-triple","{e}","{attr}",{first}]]"#
        );
        transact_json(&pool, app, raw(&base)).await.unwrap();
        let over =
            format!(r#"[["add-triple","{e}","{id_attr}","{e}"],["{op}","{e}","{attr}",{then}]]"#);
        transact_json(&pool, app, raw(&over)).await.unwrap();
        let (got,): (Value,) = sqlx::query_as(
            "SELECT value FROM triples WHERE app_id = $1 AND entity_id = $2 AND attr_id = $3",
        )
        .bind(app)
        .bind(e)
        .bind(attr)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(got.to_string(), want, "{op} {first} then {then}");
    }
}

#[tokio::test]
async fn date_where_numbers_are_whole_millis_and_null_is_refused() {
    let pool = pool().await;
    let app = mk_app(&pool).await;
    let (id_attr, date_attr) = (Uuid::new_v4(), Uuid::new_v4());
    let blob = |id: Uuid, label: &str, cdt: Option<&str>| {
        let mut a = json!({
            "id": id, "forward-identity": [Uuid::new_v4(), "vd", label],
            "value-type": "blob", "cardinality": "one", "unique?": label == "id", "index?": true
        });
        if let Some(c) = cdt {
            a["checked-data-type"] = json!(c);
        }
        json!(["add-attr", a])
    };
    transact_json(
        &pool,
        app,
        json!([
            blob(id_attr, "id", None),
            blob(date_attr, "date", Some("date"))
        ]),
    )
    .await
    .unwrap();
    // 9999-12-31T23:59:59.999Z, 2024-06-15T10:00:00.123Z, 1 ms after the
    // epoch, and the epoch
    let stored = [253402300799999i64, 1718445600123, 1, 0];
    for ms in stored {
        let e = Uuid::new_v4();
        transact_json(
            &pool,
            app,
            json!([
                ["add-triple", e, id_attr, e],
                ["add-triple", e, date_attr, ms]
            ]),
        )
        .await
        .unwrap();
    }
    let attrs = attrs_of(&pool, app).await;
    let ctx = QueryCtx {
        app_id: app,
        attrs: &attrs,
        admin: true,
    };
    let mut conn = pool.acquire().await.unwrap();
    let count = |res: &instant_core::instaql::QueryResult| res.forms[0].entities.len();
    macro_rules! run {
        ($q:expr) => {
            query(&mut conn, &ctx, &$q).await
        };
    }
    // the bound is the exact instant, like legacy's Instant/ofEpochMilli
    let res = run!(json!({"vd": {"$": {"where": {"date": 1718445600123i64}}}})).unwrap();
    assert_eq!(count(&res), 1);
    // ...while Postgres reads a stored number through
    // to_timestamp(double / 1000): at year 9999 that double is ~8 us off
    // (...59.999008), so the exact bound matches nothing, on legacy too
    let res = run!(json!({"vd": {"$": {"where": {"date": 253402300799999i64}}}})).unwrap();
    assert_eq!(count(&res), 0);
    // legacy casts a double bound to a long: 1.5 is 1 ms
    let res = run!(raw(r#"{"vd": {"$": {"where": {"date": 1.5}}}}"#)).unwrap();
    assert_eq!(count(&res), 1);
    let res = run!(raw(r#"{"vd": {"$": {"where": {"date": {"$lte": 0.5}}}}}"#)).unwrap();
    assert_eq!(
        count(&res),
        1,
        "0.5 is the epoch: only the epoch row is at or before it"
    );
    // past the long range: legacy's validation error, not a database error
    let err = run!(raw(
        r#"{"vd": {"$": {"where": {"date": {"$gt": 100000000000000000000}}}}}"#
    ))
    .unwrap_err();
    assert_eq!(err.error_type, "validation-failed");
    assert_eq!(
        err.message,
        "Validation failed for query: The data type of `vd.date` is `date`, but the query got value `100000000000000000000` of type `number`."
    );
    // up to the end of the long range a number is an instant: past
    // Postgres' range that is Postgres' own error, the same alone and in a
    // list (core fuzz seed 135073 probe 277), for the double 2^63 too
    for bound in [
        "9223372036854775807",
        "9223372036854775808.0",
        r#"{"$in": [9223372036854775807, 0.0]}"#,
        r#"{"$in": [-9223372036854775808, 0]}"#,
    ] {
        let err = run!(raw(&format!(
            r#"{{"vd": {{"$": {{"where": {{"date": {bound}}}}}}}}}"#
        )))
        .unwrap_err();
        assert_eq!(err.error_type, "sql-exception", "{bound}");
        assert_eq!(
            err.message, "SQL Exception: datetime-field-overflow",
            "{bound}"
        );
    }
    // a bare null where value fails legacy's where spec
    let err = run!(json!({"vd": {"$": {"where": {"date": null}}}})).unwrap_err();
    assert_eq!(err.error_type, "validation-failed");
    assert_eq!(err.message, "Validation failed for coerced-query");
    // an operator value the spec refuses names legacy's predicate
    let err = run!(json!({"vd": {"$": {"where": {"date": {"$ne": null}}}}})).unwrap_err();
    assert_eq!(err.message, "Validation failed for coerced-query");
    assert_eq!(
        err.hint.as_ref().unwrap()["errors"][0]["expected"],
        "instant.db.instaql/where-value-valid?"
    );
}

/// Legacy backfills `null` rows for an entity's indexed attrs only in the
/// statement that writes its `id` triple (triple.clj indexed-null-triples
/// joins the inserts on the `id` ident). A lookup on another unique attr
/// that creates the entity writes no id triple, so no null rows: a query
/// reading that entity shows only the values written (value-edge battery,
/// `lookup unum raw 18446744073709551616`).
#[tokio::test]
async fn lookup_created_entities_get_no_null_rows() {
    let pool = pool().await;
    let app = mk_app(&pool).await;
    let (id_attr, unum, str_attr, any) = (
        Uuid::new_v4(),
        Uuid::new_v4(),
        Uuid::new_v4(),
        Uuid::new_v4(),
    );
    let blob = |id: Uuid, label: &str, unique: bool, index: bool| {
        json!(["add-attr", {
            "id": id, "forward-identity": [Uuid::new_v4(), "lk", label],
            "value-type": "blob", "cardinality": "one", "unique?": unique, "index?": index
        }])
    };
    transact_json(
        &pool,
        app,
        json!([
            blob(id_attr, "id", true, true),
            blob(unum, "unum", true, true),
            blob(str_attr, "str", false, true),
            blob(any, "any", false, false),
        ]),
    )
    .await
    .unwrap();
    transact_json(&pool, app, json!([["add-triple", [unum, 7], any, "via 7"]]))
        .await
        .unwrap();
    let rows: Vec<(Uuid, Value)> = sqlx::query_as(
        "SELECT attr_id, value FROM triples WHERE app_id = $1 AND entity_id = \
         (SELECT entity_id FROM triples WHERE app_id = $1 AND attr_id = $2)",
    )
    .bind(app)
    .bind(unum)
    .fetch_all(&pool)
    .await
    .unwrap();
    let mut attrs: Vec<Uuid> = rows.iter().map(|(a, _)| *a).collect();
    attrs.sort();
    let mut want = vec![unum, any];
    want.sort();
    assert_eq!(
        attrs, want,
        "only the lookup value and the written value: {rows:?}"
    );

    // writing the entity's id triple later backfills its indexed nulls
    let e: (Uuid,) =
        sqlx::query_as("SELECT entity_id FROM triples WHERE app_id = $1 AND attr_id = $2")
            .bind(app)
            .bind(unum)
            .fetch_one(&pool)
            .await
            .unwrap();
    transact_json(&pool, app, json!([["add-triple", e.0, id_attr, e.0]]))
        .await
        .unwrap();
    let (nulls,): (i64,) = sqlx::query_as(
        "SELECT count(*) FROM triples WHERE app_id = $1 AND entity_id = $2 AND attr_id = $3 AND value = 'null'::jsonb",
    )
    .bind(app)
    .bind(e.0)
    .bind(str_attr)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(nulls, 1);
}

/// Legacy compares a string bound against the jsonb value itself
/// (datalog.clj data-type-comparison: no extract function for a string
/// comparator), where a stored `null` sorts below every string: `$lt` /
/// `$lte` match the attr's null rows, `$gt` / `$gte` never do (value-edge
/// battery, seeded `where str $lte "%"`).
#[tokio::test]
async fn string_comparators_order_null_below_every_string() {
    let pool = pool().await;
    let app = mk_app(&pool).await;
    let (id_attr, str_attr) = (Uuid::new_v4(), Uuid::new_v4());
    let blob = |id: Uuid, label: &str, cdt: Option<&str>| {
        let mut a = json!({
            "id": id, "forward-identity": [Uuid::new_v4(), "vs", label],
            "value-type": "blob", "cardinality": "one", "unique?": label == "id", "index?": true
        });
        if let Some(c) = cdt {
            a["checked-data-type"] = json!(c);
        }
        json!(["add-attr", a])
    };
    transact_json(
        &pool,
        app,
        json!([
            blob(id_attr, "id", None),
            blob(str_attr, "str", Some("string"))
        ]),
    )
    .await
    .unwrap();
    let mut ids = HashMap::new();
    for v in [json!("b"), json!("a"), Value::Null] {
        let e = Uuid::new_v4();
        transact_json(
            &pool,
            app,
            json!([
                ["add-triple", e, id_attr, e],
                ["add-triple", e, str_attr, v.clone()]
            ]),
        )
        .await
        .unwrap();
        ids.insert(e, v);
    }
    let attrs = attrs_of(&pool, app).await;
    let ctx = QueryCtx {
        app_id: app,
        attrs: &attrs,
        admin: true,
    };
    let mut conn = pool.acquire().await.unwrap();
    let matched = |res: instant_core::instaql::QueryResult| {
        let mut vs: Vec<String> = res.forms[0]
            .entities
            .iter()
            .map(|ent| ids[&ent.triples[0].e].to_string())
            .collect();
        vs.sort();
        vs
    };
    for (op, bound, want) in [
        ("$lte", "a", vec!["\"a\"", "null"]),
        ("$lt", "0", vec!["null"]),
        ("$gt", "a", vec!["\"b\""]),
        ("$gte", "a", vec!["\"a\"", "\"b\""]),
    ] {
        let res = query(
            &mut conn,
            &ctx,
            &json!({"vs": {"$": {"where": {"str": {op: bound}}}}}),
        )
        .await
        .unwrap();
        assert_eq!(matched(res), want, "{op} {bound}");
    }
}

/// A page's has-next / has-previous check compares its edge row's stored
/// value through the same extract function as every row, as legacy's
/// in-SQL check does: the number date 8640000000000001 reads through
/// `to_timestamp(double / 1000)` as ...00.001024, past its exact
/// millisecond, and once counted itself as a next row (value-edge battery,
/// `sub 3`: `where date $gte 0, order date asc, limit 25`).
#[tokio::test]
async fn page_flags_compare_the_edge_rows_own_extracted_value() {
    let pool = pool().await;
    let app = mk_app(&pool).await;
    let (id_attr, date_attr) = (Uuid::new_v4(), Uuid::new_v4());
    let blob = |id: Uuid, label: &str, cdt: Option<&str>| {
        let mut a = json!({
            "id": id, "forward-identity": [Uuid::new_v4(), "vp", label],
            "value-type": "blob", "cardinality": "one", "unique?": label == "id", "index?": true
        });
        if let Some(c) = cdt {
            a["checked-data-type"] = json!(c);
        }
        json!(["add-attr", a])
    };
    transact_json(
        &pool,
        app,
        json!([
            blob(id_attr, "id", None),
            blob(date_attr, "date", Some("date"))
        ]),
    )
    .await
    .unwrap();
    for v in [8640000000000001i64, 1] {
        let e = Uuid::new_v4();
        transact_json(
            &pool,
            app,
            json!([
                ["add-triple", e, id_attr, e],
                ["add-triple", e, date_attr, v]
            ]),
        )
        .await
        .unwrap();
    }
    let attrs = attrs_of(&pool, app).await;
    let ctx = QueryCtx {
        app_id: app,
        attrs: &attrs,
        admin: true,
    };
    let mut conn = pool.acquire().await.unwrap();
    for (dir, first) in [("asc", 1), ("desc", 8640000000000001i64)] {
        let res = query(
            &mut conn,
            &ctx,
            &json!({"vp": {"$": {"where": {"date": {"$gte": 0}}, "order": {"date": dir}, "limit": 25}}}),
        )
        .await
        .unwrap();
        let pi = res.forms[0].page_info.as_ref().unwrap();
        assert_eq!(res.forms[0].entities.len(), 2, "{dir}");
        assert_eq!(pi.start_cursor.as_ref().unwrap()[2], json!(first), "{dir}");
        assert!(!pi.has_next_page, "{dir}: the end row is not beyond itself");
        assert!(
            !pi.has_previous_page,
            "{dir}: the start row is not before itself"
        );
    }
}

/// A where value legacy's `::where-v` spec refuses names the problem its
/// best-problem picks (exception.clj:543-552: longest `in`, then the
/// greatest last segment), with `in` ending in legacy's own tail into the
/// where value. A `$in` list holding an object or array fails its element
/// predicate `in-value-valid?` at that element's index (value-edge battery,
/// nightly seeds 32741 / 32756 / 32758), not `map?` for the whole value.
#[test]
fn where_spec_problems_name_legacys_best_problem() {
    let problem = |where_v: Value| {
        let Err(err) =
            instant_core::instaql::parse_query(&json!({"vd": {"$": {"where": {"a": where_v}}}}))
        else {
            panic!("the spec refuses it");
        };
        assert_eq!(err.error_type, "validation-failed");
        assert_eq!(err.message, "Validation failed for coerced-query");
        let hint = err.hint.unwrap();
        assert_eq!(hint["data-type"], "coerced-query");
        let e = &hint["errors"][0];
        (e["expected"].as_str().unwrap().to_string(), e["in"].clone())
    };
    let at = |tail: Value| {
        let mut p = vec![json!("vd"), json!("$"), json!("where"), json!("a")];
        p.extend(tail.as_array().unwrap().iter().cloned());
        Value::Array(p)
    };
    let s = |x: &str| x.to_string();
    // seed 32741 probe 249: the object is element 1
    assert_eq!(
        problem(json!({"$in": [false, {"é": 1, "é": 2}]})),
        (s("in-value-valid?"), at(json!(["$in", 1])))
    );
    // seed 32758 probe 252: a number past the long range is still a number
    assert_eq!(
        problem(json!({"$in": [{"a": 2}, raw("-9223372036854775809")]})),
        (s("in-value-valid?"), at(json!(["$in", 0])))
    );
    // seed 32756 probe 257: two bad elements, the higher index wins
    assert_eq!(
        problem(json!({"$in": [{"é": 1}, [[]]]})),
        (s("in-value-valid?"), at(json!(["$in", 1])))
    );
    assert_eq!(
        problem(json!({"in": [[1], null, "x", {}]})),
        (s("in-value-valid?"), at(json!(["in", 3])))
    );
    // not a vector: `:kind vector?`
    assert_eq!(
        problem(json!({"$in": 5})),
        (s("vector?"), at(json!(["$in"])))
    );
    assert_eq!(
        problem(json!({"$in": {}})),
        (s("vector?"), at(json!(["$in"])))
    );
    // a key's own spec, at the key; legacy renames `$ne` to `$not` first
    // (normalize-ne-to-not; PR #156 run 47766226911, `$ne {"n": [...]}`)
    let not_valid = || s("instant.db.instaql/where-value-valid?");
    assert_eq!(
        problem(json!({"$ne": null})),
        (not_valid(), at(json!(["$not"])))
    );
    assert_eq!(
        problem(json!({"$not": 1, "$ne": [1]})),
        (not_valid(), at(json!(["$not"])))
    );
    assert!(instant_core::instaql::parse_query(
        &json!({"vd": {"$": {"where": {"a": {"$not": [1], "$ne": 1}}}}})
    )
    .is_ok());
    assert_eq!(
        problem(json!({"$gt": {}})),
        (s("boolean?"), at(json!(["$gt"])))
    );
    assert_eq!(
        problem(json!({"$isNull": 1})),
        (s("boolean?"), at(json!(["$isNull"])))
    );
    // a comparator's `s/or` branch makes its spec path one longer: it beats
    // every other problem (legacy, PR #156 run 47766226911)
    assert_eq!(
        problem(json!({"$isNull": 1, "$gt": {}})),
        (s("boolean?"), at(json!(["$gt"])))
    );
    assert_eq!(
        problem(json!({"$gt": {}, "$ne": null})),
        (s("boolean?"), at(json!(["$gt"])))
    );
    assert_eq!(
        problem(json!({"$in": [{}], "$lte": []})),
        (s("boolean?"), at(json!(["$lte"])))
    );
    // comparators tie: the greatest key name wins
    assert_eq!(
        problem(json!({"$lt": {}, "$gt": {}})),
        (s("boolean?"), at(json!(["$lt"])))
    );
    // other keys tie on `in` length: the greatest key name wins
    assert_eq!(
        problem(json!({"$not": null, "$isNull": 1})),
        (not_valid(), at(json!(["$not"])))
    );
    // an element problem's `in` is one segment longer than a key's
    assert_eq!(
        problem(json!({"$ne": null, "$in": [{}]})),
        (s("in-value-valid?"), at(json!(["$in", 0])))
    );
    // a bare value outside the spec: the args-map branch's `map?`
    assert_eq!(problem(json!(null)), (s("map?"), at(json!([]))));
    assert_eq!(problem(json!([1])), (s("map?"), at(json!([]))));
    // an admitted `$in` still parses
    assert!(instant_core::instaql::parse_query(
        &json!({"vd": {"$": {"where": {"a": {"$in": [null, 1, "x", true]}}}}})
    )
    .is_ok());
}
