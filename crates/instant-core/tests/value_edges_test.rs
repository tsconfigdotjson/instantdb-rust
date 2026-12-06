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
            if t.a != id_attr {
                got.insert(t.e, (t.a, t.v.to_string()));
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
    // 9999-12-31T23:59:59.999Z, 1 ms after the epoch, and the epoch
    let stored = [253402300799999i64, 1, 0];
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
    // an exact millisecond bound (to_timestamp(double / 1000) rounded it)
    let res = run!(json!({"vd": {"$": {"where": {"date": 253402300799999i64}}}})).unwrap();
    assert_eq!(count(&res), 1);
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
