mod common;

use common::*;
use serde_json::{json, Value};
use uuid::Uuid;

#[tokio::test]
async fn creates_attrs_and_triples() {
    let pool = pool().await;
    let app = mk_app(&pool).await;
    let (schema, ids) = todo_schema_steps();
    transact_json(&pool, app, schema).await.unwrap();

    let attrs = attrs_of(&pool, app).await;
    let title = attrs.by_fwd_name("todos", "title").unwrap();
    assert_eq!(title.id, ids.todos_title);
    assert!(attrs.by_rev_name("owners", "todos").is_some());

    let eid = Uuid::new_v4();
    let report = transact_json(
        &pool,
        app,
        json!([
            ["add-triple", eid, ids.todos_id, eid],
            ["add-triple", eid, ids.todos_title, "buy milk"],
            ["add-triple", eid, ids.todos_done, false]
        ]),
    )
    .await
    .unwrap();
    assert!(report.tx_id > 0);
    assert_eq!(report.created.len(), 1);

    let triples = entity_triples(&pool, app, eid).await;
    assert!(triples.contains(&("todos.title".to_string(), json!("buy milk"))));
    assert!(triples.contains(&("todos.done".to_string(), json!(false))));
}

#[tokio::test]
async fn cardinality_one_upsert_replaces() {
    let pool = pool().await;
    let app = mk_app(&pool).await;
    let (schema, ids) = todo_schema_steps();
    transact_json(&pool, app, schema).await.unwrap();

    let eid = Uuid::new_v4();
    transact_json(
        &pool,
        app,
        json!([
            ["add-triple", eid, ids.todos_id, eid],
            ["add-triple", eid, ids.todos_title, "v1"]
        ]),
    )
    .await
    .unwrap();
    transact_json(
        &pool,
        app,
        json!([["add-triple", eid, ids.todos_title, "v2"]]),
    )
    .await
    .unwrap();

    let titles: Vec<(String, Value)> = entity_triples(&pool, app, eid)
        .await
        .into_iter()
        .filter(|(l, _)| l == "todos.title")
        .collect();
    assert_eq!(titles.len(), 1);
    assert_eq!(titles[0].1, json!("v2"));
}

#[tokio::test]
async fn many_cardinality_refs_accumulate() {
    let pool = pool().await;
    let app = mk_app(&pool).await;
    // A many-cardinality ref: todos.tags
    let tag_attr = Uuid::new_v4();
    let todos_id = Uuid::new_v4();
    let tags_id = Uuid::new_v4();
    transact_json(
        &pool,
        app,
        json!([
            ["add-attr", {"id": todos_id, "forward-identity": [Uuid::new_v4(), "todos", "id"],
              "value-type": "blob", "cardinality": "one", "unique?": true, "index?": false}],
            ["add-attr", {"id": tags_id, "forward-identity": [Uuid::new_v4(), "tags", "id"],
              "value-type": "blob", "cardinality": "one", "unique?": true, "index?": false}],
            ["add-attr", {"id": tag_attr, "forward-identity": [Uuid::new_v4(), "todos", "tags"],
              "reverse-identity": [Uuid::new_v4(), "tags", "todos"],
              "value-type": "ref", "cardinality": "many", "unique?": false, "index?": false}]
        ]),
    )
    .await
    .unwrap();

    let todo = Uuid::new_v4();
    let (t1, t2) = (Uuid::new_v4(), Uuid::new_v4());
    transact_json(
        &pool,
        app,
        json!([
            ["add-triple", todo, todos_id, todo],
            ["add-triple", t1, tags_id, t1],
            ["add-triple", t2, tags_id, t2],
            ["add-triple", todo, tag_attr, t1],
            ["add-triple", todo, tag_attr, t2],
            ["add-triple", todo, tag_attr, t1]
        ]),
    )
    .await
    .unwrap();

    let tags: Vec<_> = entity_triples(&pool, app, todo)
        .await
        .into_iter()
        .filter(|(l, _)| l == "todos.tags")
        .collect();
    assert_eq!(tags.len(), 2);

    // retract one
    transact_json(&pool, app, json!([["retract-triple", todo, tag_attr, t1]]))
        .await
        .unwrap();
    let tags: Vec<_> = entity_triples(&pool, app, todo)
        .await
        .into_iter()
        .filter(|(l, _)| l == "todos.tags")
        .collect();
    assert_eq!(tags.len(), 1);
    assert_eq!(tags[0].1, json!(t2));
}

#[tokio::test]
async fn unique_violation_errors() {
    let pool = pool().await;
    let app = mk_app(&pool).await;
    let (schema, ids) = todo_schema_steps();
    transact_json(&pool, app, schema).await.unwrap();

    let (o1, o2) = (Uuid::new_v4(), Uuid::new_v4());
    transact_json(
        &pool,
        app,
        json!([
            ["add-triple", o1, ids.owners_id, o1],
            ["add-triple", o1, ids.owners_name, "alice"]
        ]),
    )
    .await
    .unwrap();
    let err = transact_json(
        &pool,
        app,
        json!([
            ["add-triple", o2, ids.owners_id, o2],
            ["add-triple", o2, ids.owners_name, "alice"]
        ]),
    )
    .await
    .unwrap_err();
    assert_eq!(err.error_type, "record-not-unique");
}

/// Two transactions upsert the same new lookup value. B's lookup misses
/// while A has created the entity but not yet committed, so B's insert of the
/// lookup triple conflicts with A's. Legacy's lookup-ref-inserts CTE
/// (triple.clj:312-319) inserts ON CONFLICT DO NOTHING and uses A's entity;
/// B must not fail with record-not-unique.
#[tokio::test]
async fn concurrent_lookup_upserts_share_the_entity() {
    use instant_core::tx::{self, TxOptions};
    let pool = pool().await;
    let app = mk_app(&pool).await;
    let (schema, ids) = todo_schema_steps();
    transact_json(&pool, app, schema).await.unwrap();
    let lookup = json!([ids.owners_name, "dana"]);
    let steps =
        || tx::parse_tx_steps(&json!([["add-triple", lookup, ids.owners_id, lookup]])).unwrap();

    // A: create through the lookup, keep the transaction open
    let mut attrs_a = attrs_of(&pool, app).await;
    let mut a = pool.begin().await.unwrap();
    tx::transact(&mut a, app, &mut attrs_a, steps(), &TxOptions::default())
        .await
        .unwrap();

    // B: same lookup; its insert waits on A's uncommitted row
    let pool_b = pool.clone();
    let steps_b = steps();
    let (pid_tx, pid_rx) = tokio::sync::oneshot::channel();
    let b = tokio::spawn(async move {
        let mut attrs = attrs_of(&pool_b, app).await;
        let mut tx_b = pool_b.begin().await.unwrap();
        let (pid,): (i32,) = sqlx::query_as("SELECT pg_backend_pid()")
            .fetch_one(&mut *tx_b)
            .await
            .unwrap();
        pid_tx.send(pid).unwrap();
        let r = tx::transact(&mut tx_b, app, &mut attrs, steps_b, &TxOptions::default()).await;
        if r.is_ok() {
            tx_b.commit().await.unwrap();
        }
        r.map(|_| ())
    });
    // commit A only once Postgres reports B's insert waiting on A's row
    wait_until_blocked(&pool, pid_rx.await.unwrap()).await;
    a.commit().await.unwrap();
    b.await
        .unwrap()
        .expect("the second upsert reuses the first one's entity");

    let rows: Vec<(Uuid,)> = sqlx::query_as(
        "SELECT entity_id FROM triples WHERE app_id = $1 AND attr_id = $2 AND value = '\"dana\"'::jsonb",
    )
    .bind(app)
    .bind(ids.owners_name)
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(rows.len(), 1);
}

#[tokio::test]
async fn lookup_refs_upsert_and_resolve() {
    let pool = pool().await;
    let app = mk_app(&pool).await;
    let (schema, ids) = todo_schema_steps();
    transact_json(&pool, app, schema).await.unwrap();

    // Create by lookup: owners with unique name "bob"
    let lookup = json!([ids.owners_name, "bob"]);
    transact_json(
        &pool,
        app,
        json!([["add-triple", lookup, ids.owners_id, lookup],]),
    )
    .await
    .unwrap();

    // Find bob's eid
    let rows: Vec<(Uuid,)> = sqlx::query_as(
        "SELECT entity_id FROM triples WHERE app_id = $1 AND attr_id = $2 AND value = '\"bob\"'::jsonb",
    )
    .bind(app)
    .bind(ids.owners_name)
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(rows.len(), 1);
    let bob = rows[0].0;

    // Entity should have an id triple whose value equals its entity id
    let triples = entity_triples(&pool, app, bob).await;
    assert!(triples.contains(&("owners.id".to_string(), json!(bob))));

    // Update via the same lookup adds data to the same entity
    let todo = Uuid::new_v4();
    transact_json(
        &pool,
        app,
        json!([
            ["add-triple", todo, ids.todos_id, todo],
            [
                "add-triple",
                todo,
                ids.todos_owner,
                [ids.owners_name, "bob"]
            ]
        ]),
    )
    .await
    .unwrap();
    let triples = entity_triples(&pool, app, todo).await;
    assert!(triples.contains(&("todos.owner".to_string(), json!(bob))));

    // a rename through a lookup that matches nothing writes the lookup attr
    // on the entity the lookup creates: legacy's one INSERT refuses that
    // (triple.clj:1128-1139) and nothing is written
    let err = transact_json(
        &pool,
        app,
        json!([[
            "add-triple",
            [ids.owners_name, "carl"],
            ids.owners_name,
            "carla"
        ]]),
    )
    .await
    .unwrap_err();
    assert_eq!(err.error_type, "validation-failed");
    assert_eq!(
        err.message,
        "Validation failed for lookup: Updates with lookups can only update the lookup attribute if an entity with the unique attribute value already exists."
    );
    let (n,): (i64,) = sqlx::query_as(
        "SELECT count(*) FROM triples WHERE app_id = $1 AND attr_id = $2 AND value IN ('\"carl\"'::jsonb, '\"carla\"'::jsonb)",
    )
    .bind(app)
    .bind(ids.owners_name)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(n, 0);
    // through a lookup that matches, the rename goes through
    transact_json(
        &pool,
        app,
        json!([[
            "add-triple",
            [ids.owners_name, "bob"],
            ids.owners_name,
            "bobby"
        ]]),
    )
    .await
    .unwrap();
    let triples = entity_triples(&pool, app, bob).await;
    assert!(triples.contains(&("owners.name".to_string(), json!("bobby"))));
    // the same holds when another entity has the new value, and for the
    // lookup's own value
    let err = transact_json(
        &pool,
        app,
        json!([[
            "add-triple",
            [ids.owners_name, "zoe"],
            ids.owners_name,
            "bobby"
        ]]),
    )
    .await
    .unwrap_err();
    assert_eq!(err.error_type, "validation-failed");
    let err = transact_json(
        &pool,
        app,
        json!([[
            "add-triple",
            [ids.owners_name, "zoe"],
            ids.owners_name,
            "zoe"
        ]]),
    )
    .await
    .unwrap_err();
    assert_eq!(err.error_type, "validation-failed");
    // an `id` lookup creates the entity under its own id: writing that id
    // triple again in the batch is the same row
    let fresh = Uuid::new_v4();
    let err = transact_json(
        &pool,
        app,
        json!([
            [
                "add-triple",
                [ids.owners_id, fresh],
                ids.owners_name,
                "fresh"
            ],
            ["add-triple", fresh, ids.owners_id, fresh]
        ]),
    )
    .await
    .unwrap_err();
    assert_eq!(err.error_type, "validation-failed");
    // a missing link-value lookup outranks an unknown attr in the batch
    let todo = Uuid::new_v4();
    let err = transact_json(
        &pool,
        app,
        json!([
            ["add-triple", todo, Uuid::new_v4(), 1],
            [
                "add-triple",
                todo,
                ids.todos_owner,
                [ids.owners_name, "nobody"]
            ]
        ]),
    )
    .await
    .unwrap_err();
    assert_eq!(err.error_type, "validation-failed");
    assert_eq!(
        err.message,
        "Validation failed for lookup: The entity for the lookup does not exist."
    );
}

/// Legacy computes its op-group order from the raw steps before it drops a
/// delete-entity lookup that misses (transaction.clj `tx-steps-order` /
/// `reorder-tx-steps`). A missed lookup delete as the first step must not move
/// the later add group ahead of the delete group: the delete runs first, then
/// the add recreates the entity.
#[tokio::test]
async fn missing_delete_lookup_keeps_legacy_op_group_order() {
    let pool = pool().await;
    let app = mk_app(&pool).await;
    let (schema, ids) = todo_schema_steps();
    transact_json(&pool, app, schema).await.unwrap();

    let eid = Uuid::new_v4();
    transact_json(
        &pool,
        app,
        json!([
            ["delete-entity", [ids.owners_name, "absent"], "owners"],
            ["add-triple", eid, ids.owners_id, eid],
            ["add-triple", eid, ids.owners_name, "survivor"],
            ["delete-entity", eid, "owners"]
        ]),
    )
    .await
    .unwrap();

    let triples = entity_triples(&pool, app, eid).await;
    assert!(
        triples.contains(&("owners.id".to_string(), json!(eid))),
        "{triples:?}"
    );
    assert!(
        triples.contains(&("owners.name".to_string(), json!("survivor"))),
        "{triples:?}"
    );
}

/// Legacy preprocesses delete-entity lookups against the pre-tx state
/// (transaction.clj:360-378) before any step runs and drops lookups that
/// miss. Without that, a delete by lookup could name an entity an earlier
/// step in the same tx created or renamed into the lookup value.
#[tokio::test]
async fn delete_entity_lookup_resolves_against_pre_tx_state() {
    let pool = pool().await;
    let app = mk_app(&pool).await;
    let (schema, ids) = todo_schema_steps();
    transact_json(&pool, app, schema).await.unwrap();

    let owner = Uuid::new_v4();
    transact_json(
        &pool,
        app,
        json!([
            ["add-triple", owner, ids.owners_id, owner],
            ["add-triple", owner, ids.owners_name, "dora"]
        ]),
    )
    .await
    .unwrap();

    // A lookup that missed before the tx must stay missed even when an
    // earlier add step writes that value: the new owner survives.
    let fresh = Uuid::new_v4();
    transact_json(
        &pool,
        app,
        json!([
            ["add-triple", fresh, ids.owners_id, fresh],
            ["add-triple", fresh, ids.owners_name, "ghost"],
            ["delete-entity", [ids.owners_name, "ghost"], "owners"]
        ]),
    )
    .await
    .unwrap();
    let triples = entity_triples(&pool, app, fresh).await;
    assert!(triples.contains(&("owners.id".to_string(), json!(fresh))));
    assert!(triples.contains(&("owners.name".to_string(), json!("ghost"))));

    // A lookup that matched before the tx must still delete that pre-tx
    // entity even when an earlier step renames the lookup value.
    transact_json(
        &pool,
        app,
        json!([
            [
                "add-triple",
                [ids.owners_name, "dora"],
                ids.owners_name,
                "dee"
            ],
            ["delete-entity", [ids.owners_name, "dee"], "owners"]
        ]),
    )
    .await
    .unwrap();
    let triples = entity_triples(&pool, app, owner).await;
    assert!(triples.contains(&("owners.name".to_string(), json!("dee"))));
    assert_eq!(triples.len(), 2);
}

#[tokio::test]
async fn deep_merge_merges_and_deletes_keys() {
    let pool = pool().await;
    let app = mk_app(&pool).await;
    let (schema, ids) = todo_schema_steps();
    transact_json(&pool, app, schema).await.unwrap();

    let eid = Uuid::new_v4();
    transact_json(
        &pool,
        app,
        json!([
            ["add-triple", eid, ids.todos_id, eid],
            ["add-triple", eid, ids.todos_title, {"a": {"b": 1}, "keep": true}]
        ]),
    )
    .await
    .unwrap();
    transact_json(
        &pool,
        app,
        json!([
            ["deep-merge-triple", eid, ids.todos_title, {"a": {"c": 2}, "keep": null}]
        ]),
    )
    .await
    .unwrap();
    let title: Value = entity_triples(&pool, app, eid)
        .await
        .into_iter()
        .find(|(l, _)| l == "todos.title")
        .unwrap()
        .1;
    assert_eq!(title, json!({"a": {"b": 1, "c": 2}}));
}

/// Nightly fuzz seed 32047: a deep-merge rewrites the stored value (and its
/// hash); a later retract of that exact object must still remove it. Legacy
/// hashes the raw client JSON, so after a deep-merge its retract misses and
/// leaves a stale triple (exception `legacy-stale-retract-after-deep-merge`);
/// this server hashes the canonical jsonb text on every write and retract.
#[tokio::test]
async fn retract_after_deep_merge_removes_the_merged_value() {
    let pool = pool().await;
    let app = mk_app(&pool).await;
    let (schema, ids) = todo_schema_steps();
    transact_json(&pool, app, schema).await.unwrap();

    let eid = Uuid::new_v4();
    transact_json(
        &pool,
        app,
        json!([
            ["add-triple", eid, ids.todos_id, eid],
            ["add-triple", eid, ids.todos_title, {"k": 1}]
        ]),
    )
    .await
    .unwrap();
    transact_json(
        &pool,
        app,
        json!([["deep-merge-triple", eid, ids.todos_title, {"k2": null}]]),
    )
    .await
    .unwrap();
    transact_json(
        &pool,
        app,
        json!([["retract-triple", eid, ids.todos_title, {"k": 1}]]),
    )
    .await
    .unwrap();

    assert!(entity_triples(&pool, app, eid)
        .await
        .into_iter()
        .all(|(l, _)| l != "todos.title"));
}

/// Nightly fuzz seed 32063: an id-attr lookup creates an entity that the
/// same tx deletes; the tx also writes another entity. Legacy's post-create
/// lookup fetch cannot resolve the deleted lookup and rolls the whole tx
/// back, while this server commits every step. The target ends deleted and
/// the unrelated write survives.
#[tokio::test]
async fn id_lookup_create_delete_with_other_writes_commits_all() {
    let pool = pool().await;
    let app = mk_app(&pool).await;
    let (schema, ids) = todo_schema_steps();
    transact_json(&pool, app, schema).await.unwrap();

    let target = Uuid::new_v4();
    let kept = Uuid::new_v4();
    transact_json(
        &pool,
        app,
        json!([
            [
                "add-triple",
                [ids.todos_id, target],
                ids.todos_title,
                "lookup-then-delete"
            ],
            ["add-triple", kept, ids.todos_id, kept],
            ["add-triple", kept, ids.todos_title, "kept"],
            ["delete-entity", target, "todos"]
        ]),
    )
    .await
    .unwrap();

    assert!(entity_triples(&pool, app, target).await.is_empty());
    let kept_triples = entity_triples(&pool, app, kept).await;
    assert!(kept_triples.contains(&("todos.id".to_string(), json!(kept))));
    assert!(kept_triples.contains(&("todos.title".to_string(), json!("kept"))));
}

#[tokio::test]
async fn delete_entity_removes_triples_and_reverse_refs() {
    let pool = pool().await;
    let app = mk_app(&pool).await;
    let (schema, ids) = todo_schema_steps();
    transact_json(&pool, app, schema).await.unwrap();

    let owner = Uuid::new_v4();
    let todo = Uuid::new_v4();
    transact_json(
        &pool,
        app,
        json!([
            ["add-triple", owner, ids.owners_id, owner],
            ["add-triple", owner, ids.owners_name, "carol"],
            ["add-triple", todo, ids.todos_id, todo],
            ["add-triple", todo, ids.todos_owner, owner]
        ]),
    )
    .await
    .unwrap();

    // Deleting the owner removes the ref triple on todo, but not todo itself.
    transact_json(&pool, app, json!([["delete-entity", owner, "owners"]]))
        .await
        .unwrap();
    assert!(entity_triples(&pool, app, owner).await.is_empty());
    let todo_triples = entity_triples(&pool, app, todo).await;
    assert!(!todo_triples.iter().any(|(l, _)| l == "todos.owner"));
    assert!(todo_triples.iter().any(|(l, _)| l == "todos.id"));
}

#[tokio::test]
async fn cascade_delete_follows_on_delete() {
    let pool = pool().await;
    let app = mk_app(&pool).await;
    // comments belong to posts with on-delete cascade (deleting post deletes comments)
    let posts_id = Uuid::new_v4();
    let comments_id = Uuid::new_v4();
    let comment_post = Uuid::new_v4();
    transact_json(
        &pool,
        app,
        json!([
            ["add-attr", {"id": posts_id, "forward-identity": [Uuid::new_v4(), "posts", "id"],
              "value-type": "blob", "cardinality": "one", "unique?": true, "index?": false}],
            ["add-attr", {"id": comments_id, "forward-identity": [Uuid::new_v4(), "comments", "id"],
              "value-type": "blob", "cardinality": "one", "unique?": true, "index?": false}],
            ["add-attr", {"id": comment_post, "forward-identity": [Uuid::new_v4(), "comments", "post"],
              "reverse-identity": [Uuid::new_v4(), "posts", "comments"],
              "value-type": "ref", "cardinality": "one", "unique?": false, "index?": false,
              "on-delete": "cascade"}]
        ]),
    )
    .await
    .unwrap();

    let post = Uuid::new_v4();
    let (c1, c2) = (Uuid::new_v4(), Uuid::new_v4());
    transact_json(
        &pool,
        app,
        json!([
            ["add-triple", post, posts_id, post],
            ["add-triple", c1, comments_id, c1],
            ["add-triple", c2, comments_id, c2],
            ["add-triple", c1, comment_post, post],
            ["add-triple", c2, comment_post, post]
        ]),
    )
    .await
    .unwrap();

    let report = transact_json(&pool, app, json!([["delete-entity", post, "posts"]]))
        .await
        .unwrap();
    assert_eq!(report.deleted.len(), 3);
    assert!(entity_triples(&pool, app, c1).await.is_empty());
    assert!(entity_triples(&pool, app, c2).await.is_empty());
}

#[tokio::test]
async fn create_and_update_modes() {
    let pool = pool().await;
    let app = mk_app(&pool).await;
    let (schema, ids) = todo_schema_steps();
    transact_json(&pool, app, schema).await.unwrap();

    let eid = Uuid::new_v4();
    // update mode on a nonexistent entity fails
    let err = transact_json(
        &pool,
        app,
        json!([["add-triple", eid, ids.todos_title, "x", {"mode": "update"}]]),
    )
    .await
    .unwrap_err();
    assert_eq!(err.error_type, "validation-failed");

    // create works
    transact_json(
        &pool,
        app,
        json!([
            ["add-triple", eid, ids.todos_id, eid, {"mode": "create"}],
            ["add-triple", eid, ids.todos_title, "x", {"mode": "create"}]
        ]),
    )
    .await
    .unwrap();

    // create again fails
    let err = transact_json(
        &pool,
        app,
        json!([["add-triple", eid, ids.todos_id, eid, {"mode": "create"}]]),
    )
    .await
    .unwrap_err();
    assert!(err.message.contains("Creating entities that exist"));
}

/// Legacy `validate-mode` (transaction.clj:283-358) is one pre-pass over the
/// pre-tx state: existence is any triple of the etype, offenders are joined
/// into one message (in step order, with the offending steps as `input`),
/// lookups are checked as written, and steps earlier in the same tx do not
/// change the verdict.
/// legacy validate-mode reads etypes off `optimistic-attrs`: a create-mode
/// write to an attr the same tx creates (the admin SDK's new labels) is
/// checked and echoed with its etype like the others.
#[tokio::test]
async fn mode_prepass_sees_attrs_created_in_the_same_tx() {
    let pool = pool().await;
    let app = mk_app(&pool).await;
    let (schema, ids) = todo_schema_steps();
    transact_json(&pool, app, schema).await.unwrap();
    let e1 = Uuid::new_v4();
    transact_json(&pool, app, json!([["add-triple", e1, ids.todos_id, e1]]))
        .await
        .unwrap();
    let new_attr = Uuid::new_v4();
    let err = transact_json(
        &pool,
        app,
        json!([
            ["add-attr", {
                "id": new_attr,
                "forward-identity": [Uuid::new_v4(), "todos", "fresh"],
                "value-type": "blob",
                "cardinality": "one",
                "unique?": false,
                "index?": false,
            }],
            ["add-triple", e1, ids.todos_id, e1, {"mode": "create"}],
            ["add-triple", e1, new_attr, "v", {"mode": "create"}]
        ]),
    )
    .await
    .unwrap_err();
    assert_eq!(
        err.message,
        format!("Validation failed for tx-step: Creating entities that exist: {e1}, {e1}")
    );
    let input = err.hint.as_ref().unwrap()["input"].clone();
    assert_eq!(input[1]["aid"], json!(new_attr));
    assert_eq!(input[1]["etype"], json!("todos"));
}

#[tokio::test]
async fn mode_prepass_matches_legacy() {
    let pool = pool().await;
    let app = mk_app(&pool).await;
    let (schema, ids) = todo_schema_steps();
    transact_json(&pool, app, schema).await.unwrap();

    // an entity with only a `title` triple (no id triple) still exists
    let e1 = Uuid::new_v4();
    transact_json(
        &pool,
        app,
        json!([["add-triple", e1, ids.todos_title, "t1"]]),
    )
    .await
    .unwrap();
    let err = transact_json(
        &pool,
        app,
        json!([["add-triple", e1, ids.todos_id, e1, {"mode": "create"}]]),
    )
    .await
    .unwrap_err();
    assert_eq!(
        err.message,
        format!("Validation failed for tx-step: Creating entities that exist: {e1}")
    );
    assert_eq!(err.hint.as_ref().unwrap()["data-type"], json!("tx-step"));
    // legacy echoes the offending steps in `mapify-tx-step` form
    let input = err.hint.as_ref().unwrap()["input"].clone();
    assert_eq!(input.as_array().unwrap().len(), 1);
    assert_eq!(
        input[0],
        json!({"op": "add-triple", "eid": e1, "etype": "todos", "aid": ids.todos_id,
               "value": e1, "rev-etype": null, "opts": {"mode": "create"}})
    );

    // the same uuid under another etype does not exist there (PR #1555)
    transact_json(
        &pool,
        app,
        json!([["add-triple", e1, ids.owners_id, e1, {"mode": "create"}]]),
    )
    .await
    .unwrap();

    // create-then-update in one tx: the update sees the pre-tx state
    let e2 = Uuid::new_v4();
    let err = transact_json(
        &pool,
        app,
        json!([
            ["add-triple", e2, ids.todos_id, e2, {"mode": "create"}],
            ["add-triple", e2, ids.todos_title, "x", {"mode": "update"}]
        ]),
    )
    .await
    .unwrap_err();
    assert_eq!(
        err.message,
        format!("Validation failed for tx-step: Updating entities that don't exist: {e2}")
    );

    // create-after-delete in one tx still sees the pre-tx entity
    let err = transact_json(
        &pool,
        app,
        json!([
            ["delete-entity", e1, "todos"],
            ["add-triple", e1, ids.todos_title, "again", {"mode": "create"}]
        ]),
    )
    .await
    .unwrap_err();
    assert!(err.message.contains("Creating entities that exist"));

    // every offender in one message, in step order, duplicates included
    let e3 = Uuid::new_v4();
    let err = transact_json(
        &pool,
        app,
        json!([
            ["add-triple", e3, ids.todos_title, "a", {"mode": "update"}],
            ["add-triple", e1, ids.todos_title, "b", {"mode": "update"}],
            ["add-triple", e3, ids.todos_done, true, {"mode": "update"}]
        ]),
    )
    .await
    .unwrap_err();
    assert_eq!(
        err.message,
        format!("Validation failed for tx-step: Updating entities that don't exist: {e3}, {e3}")
    );

    // an update-mode lookup that misses is a mode error naming the lookup,
    // printed the way Clojure prints the coerced vector
    let err = transact_json(
        &pool,
        app,
        json!([[
            "add-triple",
            [ids.owners_name, "nobody"],
            ids.owners_name,
            "nobody",
            {"mode": "update"}
        ]]),
    )
    .await
    .unwrap_err();
    assert_eq!(
        err.message,
        format!(
            "Validation failed for tx-step: Updating entities that don't exist: [#uuid \"{}\" \"nobody\"]",
            ids.owners_name
        )
    );
    // a create-mode lookup that resolves is an error on the admin path too
    let o = Uuid::new_v4();
    transact_json(
        &pool,
        app,
        json!([
            ["add-triple", o, ids.owners_id, o],
            ["add-triple", o, ids.owners_name, "ann"]
        ]),
    )
    .await
    .unwrap();
    let err = transact_json(
        &pool,
        app,
        json!([[
            "add-triple",
            [ids.owners_name, "ann"],
            ids.owners_name,
            "ann",
            {"mode": "create"}
        ]]),
    )
    .await
    .unwrap_err();
    // (the non-admin path prints the resolved uuid, like legacy's
    // resolve-lookups-tx-steps rewrite; the admin path prints the vector)
    assert_eq!(
        err.message,
        format!("Validation failed for tx-step: Creating entities that exist: {o}")
    );
    // valid creates and updates mixed in one tx pass
    let e4 = Uuid::new_v4();
    transact_json(
        &pool,
        app,
        json!([
            ["add-triple", e4, ids.todos_id, e4, {"mode": "create"}],
            ["add-triple", e2, ids.todos_title, "y", {"mode": "upsert"}],
            ["deep-merge-triple", o, ids.owners_name, "ann2", {"mode": "update"}]
        ]),
    )
    .await
    .unwrap();
}

/// Legacy `::tx-steps` specs (transaction.clj:25-69): an unknown `mode`, a
/// non-map `opts`, a non-string etype, non-map rule-params, a missing value
/// and trailing elements all fail with the bare "Validation failed for
/// tx-steps"; a bad entity id gets the friendly message.
#[tokio::test]
async fn step_shape_specs() {
    let pool = pool().await;
    let app = mk_app(&pool).await;
    let (schema, ids) = todo_schema_steps();
    transact_json(&pool, app, schema).await.unwrap();
    let e = Uuid::new_v4();
    let pool_ref = &pool;
    let bare = move |steps: Value| async move {
        let err = transact_json(pool_ref, app, steps).await.unwrap_err();
        assert_eq!(err.error_type, "validation-failed");
        assert_eq!(err.message, "Validation failed for tx-steps");
        let hint = err.hint.unwrap();
        assert_eq!(hint["data-type"], json!("tx-steps"));
        assert!(hint["input"].is_array());
        assert!(hint["errors"][0].get("in").is_some());
    };
    bare(json!([["add-triple", e, ids.todos_title, "x", {"mode": "replace"}]])).await;
    bare(json!([["add-triple", e, ids.todos_title, "x", "create"]])).await;
    bare(json!([["add-triple", e, ids.todos_title]])).await;
    bare(json!([["retract-triple", e, ids.todos_title, "x", {"mode": "create"}]])).await;
    bare(json!([["delete-entity", e, 42]])).await;
    bare(json!([["rule-params", e, "todos", "not-a-map"]])).await;
    bare(json!([["rule-params", e]])).await;
    bare(json!([["delete-attr", ids.todos_done, "extra"]])).await;
    // `upsert` is a legal mode; a null opts slot is fine
    transact_json(
        &pool,
        app,
        json!([
            ["add-triple", e, ids.todos_id, e, {"mode": "upsert"}],
            ["add-triple", e, ids.todos_title, "x", null]
        ]),
    )
    .await
    .unwrap();
    let err = transact_json(
        &pool,
        app,
        json!([["add-triple", "not-an-id", ids.todos_title, "x"]]),
    )
    .await
    .unwrap_err();
    assert_eq!(
        err.message,
        "Validation failed for tx-steps: Invalid entity ID 'not-an-id'. Entity IDs must be UUIDs. Use id() or lookup() to generate a valid UUID."
    );
    assert_eq!(err.hint.unwrap()["errors"][0]["in"], json!([0, 1]));
}

#[tokio::test]
async fn indexed_attr_backfills_nulls() {
    let pool = pool().await;
    let app = mk_app(&pool).await;
    let (schema, ids) = todo_schema_steps();
    transact_json(&pool, app, schema).await.unwrap();

    // owners.name is indexed; creating an owner without a name should
    // backfill a null row so ave scans can find it.
    let owner = Uuid::new_v4();
    transact_json(
        &pool,
        app,
        json!([["add-triple", owner, ids.owners_id, owner]]),
    )
    .await
    .unwrap();
    let triples = entity_triples(&pool, app, owner).await;
    assert!(triples.contains(&("owners.name".to_string(), Value::Null)));
}

#[tokio::test]
async fn system_catalog_writes_blocked() {
    let pool = pool().await;
    let app = mk_app(&pool).await;
    let attrs = attrs_of(&pool, app).await;
    let email_attr = attrs.by_fwd_name("$users", "email").unwrap().id;
    let eid = Uuid::new_v4();
    let err = transact_json(
        &pool,
        app,
        json!([["add-triple", eid, email_attr, "evil@example.com"]]),
    )
    .await
    .unwrap_err();
    assert_eq!(err.error_type, "validation-failed");
}

/// Two txs write the first values of a fresh attr at once. Each one's
/// triple insert holds `KEY SHARE` on the attr row (the foreign key) before
/// it records the inferred type; that step used to lock the row `FOR
/// UPDATE`, which conflicts with the other tx's `KEY SHARE`, so the two
/// deadlocked (value-edge battery: concurrent first writes to `vedgex.any`
/// went through deadlock retries for seconds). The lock is now `NO KEY
/// UPDATE`: A finishes while B holds its share lock, B waits for A only.
#[tokio::test]
async fn concurrent_first_writes_to_a_fresh_attr_do_not_deadlock() {
    use instant_core::tx::{self, TxOptions};
    let pool = pool().await;
    let app = mk_app(&pool).await;
    let (id_attr, any) = (Uuid::new_v4(), Uuid::new_v4());
    transact_json(
        &pool,
        app,
        json!([
            ["add-attr", {"id": id_attr, "forward-identity": [Uuid::new_v4(), "fresh", "id"],
              "value-type": "blob", "cardinality": "one", "unique?": true, "index?": true}],
            ["add-attr", {"id": any, "forward-identity": [Uuid::new_v4(), "fresh", "any"],
              "value-type": "blob", "cardinality": "one", "unique?": false, "index?": false}]
        ]),
    )
    .await
    .unwrap();
    let steps = |v: Value| {
        let e = Uuid::new_v4();
        tx::parse_tx_steps(&json!([
            ["add-triple", e, id_attr, e],
            ["add-triple", e, any, v]
        ]))
        .unwrap()
    };
    let key_share = "SELECT 1 FROM attrs WHERE id = $1 FOR KEY SHARE";

    let mut attrs_a = attrs_of(&pool, app).await;
    let mut a = pool.begin().await.unwrap();
    sqlx::query(key_share)
        .bind(any)
        .execute(&mut *a)
        .await
        .unwrap();

    // B holds its share lock, then transacts once A has finished
    let pool_b = pool.clone();
    let steps_b = steps(json!("b"));
    let (pid_tx, pid_rx) = tokio::sync::oneshot::channel();
    let (locked_tx, locked_rx) = tokio::sync::oneshot::channel::<()>();
    let (go_tx, go_rx) = tokio::sync::oneshot::channel::<()>();
    let b = tokio::spawn(async move {
        let mut attrs = attrs_of(&pool_b, app).await;
        let mut tx_b = pool_b.begin().await.unwrap();
        let (pid,): (i32,) = sqlx::query_as("SELECT pg_backend_pid()")
            .fetch_one(&mut *tx_b)
            .await
            .unwrap();
        sqlx::query(key_share)
            .bind(any)
            .execute(&mut *tx_b)
            .await
            .unwrap();
        locked_tx.send(()).unwrap();
        go_rx.await.unwrap();
        pid_tx.send(pid).unwrap();
        let r = tx::transact(&mut tx_b, app, &mut attrs, steps_b, &TxOptions::default()).await;
        if r.is_ok() {
            tx_b.commit().await.unwrap();
        }
        r.map(|_| ())
    });
    locked_rx.await.unwrap();
    // A's inferred-types lock must not wait for B's share lock
    tokio::time::timeout(
        std::time::Duration::from_secs(10),
        tx::transact(
            &mut a,
            app,
            &mut attrs_a,
            steps(json!("a")),
            &TxOptions::default(),
        ),
    )
    .await
    .expect("A's transact waited on B's KEY SHARE lock")
    .unwrap();
    go_tx.send(()).unwrap();
    wait_until_blocked(&pool, pid_rx.await.unwrap()).await;
    a.commit().await.unwrap();
    b.await.unwrap().expect("B's transact commits after A");
    assert_eq!(inferred_types_of(&pool, app, any).await, Some(2), "string");
}

async fn inferred_types_of(pool: &sqlx::PgPool, app: Uuid, attr: Uuid) -> Option<u32> {
    attrs_of(pool, app).await.get(&attr).unwrap().inferred_types
}

/// fuzz-schema seed 42 (nightly): `sch.dynMany` is a cardinality-many,
/// number-checked blob attr whose first values arrive as two add-triples per
/// entity in one tx. The tx must OR `number` into its `inferred_types` and
/// report the attr row as changed (so attr caches drop and refreshes carry
/// the new catalog); a later tx writing only numbers again is a no-op. The
/// entity is new, so it also pins the indexed-null backfill: no `null` row
/// next to the written card-many values.
#[tokio::test]
async fn cardinality_many_writes_record_inferred_types() {
    let pool = pool().await;
    let app = mk_app(&pool).await;
    let id_attr = Uuid::new_v4();
    let many = Uuid::new_v4();
    transact_json(
        &pool,
        app,
        json!([
            ["add-attr", {"id": id_attr, "forward-identity": [Uuid::new_v4(), "sch", "id"],
              "value-type": "blob", "cardinality": "one", "unique?": true, "index?": true}],
            ["add-attr", {"id": many, "forward-identity": [Uuid::new_v4(), "sch", "dynMany"],
              "value-type": "blob", "cardinality": "many", "unique?": false, "index?": true,
              "checked-data-type": "number"}]
        ]),
    )
    .await
    .unwrap();
    assert_eq!(inferred_types_of(&pool, app, many).await, None);

    let e = Uuid::new_v4();
    let report = transact_json(
        &pool,
        app,
        json!([
            ["add-triple", e, id_attr, e],
            ["add-triple", e, many, 0],
            ["add-triple", e, many, 10]
        ]),
    )
    .await
    .unwrap();
    assert!(report.attrs_changed);
    assert!(report.changed_attrs.contains(&many));
    assert_eq!(
        inferred_types_of(&pool, app, many).await,
        Some(instant_core::attr::INFERRED_NUMBER)
    );
    // exactly the two written values: legacy indexed-null-triples skips an
    // attr the creating statement writes, card-many included (no stray null)
    let values: Vec<_> = entity_triples(&pool, app, e)
        .await
        .into_iter()
        .filter(|(l, _)| l == "sch.dynMany")
        .collect();
    assert_eq!(values.len(), 2);

    // the bit is already set: no attr row change, nothing to refresh
    let report = transact_json(&pool, app, json!([["add-triple", e, many, 7]]))
        .await
        .unwrap();
    assert!(!report.changed_attrs.contains(&many));
    assert_eq!(
        inferred_types_of(&pool, app, many).await,
        Some(instant_core::attr::INFERRED_NUMBER)
    );
}

/// syncfuzz seed 106645 (scheduled run 52414865766): legacy's indexed-null
/// insert follows the `id` row the statement writes (triple.clj
/// indexed-null-triples joins `ea-inserts` on the `id` ident), and an
/// existing entity's `id` row is written whenever the batch changed something
/// else of it (ea-id-inserts). So an indexed attr whose triple was retracted
/// gets a `null` row with the entity's next real update that carries its
/// `id`, as every SDK update does, and not before.
#[tokio::test]
async fn an_update_puts_back_the_nulls_of_retracted_indexed_attrs() {
    let pool = pool().await;
    let app = mk_app(&pool).await;
    let (id_attr, rank, due, title) = (
        Uuid::new_v4(),
        Uuid::new_v4(),
        Uuid::new_v4(),
        Uuid::new_v4(),
    );
    let blob = |id: Uuid, label: &str, unique: bool, index: bool| {
        json!(["add-attr", {
            "id": id, "forward-identity": [Uuid::new_v4(), "nul", label],
            "value-type": "blob", "cardinality": "one", "unique?": unique, "index?": index
        }])
    };
    transact_json(
        &pool,
        app,
        json!([
            blob(id_attr, "id", true, true),
            blob(rank, "rank", false, true),
            blob(due, "due", false, true),
            blob(title, "title", false, false),
        ]),
    )
    .await
    .unwrap();

    let e = Uuid::new_v4();
    // each step: the transaction, then the entity's triples without its `id`
    let steps = [
        (
            "create",
            json!([
                ["add-triple", e, id_attr, e],
                ["add-triple", e, rank, 1],
                ["add-triple", e, title, "a"]
            ]),
            vec![
                ("nul.due", json!(null)),
                ("nul.rank", json!(1)),
                ("nul.title", json!("a")),
            ],
        ),
        (
            "retract",
            json!([
                ["retract-triple", e, rank, 1],
                ["retract-triple", e, due, null]
            ]),
            vec![("nul.title", json!("a"))],
        ),
        (
            "only the id: nothing changed, so no id row is written",
            json!([["add-triple", e, id_attr, e]]),
            vec![("nul.title", json!("a"))],
        ),
        (
            "a rewrite of the value it holds",
            json!([["add-triple", e, id_attr, e], ["add-triple", e, title, "a"]]),
            vec![("nul.title", json!("a"))],
        ),
        (
            "a change without the id",
            json!([["add-triple", e, title, "b"]]),
            vec![("nul.title", json!("b"))],
        ),
        (
            "a merge: the add-triple group holds only the id",
            json!([
                ["add-triple", e, id_attr, e],
                ["deep-merge-triple", e, title, {"k": 1}]
            ]),
            vec![("nul.title", json!({"k": 1}))],
        ),
        (
            "an update: the attr it writes gets its value, the other its null",
            json!([["add-triple", e, id_attr, e], ["add-triple", e, rank, 2]]),
            vec![
                ("nul.due", json!(null)),
                ("nul.rank", json!(2)),
                ("nul.title", json!({"k": 1})),
            ],
        ),
    ];
    for (what, tx, want) in steps {
        transact_json(&pool, app, tx).await.unwrap();
        let mut got: Vec<(String, Value)> = entity_triples(&pool, app, e)
            .await
            .into_iter()
            .filter(|(l, _)| l != "nul.id")
            .collect();
        got.sort_by(|a, b| a.0.cmp(&b.0));
        let want: Vec<(String, Value)> =
            want.into_iter().map(|(l, v)| (l.to_string(), v)).collect();
        assert_eq!(got, want, "{what}");
    }

    // legacy's deep-merge-multi! has no indexed-null insert, even when the
    // merge itself writes the entity's `id`
    let merged = Uuid::new_v4();
    transact_json(
        &pool,
        app,
        json!([
            ["deep-merge-triple", merged, id_attr, merged],
            ["deep-merge-triple", merged, title, "m"]
        ]),
    )
    .await
    .unwrap();
    let mut labels: Vec<String> = entity_triples(&pool, app, merged)
        .await
        .into_iter()
        .map(|(l, _)| l)
        .collect();
    labels.sort();
    assert_eq!(labels, ["nul.id", "nul.title"]);
}
