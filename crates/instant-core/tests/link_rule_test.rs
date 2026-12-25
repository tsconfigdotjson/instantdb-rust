//! `link` / `unlink` permission rules against legacy's
//! `permissioned_transaction.clj` semantics: which checks a ref step runs,
//! what they see, and which failure a transaction reports. The differential
//! layer `linkperms` compares the same shapes with the legacy server.

mod common;

use common::*;
use instant_core::error::InstantError;
use instant_core::perms::{self, AuthCtx, Rules};
use instant_core::tx;
use serde_json::{json, Value};
use sqlx::PgPool;
use uuid::Uuid;

struct World {
    pool: PgPool,
    app: Uuid,
    ids: SchemaIds,
    /// a todo titled "t" without an owner
    todo: Uuid,
    /// an owner named "ann"
    owner: Uuid,
}

impl World {
    async fn new() -> World {
        let pool = pool().await;
        let app = mk_app(&pool).await;
        let (schema, ids) = todo_schema_steps();
        transact_json(&pool, app, schema).await.unwrap();
        let (todo, owner) = (Uuid::new_v4(), Uuid::new_v4());
        let w = World {
            pool,
            app,
            ids,
            todo,
            owner,
        };
        w.admin(json!([
            ["add-triple", todo, ids.todos_id, todo],
            ["add-triple", todo, ids.todos_title, "t"],
            ["add-triple", owner, ids.owners_id, owner],
            ["add-triple", owner, ids.owners_name, "ann"]
        ]))
        .await;
        w
    }

    async fn admin(&self, steps: Value) {
        transact_json(&self.pool, self.app, steps).await.unwrap();
    }

    /// Runs `steps` as a guest under `rules` and rolls back, returning the
    /// check results (`fail_fast` false: failed checks are listed).
    async fn run(
        &self,
        rules: &Value,
        steps: Value,
        fail_fast: bool,
    ) -> Result<Vec<Value>, InstantError> {
        let mut attrs = attrs_of(&self.pool, self.app).await;
        let mut dbtx = self.pool.begin().await.unwrap();
        let rules = Rules {
            code: rules.clone(),
        };
        let steps = tx::parse_tx_steps(&steps).unwrap();
        let (_, checks) = perms::permissioned_transact_checked(
            &mut dbtx,
            self.app,
            &mut attrs,
            steps,
            &rules,
            &AuthCtx::default(),
            &json!({}),
            fail_fast,
        )
        .await?;
        dbtx.rollback().await.unwrap();
        Ok(checks)
    }

    async fn allowed(&self, rules: Value, steps: Value) {
        if let Err(e) = self.run(&rules, steps.clone(), true).await {
            panic!("{rules} should allow {steps}: {e:?}");
        }
    }

    async fn fails(&self, rules: Value, steps: Value) -> InstantError {
        match self.run(&rules, steps.clone(), true).await {
            Ok(_) => panic!("{rules} should refuse {steps}"),
            Err(e) => e,
        }
    }

    /// The transaction is denied by a check on `etype`.
    async fn denied(&self, rules: Value, steps: Value, etype: &str) {
        let e = self.fails(rules.clone(), steps).await;
        assert_eq!(e.error_type, "permission-denied", "{rules}: {e:?}");
        assert_eq!(
            e.hint.unwrap()["input"],
            json!([etype, "object"]),
            "{rules}"
        );
    }

    fn link(&self) -> Value {
        json!(["add-triple", self.todo, self.ids.todos_owner, self.owner])
    }

    fn unlink(&self) -> Value {
        json!([
            "retract-triple",
            self.todo,
            self.ids.todos_owner,
            self.owner
        ])
    }

    /// create an owner through its unique name, and link the todo to it
    fn link_to_new_owner(&self) -> Value {
        let bob = json!([self.ids.owners_name, "bob"]);
        json!([
            ["add-triple", bob, self.ids.owners_id, bob],
            ["add-triple", self.todo, self.ids.todos_owner, bob]
        ])
    }
}

fn link_rule(rule: &str) -> Value {
    json!({"todos": {"allow": {"link": {"owner": rule}}}})
}
fn rev_link_rule(rule: &str) -> Value {
    json!({"owners": {"allow": {"link": {"todos": rule}}}})
}

/// A link target named by a lookup that only matches after the tx used to
/// skip the link rules of both sides.
#[tokio::test]
async fn link_rules_run_when_the_tx_creates_the_target() {
    let w = World::new().await;
    w.denied(link_rule("false"), w.link_to_new_owner(), "todos")
        .await;
    w.allowed(
        link_rule("actions.data == 'update' && actions.linkedData == 'create'"),
        w.link_to_new_owner(),
    )
    .await;
    // the reverse rule of the created side runs after the write, on the
    // entity as written
    w.denied(rev_link_rule("false"), w.link_to_new_owner(), "owners")
        .await;
    w.allowed(
        rev_link_rule(
            "actions.data == 'create' && actions.linkedData == 'update' && \
             data.name == 'bob' && linkedData.title == 't' && \
             data.ref('todos.title') == ['t']",
        ),
        w.link_to_new_owner(),
    )
    .await;
}

/// `linkedData` is unbound where the linked entity doesn't exist when the
/// check runs: a rule that reads it fails, one that is decided without it
/// doesn't.
#[tokio::test]
async fn missing_linked_data_is_an_evaluation_error() {
    let w = World::new().await;
    for rule in [
        "linkedData.name == 'bob'",
        "linkedData.name == 'bob' || data.title == 'x'",
        "linkedData.ref('todos.id') == []",
        // an unbound variable is reported before any ref is fetched
        "data.ref('owner.name') == ['x'] || linkedData.name == 'bob'",
    ] {
        let e = w.fails(link_rule(rule), w.link_to_new_owner()).await;
        assert_eq!(e.error_type, "permission-evaluation-failed", "{rule}");
    }
    for rule in [
        "actions.linkedData == 'create' || linkedData.name == 'ann'",
        "linkedData.name == 'ann' || actions.linkedData == 'create'",
        "actions.linkedData == 'create' ? true : linkedData.name == 'ann'",
    ] {
        w.allowed(link_rule(rule), w.link_to_new_owner()).await;
        w.allowed(link_rule(rule), json!([w.link()])).await;
    }
}

/// The reverse side's link rule sees the linked entity as the tx leaves it.
#[tokio::test]
async fn reverse_link_rule_sees_the_written_entity() {
    let w = World::new().await;
    let retitle = |title: &str| json!([["add-triple", w.todo, w.ids.todos_title, title], w.link()]);
    w.allowed(rev_link_rule("linkedData.title == 'ok'"), retitle("ok"))
        .await;
    w.denied(
        rev_link_rule("linkedData.title == 't'"),
        retitle("ok"),
        "owners",
    )
    .await;
    // the forward side reads the target as it was
    let rename = json!([["add-triple", w.owner, w.ids.owners_name, "zed"], w.link()]);
    w.allowed(link_rule("linkedData.name == 'ann'"), rename.clone())
        .await;
    w.denied(link_rule("linkedData.name == 'zed'"), rename, "todos")
        .await;
}

/// An uuid nothing is stored under has no entity to check: neither the
/// reverse link rule nor the fallback `view` runs.
#[tokio::test]
async fn links_to_a_missing_entity_only_check_the_existing_side() {
    let w = World::new().await;
    let steps = json!([["add-triple", w.todo, w.ids.todos_owner, Uuid::new_v4()]]);
    w.allowed(rev_link_rule("false"), steps.clone()).await;
    w.allowed(
        json!({"owners": {"allow": {"view": "false", "create": "false"}}}),
        steps.clone(),
    )
    .await;
    w.denied(link_rule("false"), steps.clone(), "todos").await;
    w.denied(
        json!({"todos": {"allow": {"update": "false"}}}),
        steps,
        "todos",
    )
    .await;
}

/// The fallback `view` covers a target the same tx creates.
#[tokio::test]
async fn fallback_views_a_target_created_in_the_tx() {
    let w = World::new().await;
    let bob = Uuid::new_v4();
    let steps = json!([
        ["add-triple", bob, w.ids.owners_id, bob],
        ["add-triple", bob, w.ids.owners_name, "bob"],
        ["add-triple", w.todo, w.ids.todos_owner, bob]
    ]);
    let view = |rule: &str| json!({"owners": {"allow": {"view": rule}}});
    w.denied(view("false"), steps.clone(), "owners").await;
    w.allowed(view("data.name == 'bob'"), steps).await;
}

/// A link by a lookup only finds an entity stored before the tx or written
/// through that lookup: it can't reach one the tx renames or creates by id
/// around the target's rules.
#[tokio::test]
async fn lookup_targets_match_before_the_tx() {
    let w = World::new().await;
    let by_name = json!([
        "add-triple",
        w.todo,
        w.ids.todos_owner,
        [w.ids.owners_name, "bob"]
    ]);
    let new = Uuid::new_v4();
    for steps in [
        json!([by_name.clone()]),
        json!([
            ["add-triple", w.owner, w.ids.owners_name, "bob"],
            by_name.clone()
        ]),
        json!([
            ["add-triple", new, w.ids.owners_id, new],
            ["add-triple", new, w.ids.owners_name, "bob"],
            by_name
        ]),
    ] {
        let e = w.fails(json!({}), steps).await;
        assert_eq!(e.error_type, "validation-failed");
        assert!(e.message.contains("lookup does not exist"), "{e:?}");
    }
}

/// Rule params of both ends of a link reach the checks of both.
#[tokio::test]
async fn rule_params_of_the_linked_entity_are_merged() {
    let w = World::new().await;
    let params = |eid: Uuid, etype: &str, p: Value| json!(["rule-params", eid, etype, p]);
    let on_owner = json!([params(w.owner, "owners", json!({"k": 1, "o": 1})), w.link()]);
    for rules in [
        json!({"todos": {"allow": {"update": "ruleParams.k == 1"}}}),
        link_rule("ruleParams.k == 1"),
    ] {
        w.allowed(rules.clone(), on_owner.clone()).await;
        w.denied(rules, json!([w.link()]), "todos").await;
    }
    let on_todo = json!([params(w.todo, "todos", json!({"k": 1})), w.link()]);
    let view = json!({"owners": {"allow": {"view": "ruleParams.k == 1"}}});
    w.allowed(view.clone(), on_todo).await;
    w.denied(view, json!([w.link()]), "owners").await;
    // an entity's own params win over the linked one's, and several steps
    // for one entity add up
    w.allowed(
        link_rule("ruleParams.k == 2 && ruleParams.o == 1 && ruleParams.p == 3"),
        json!([
            params(w.owner, "owners", json!({"k": 1, "o": 1})),
            params(w.todo, "todos", json!({"k": 2})),
            params(w.todo, "todos", json!({"p": 3})),
            w.link()
        ]),
    )
    .await;
}

/// The delete rule of an entity a cascade reaches sees the rule params given
/// for the entity named in the delete, and the cascade follows the links as
/// they were before the tx.
#[tokio::test]
async fn cascaded_deletes() {
    let w = World::new().await;
    let (notes_id, notes_todo, note) = (Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4());
    w.admin(json!([
        ["add-attr", {"id": notes_id, "forward-identity": [Uuid::new_v4(), "notes", "id"],
          "value-type": "blob", "cardinality": "one", "unique?": true, "index?": false}],
        ["add-attr", {"id": notes_todo, "forward-identity": [Uuid::new_v4(), "notes", "todo"],
          "reverse-identity": [Uuid::new_v4(), "todos", "notes"], "value-type": "ref",
          "cardinality": "one", "unique?": false, "index?": false, "on-delete": "cascade"}],
        ["add-triple", note, notes_id, note],
        ["add-triple", note, notes_todo, w.todo]
    ]))
    .await;
    let rules = json!({"notes": {"allow": {"delete": "ruleParams.k == 1"}}});
    let no_delete = json!({"notes": {"allow": {"delete": "false"}}});
    let delete = json!(["delete-entity", w.todo, "todos"]);
    w.denied(rules.clone(), json!([delete.clone()]), "notes")
        .await;
    w.allowed(
        rules,
        json!([["rule-params", w.todo, "todos", {"k": 1}], delete]),
    )
    .await;

    // what a delete cascades to is fixed before the write: a note linked to
    // the todo in the same tx stays, its delete rule never ran
    let other = Uuid::new_v4();
    w.admin(json!([
        ["add-triple", other, w.ids.todos_id, other],
        ["add-triple", other, w.ids.todos_title, "other"]
    ]))
    .await;
    let steps = json!([
        ["add-triple", note, notes_todo, other],
        ["delete-entity", other, "todos"]
    ]);
    w.allowed(no_delete.clone(), steps.clone()).await;
    w.admin(steps).await;
    assert_eq!(entity_triples(&w.pool, w.app, note).await.len(), 1);
    // ...and one moved away from it in the same tx goes with it
    w.admin(json!([["add-triple", note, notes_todo, w.todo]]))
        .await;
    let third = Uuid::new_v4();
    let steps = json!([
        ["add-triple", note, notes_todo, third],
        ["delete-entity", w.todo, "todos"]
    ]);
    w.denied(no_delete, steps.clone(), "notes").await;
    w.admin(steps).await;
    assert_eq!(entity_triples(&w.pool, w.app, note).await.len(), 0);
}

/// Writes through an attr the same tx adds used to run no pre-check at all.
#[tokio::test]
async fn writes_through_an_inline_attr_are_checked() {
    let w = World::new().await;
    let extra = Uuid::new_v4();
    w.denied(
        json!({"todos": {"allow": {"update": "false"}}}),
        json!([
            ["add-attr", {"id": extra, "forward-identity": [Uuid::new_v4(), "todos", "extra"],
              "value-type": "blob", "cardinality": "one", "unique?": false, "index?": false}],
            ["add-triple", w.todo, extra, 1]
        ]),
        "todos",
    )
    .await;
    let boss = Uuid::new_v4();
    let link = json!([
        ["add-attr", {"id": boss, "forward-identity": [Uuid::new_v4(), "todos", "boss"],
          "reverse-identity": [Uuid::new_v4(), "owners", "bossed"],
          "value-type": "ref", "cardinality": "many", "unique?": false, "index?": false}],
        ["add-triple", w.todo, boss, w.owner]
    ]);
    for (etype, action) in [
        ("todos", json!({"link": {"$default": "false"}})),
        ("owners", json!({"link": {"$default": "false"}})),
        ("todos", json!({"update": "false"})),
        ("owners", json!({"view": "false"})),
    ] {
        w.denied(json!({etype: {"allow": action}}), link.clone(), etype)
            .await;
    }
}

/// Link / unlink rules aren't validated when rules are saved: one that
/// doesn't parse fails every transaction that loads it, with its path, even
/// for the other action.
#[tokio::test]
async fn a_link_rule_that_does_not_compile_is_a_validation_error() {
    let w = World::new().await;
    for (rules, path) in [
        (
            link_rule("linkedData.name =="),
            json!(["todos", "allow", "link", "owner"]),
        ),
        (
            json!({"owners": {"allow": {"unlink": {"$default": "nope == 1"}}}}),
            json!(["owners", "allow", "unlink", "$default"]),
        ),
        // `actions` is only declared for link rules
        (
            json!({"todos": {"allow": {"unlink": {"owner": "actions.data == 'update'"}}}}),
            json!(["todos", "allow", "unlink", "owner"]),
        ),
    ] {
        for step in [w.link(), w.unlink()] {
            let e = w.fails(rules.clone(), json!([step])).await;
            assert_eq!(e.error_type, "validation-failed", "{rules}: {e:?}");
            assert_eq!(e.hint.unwrap()["input"], path);
        }
    }
}

/// Every check is evaluated before any verdict counts, and the ones that
/// need a `ref()` are judged after the others.
#[tokio::test]
async fn evaluation_errors_and_refs_decide_the_reported_check() {
    let w = World::new().await;
    let steps = json!([
        ["add-triple", w.owner, w.ids.owners_name, "zed"],
        ["add-triple", w.todo, w.ids.todos_title, "x"],
        w.link()
    ]);
    let rules = |owners_update: &str, todos_update: &str, link: &str| {
        json!({
            "owners": {"allow": {"update": owners_update}},
            "todos": {"allow": {"update": todos_update, "link": {"owner": link}}}
        })
    };
    let e = w
        .fails(rules("false", "true", "1 / 0 == 1"), steps.clone())
        .await;
    assert_eq!(e.error_type, "permission-evaluation-failed");
    w.denied(rules("false", "false", "true"), steps.clone(), "owners")
        .await;
    w.denied(
        rules("data.ref('todos.id') != []", "false", "true"),
        steps,
        "todos",
    )
    .await;
}

/// A `ref()` path that names no attribute fails the request when the rule
/// needs it fetched, even next to a ref that would decide the rule; one that
/// is decided without any ref never fetches it. `newData` has no `ref`.
#[tokio::test]
async fn unknown_ref_paths_and_new_data_refs() {
    let w = World::new().await;
    let steps = json!([w.link()]);
    for rule in [
        "data.ref('nope.name') == []",
        "data.ref('owner.name') == [] || data.ref('nope.name') == []",
        "data.ref('owner.name') == ['x'] && linkedData.ref('nope.name') == []",
    ] {
        let e = w.fails(link_rule(rule), steps.clone()).await;
        assert_eq!(e.error_type, "record-not-found", "{rule}");
    }
    w.allowed(
        link_rule("data.ref('nope.name') == [] || data.title == 't'"),
        steps.clone(),
    )
    .await;
    // the second ref is only reached once the first is known
    w.allowed(
        link_rule("data.ref('owner.name') == [] ? linkedData.ref('todos.id') == [] : false"),
        steps.clone(),
    )
    .await;
    let e = w
        .fails(link_rule("newData.ref('owner.name') == []"), steps)
        .await;
    assert_eq!(e.error_type, "permission-evaluation-failed");
}

/// The delete rule of an entity that doesn't exist reads nulls.
#[tokio::test]
async fn deleting_a_missing_entity_reads_nulls() {
    let w = World::new().await;
    let steps = json!([["delete-entity", Uuid::new_v4(), "todos"]]);
    let rules = |rule: &str| json!({"todos": {"allow": {"delete": rule}}});
    w.denied(rules("data.title == 't'"), steps.clone(), "todos")
        .await;
    w.allowed(
        rules("data.title == null && data.ref('owner.id') == []"),
        steps,
    )
    .await;
}

/// Moving a cardinality-one link and deleting an entity drop a link without
/// an unlink step, so no `unlink` rule runs.
#[tokio::test]
async fn implied_unlinks_do_not_run_unlink_rules() {
    let w = World::new().await;
    let other = Uuid::new_v4();
    w.admin(json!([
        ["add-triple", other, w.ids.owners_id, other],
        w.link()
    ]))
    .await;
    let rules = json!({
        "todos": {"allow": {"unlink": {"$default": "false"}}},
        "owners": {"allow": {"unlink": {"$default": "false"}}}
    });
    w.allowed(
        rules.clone(),
        json!([["add-triple", w.todo, w.ids.todos_owner, other]]),
    )
    .await;
    w.allowed(rules.clone(), json!([["delete-entity", w.todo, "todos"]]))
        .await;
    w.denied(rules, json!([w.unlink()]), "todos").await;
}

/// Unlink rules see both ends as they were, the entity without the label as
/// `newData`, and no `linkedData` for an end that doesn't exist.
#[tokio::test]
async fn unlink_rule_bindings() {
    let w = World::new().await;
    w.admin(json!([w.link()])).await;
    let steps = json!([["add-triple", w.todo, w.ids.todos_title, "new"], w.unlink()]);
    w.allowed(
        json!({
            "todos": {"allow": {"unlink": {"owner":
                "data.title == 't' && newData.title == 'new' && data.owner != null && \
                 newData.owner == null && linkedData.name == 'ann' && \
                 data.ref('owner.name') == ['ann'] && linkedData.ref('todos.title') == ['t']"}}},
            "owners": {"allow": {"unlink": {"todos": "linkedData.title == 't' && data.name == 'ann'"}}}
        }),
        steps,
    )
    .await;
    let gone = json!([["retract-triple", w.todo, w.ids.todos_owner, Uuid::new_v4()]]);
    let unlink = |rule: &str| json!({"todos": {"allow": {"unlink": {"owner": rule}}}});
    w.allowed(unlink("data.title == 't'"), gone.clone()).await;
    let e = w.fails(unlink("linkedData.name == 'ann'"), gone).await;
    assert_eq!(e.error_type, "permission-evaluation-failed");
}

/// What the perms-check sandbox lists for a link.
#[tokio::test]
async fn sandbox_check_results() {
    let w = World::new().await;
    // no rule applies: legacy lists the checks with an empty program
    let checks = w.run(&json!({}), json!([w.link()]), false).await.unwrap();
    let summary = |checks: &[Value]| -> Vec<Value> {
        checks
            .iter()
            .map(|c| json!([c["action"], c["etype"], c["check-result"], c["program"]]))
            .collect()
    };
    assert_eq!(
        summary(&checks),
        [
            json!(["update", "todos", true, {}]),
            json!(["view", "owners", true, {}])
        ]
    );
    // a check without a rule keeps its place before one with a rule, and one
    // that needs a ref comes after both
    let checks = w
        .run(
            &json!({
                "todos": {"allow": {"update": "data.ref('owner.name') == []"}},
                "owners": {"allow": {"update": "true"}}
            }),
            json!([w.link(), ["add-triple", w.owner, w.ids.owners_name, "ann"]]),
            false,
        )
        .await
        .unwrap();
    let order: Vec<Value> = checks
        .iter()
        .map(|c| json!([c["action"], c["etype"]]))
        .collect();
    assert_eq!(
        order,
        [
            json!(["view", "owners"]),
            json!(["update", "owners"]),
            json!(["update", "todos"])
        ]
    );
    let checks = w.run(&json!({}), json!([w.link()]), false).await.unwrap();
    // the bindings hold the stored labels only
    assert_eq!(
        checks[0]["bindings"],
        json!({
            "data": {"id": w.todo, "title": "t"},
            "new-data": {"id": w.todo, "title": "t", "owner": w.owner},
            "rule-params": null,
            "modified-fields": ["owner"]
        })
    );
    // a rule's own value is the check-result, and a boolean rule stays one
    let checks = w
        .run(
            &json!({
                "todos": {"allow": {"link": {"owner": "linkedData.name"}}},
                "owners": {"allow": {"link": {"$default": false}}}
            }),
            json!([w.link(), w.link()]),
            false,
        )
        .await
        .unwrap();
    assert_eq!(checks.len(), 2, "equal checks run once: {checks:?}");
    assert_eq!(checks[0]["check-result"], json!("ann"));
    assert_eq!(checks[0]["check-pass?"], json!(true));
    assert_eq!(
        checks[0]["bindings"]["actions"],
        json!({"data": "update", "linkedData": "update"})
    );
    assert_eq!(checks[0]["bindings"]["linked-etype"], json!("owners"));
    assert_eq!(checks[1]["check-pass?"], json!(false));
    assert_eq!(checks[1]["program"]["display-code"], json!(false));
}

/// An entity that only has links of cardinality many, and no `id`, doesn't
/// exist yet for the rules: the next write to it is a create.
#[tokio::test]
async fn an_entity_with_many_links_only_is_created_by_the_next_write() {
    let w = World::new().await;
    let (watch, new) = (Uuid::new_v4(), Uuid::new_v4());
    w.admin(json!([
        ["add-attr", {"id": watch, "forward-identity": [Uuid::new_v4(), "todos", "watch"],
          "reverse-identity": [Uuid::new_v4(), "owners", "watchers"], "value-type": "ref",
          "cardinality": "many", "unique?": false, "index?": false}],
        ["add-triple", new, watch, w.owner]
    ]))
    .await;
    let write = json!([
        ["add-triple", new, w.ids.todos_id, new],
        ["add-triple", new, w.ids.todos_title, "x"]
    ]);
    w.allowed(
        json!({"todos": {"allow": {"update": "false"}}}),
        write.clone(),
    )
    .await;
    w.denied(
        json!({"todos": {"allow": {"create": "false"}}}),
        write.clone(),
        "todos",
    )
    .await;
    w.admin(write.clone()).await;
    w.denied(
        json!({"todos": {"allow": {"update": "false"}}}),
        write,
        "todos",
    )
    .await;
}

/// `linkedData.ref` in a reverse rule starts from the entity a lookup found.
/// Legacy throws there: `linkedData.id` is the lookup.
#[tokio::test]
async fn linked_ref_of_an_entity_named_by_a_lookup() {
    let w = World::new().await;
    let slug = Uuid::new_v4();
    w.admin(json!([
        ["add-attr", {"id": slug, "forward-identity": [Uuid::new_v4(), "todos", "slug"],
          "value-type": "blob", "cardinality": "one", "unique?": true, "index?": true}],
        ["add-triple", w.todo, slug, "s"],
        w.link()
    ]))
    .await;
    let by_slug = json!([slug, "s"]);
    let steps = json!([
        ["add-triple", by_slug, w.ids.todos_id, by_slug],
        ["add-triple", by_slug, w.ids.todos_owner, w.owner]
    ]);
    w.allowed(
        rev_link_rule("linkedData.ref('owner.name') == ['ann']"),
        steps.clone(),
    )
    .await;
    w.denied(
        rev_link_rule("linkedData.ref('owner.name') == []"),
        steps,
        "owners",
    )
    .await;
}

/// The two sides of a self link are two checks, also when `$default` is the
/// rule of both.
#[tokio::test]
async fn both_sides_of_a_self_link_are_listed() {
    let w = World::new().await;
    let parent = Uuid::new_v4();
    w.admin(json!([
        ["add-attr", {"id": parent, "forward-identity": [Uuid::new_v4(), "todos", "parent"],
          "reverse-identity": [Uuid::new_v4(), "todos", "children"], "value-type": "ref",
          "cardinality": "one", "unique?": false, "index?": false}],
        ["add-triple", w.todo, parent, w.todo]
    ]))
    .await;
    let rules = json!({"todos": {"allow": {"unlink": {"$default": "true"}}}});
    let unlink = json!(["retract-triple", w.todo, parent, w.todo]);
    let checks = w
        .run(&rules, json!([unlink.clone(), unlink]), false)
        .await
        .unwrap();
    assert_eq!(checks.len(), 2, "{checks:?}");
}
