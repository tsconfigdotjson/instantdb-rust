// `link` / `unlink` permission-rule layer of the differential harness
// (`linkperms`).
//
// Which checks a link or unlink runs is decided per side of the link
// (permissioned_transaction.clj pre-checks / post-create-checks): an explicit
// `allow.link.<label>` / `allow.unlink.<label>` (or its `$default`) on either
// side replaces the fallback, which is `update` on the forward entity and
// `view` on the other one. Each rule sees `data`, `newData`, `linkedData` and
// (link only) `actions`, before or after the write depending on whether its
// entity existed.
//
// A *world* is a pair of namespaces with their own rules and entities:
//   lt<i> ("T"): title, n, slug (unique), email
//                project (one)  <-> P.tasks
//                watch   (many) <-> P.watchers
//                parent  (one)  <-> T.children
//                boss    (one)  <-> P.minions, deleted with its P
//   lp<i> ("P"): name, slug (unique)
// and a script of transactions. Every transaction runs as a guest or a
// signed-in user, first through `/admin/transact_perms_check` (dry run) and
// then for real over the socket or impersonated `/admin/transact`. Compared
// on both servers: the sandbox's whole check list (order, programs, bindings,
// results), the whole reply envelope, the stored state after the transaction,
// what the guest may see of it, and a live subscription, which must reach
// that state after a write and stay on it after a refusal.
//
// The fixed worlds pin every rule position, binding and tx shape; the seed
// adds generated ones.
//
// Usage: node fuzz-link-perms.mjs <app-id-legacy> <app-id-rust> <admin-token> [seed] [worlds]
// Env: LEGACY_URL, RUST_URL, LEGACY_DATABASE_URL, RUST_DATABASE_URL,
//      DUMP=1 prints every outcome, ONLY=<regex> runs the matching worlds

import { canon, connect, firstDifference, makeIdFactory, psql, uuid } from "./lib.mjs";

const [appIdLegacy, appIdRust, adminToken] = process.argv.slice(2);
const seed = Number(process.argv[5] ?? 901);
const count = Number(process.argv[6] ?? 30);
if (!appIdLegacy || !appIdRust || !adminToken)
  throw new Error("usage: node fuzz-link-perms.mjs <app-id-legacy> <app-id-rust> <admin-token> [seed] [worlds]");

const SERVERS = {
  legacy: {
    url: process.env.LEGACY_URL || "http://localhost:8891",
    db: process.env.LEGACY_DATABASE_URL || "postgres://instant:instant@localhost:8890/instant",
    appId: appIdLegacy,
  },
  rust: {
    url: process.env.RUST_URL || "http://localhost:8888",
    db: process.env.RUST_DATABASE_URL || "postgres://instant:instant@localhost:5432/instant",
    appId: appIdRust,
  },
};
const EMAIL = "linkperms@example.com";
// legacy evicts its rule cache off the WAL feed
const RULES_SETTLE_MS = 1500;
const CONVERGE_MS = 10000;
const PARALLEL_WORLDS = 6;

// ---------------------------------------------------------------------------
// seeded rng (mulberry32)

function rng(s) {
  let a = s >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}
const rand = rng(seed);
const pick = (xs) => xs[Math.floor(rand() * xs.length)];
const chance = (p) => rand() < p;

// ---------------------------------------------------------------------------
// steps, written with entity names: `t*` are T entities, `p*` P ones, and
// `~t1` names t1 by its slug (a lookup). t1 t2 t3 p1 p2 are seeded (t1 is
// linked to p1 through project and watch); any other name is a new id.

const SEEDED = ["t1", "t2", "t3", "p1", "p2"];
const bare = (name) => name.replace("~", "");
const slugOf = (name) => `slug-${bare(name)}`;
const kindOf = (name) => (bare(name)[0] === "t" ? "T" : "P");
const up = (name, vals = {}) => ["update", kindOf(name), name, vals];
const create = (name, vals = {}) => ["create", kindOf(name), name, vals];
const merge = (name, vals) => ["merge", kindOf(name), name, vals];
const link = (name, label, ...targets) => ["link", kindOf(name), name, { [label]: targets }];
const unlink = (name, label, ...targets) => ["unlink", kindOf(name), name, { [label]: targets }];
const del = (name) => ["delete", kindOf(name), name];
const params = (name, p) => ["ruleParams", kindOf(name), name, p];
// one transaction; opts: as ("user"), via ("ws" | "http"), checkOnly,
// override (rules-override for the sandbox), exception (id), omitIds (socket
// steps without the `id` triples clients send)
const tx = (steps, opts = {}) => ({ steps, ...opts });

const WORLDS = [];
const world = (name, rules, ops) => WORLDS.push({ name, rules, ops });
const T = (allow, bind) => ({ T: { allow, ...(bind ? { bind } : {}) } });
const P = (allow, bind) => ({ P: { allow, ...(bind ? { bind } : {}) } });

// --- which rule applies: label, $default, fallback, either side
const PLAIN = () => [
  tx([link("t2", "project", "p1")]),
  tx([unlink("t2", "project", "p1")], { via: "http" }),
  tx([link("p2", "tasks", "t3")]),
  tx([unlink("p2", "tasks", "t3")]),
];
world("pick/none", {}, PLAIN());
for (const [name, rule] of [["true", "true"], ["false", "false"], ["bool-true", true], ["bool-false", false]]) {
  world(`pick/fwd-label-${name}`, T({ link: { project: rule }, unlink: { project: rule } }), PLAIN());
  world(`pick/rev-label-${name}`, P({ link: { tasks: rule }, unlink: { tasks: rule } }), PLAIN());
}
world("pick/fwd-default", T({ link: { $default: "false" }, unlink: { $default: "false" } }), PLAIN());
world("pick/rev-default", P({ link: { $default: "false" }, unlink: { $default: "false" } }), PLAIN());
world("pick/label-over-default", T({ link: { $default: "false", project: "true" }, unlink: { $default: "true", project: "false" } }), [
  ...PLAIN(),
  tx([link("t2", "watch", "p2")]),
  tx([unlink("t1", "watch", "p1")]),
]);
world("pick/other-label-only", T({ update: "false", link: { watch: "true" }, unlink: { watch: "true" } }), [
  tx([link("t2", "project", "p1")]),
  tx([link("t2", "watch", "p1", "p2")]),
  tx([unlink("t2", "watch", "p1")]),
  tx([unlink("t1", "project", "p1")]),
]);
world("pick/one-side-replaces-both", { ...T({ update: "false", link: { project: "true" } }), ...P({ view: "false" }) }, PLAIN());
world("pick/other-side-replaces-both", { ...T({ update: "false" }), ...P({ view: "false", link: { tasks: "true" }, unlink: { tasks: "true" } }) }, PLAIN());
world("pick/both-sides", { ...T({ link: { project: "true" }, unlink: { project: "true" } }), ...P({ link: { tasks: "data.name == 'p2'" }, unlink: { tasks: "data.name == 'p1'" } }) }, PLAIN());
world("pick/fallback-update", T({ update: "false" }), PLAIN());
world("pick/fallback-view", P({ view: "data.name == 'p1'" }), PLAIN());
world("pick/namespace-default-does-not-reach", T({ $default: "false" }), PLAIN());
world("pick/not-a-map", T({ link: "false", unlink: "false" }), PLAIN());

// --- bindings
const BIND_OPS = () => [
  tx([link("t2", "project", "p2")]),
  tx([up("t2", { title: "new" }), link("t2", "project", "p1")]),
  tx([link("t2", "project", "p2"), up("p2", { name: "new" })], { as: "user" }),
  tx([up("tn", { title: "tn" }), link("tn", "project", "p1")]),
  tx([up("pn", { name: "pn" }), link("pn", "tasks", "t3")]),
  tx([up("tm", { title: "tm" }), up("pm", { name: "pm" }), link("tm", "project", "pm")], { via: "http" }),
];
const UNBIND_OPS = () => [
  tx([unlink("t1", "project", "p1")], { checkOnly: true }),
  tx([up("t1", { title: "new" }), unlink("t1", "project", "p1")], { checkOnly: true, as: "user" }),
  tx([unlink("p1", "tasks", "t1"), up("p1", { name: "new" })]),
  tx([unlink("t1", "watch", "p1")], { as: "user" }),
  // never linked, and an end that doesn't exist
  tx([unlink("t2", "project", "p1")]),
  tx([unlink("t2", "project", "px")]),
];
const both = (rule) => ({ project: rule, watch: rule });
const revBoth = (rule) => ({ tasks: rule, watchers: rule });
for (const [name, rule] of Object.entries({
  data: "data.title == 't2' || data.title == 'tn'",
  "new-data": "newData.title == 'new' || newData.title == data.title",
  linked: "linkedData.name == 'p1' || linkedData.name == 'pm'",
  "linked-guarded": "actions.linkedData == 'create' || linkedData.name == 'p1'",
  "action-data": "actions.data == 'create'",
  "action-linked": "actions.linkedData == 'update'",
  "actions-index": "actions['data'] == 'update' && actions['linkedData'] == 'update'",
  "actions-missing-key": "actions.nope == null",
  auth: "auth.email == 'linkperms@example.com'",
  "auth-null": "auth.id == null",
  "rule-params": "ruleParams.k == null",
  "modified-fields": "'project' in request.modifiedFields",
  "data-ref": "data.ref('project.name') == ['p1'] || data.ref('watch.name') == []",
  "linked-ref": "linkedData.ref('tasks.title') == ['t1']",
  "new-data-label": "newData.project != null && data.project == null",
})) {
  world(`link-bind/${name}`, T({ link: both(rule) }), BIND_OPS());
}
for (const [name, rule] of Object.entries({
  data: "data.name == 'p1' || data.name == 'pn'",
  "new-data": "newData.name == data.name",
  linked: "linkedData.title == 'new' || linkedData.title == 'tn' || linkedData.title == 't3'",
  "action-data": "actions.data == 'create'",
  "action-linked": "actions.linkedData == 'create'",
  "linked-ref": "linkedData.ref('project.name') == []",
  auth: "auth.id != null",
})) {
  world(`rev-link-bind/${name}`, P({ link: revBoth(rule) }), BIND_OPS());
}
for (const [name, rule] of Object.entries({
  data: "data.title == 't1' && data.project != null",
  "new-data": "newData.title == 'new' && newData.project == null",
  linked: "linkedData.name == 'p1'",
  "linked-guarded": "data.title == 't2' || linkedData.name == 'p1'",
  auth: "auth.id != null",
  "data-ref": "data.ref('project.name') == ['p1']",
  "linked-ref": "'t1' in linkedData.ref('tasks.title')",
})) {
  world(`unlink-bind/${name}`, T({ unlink: both(rule) }), UNBIND_OPS());
}
for (const [name, rule] of Object.entries({
  data: "data.name == 'p1'",
  "new-data": "newData.name == 'new'",
  linked: "linkedData.title == 't1'",
  "linked-ref": "linkedData.ref('watch.name') == ['p1']",
})) {
  world(`rev-unlink-bind/${name}`, P({ unlink: revBoth(rule) }), UNBIND_OPS());
}
world(
  "bind/binds",
  T({ link: { project: "isP1 && isUpdate" }, unlink: { project: "!isP1" } }, ["isP1", "linkedData.name == 'p1'", "isUpdate", "actions.data == 'update'"]),
  [tx([link("t2", "project", "p1")]), tx([link("t2", "project", "p2")])],
);

// --- transactions that combine steps
world("combo/create-and-link", { ...T({ create: "false", link: { project: "actions.data == 'create'" } }) }, [
  // the id write is a plain create, whatever the link rule says
  tx([up("tn", { title: "tn" }), link("tn", "project", "p1")]),
  tx([link("tn", "project", "p1")]),
  tx([link("t2", "project", "p1")]),
]);
world("combo/fallback-create", { ...T({ create: "data.ref('project.name') == ['p1']" }) }, [
  tx([up("tn", { title: "tn" }), link("tn", "project", "p2")]),
  tx([up("tn", { title: "tn" }), link("tn", "project", "p1")]),
  tx([link("tm", "project", "p1")], { via: "http" }),
]);
world("combo/fallback-view-of-a-created-target", P({ view: "data.name == 'ok'" }), [
  tx([up("pn", { name: "no" }), link("t2", "project", "pn")]),
  tx([up("pn", { name: "ok" }), link("t2", "project", "pn")]),
  tx([up("pn", { name: "no" }), link("t3", "project", "pn")]),
]);
world("combo/update-rule-and-link-rule", T({ update: "newData.title != 'bad'", link: { project: "newData.title != 'worse'" } }), [
  tx([up("t2", { title: "bad" }), link("t2", "project", "p1")]),
  tx([up("t2", { title: "worse" }), link("t2", "project", "p1")]),
  tx([up("t2", { title: "good" }), link("t2", "project", "p1")]),
]);
world("combo/replace-card-one", { ...T({ link: { project: "true" }, unlink: { $default: "false" } }), ...P({ unlink: { $default: "false" } }) }, [
  tx([link("t1", "project", "p2")]),
  tx([link("p1", "tasks", "t1")], { via: "http" }),
  tx([unlink("t1", "project", "p1")]),
  tx([unlink("t1", "project", "p1"), link("t1", "project", "p2")]),
]);
world("combo/link-and-unlink", T({ link: { project: "linkedData.name == 'p2'" }, unlink: { project: "linkedData.name == 'p1'" } }), [
  tx([unlink("t1", "project", "p1"), link("t1", "project", "p2")]),
  tx([link("t1", "project", "p2"), unlink("t1", "project", "p2")]),
  tx([link("t1", "watch", "p2"), unlink("t1", "watch", "p1")]),
]);
world("combo/delete", { ...T({ delete: "data.title != 't2'", unlink: { $default: "false" } }), ...P({ unlink: { $default: "false" } }) }, [
  tx([unlink("t1", "project", "p1"), del("t1")]),
  tx([link("t2", "project", "p1"), del("t2")]),
  tx([del("t1")]),
  tx([del("p1")]),
  tx([link("t3", "project", "p1")]),
]);
world("cascade/rule-params", T({ delete: "ruleParams.k == 1" }), [
  tx([link("t1", "boss", "p1")]),
  tx([del("p1")]),
  tx([unlink("t1", "boss", "p1"), del("p1")]),
  tx([params("p1", { k: 1 }), del("p1")], { via: "http" }),
]);
world("cascade/linked-in-the-tx", T({ delete: "false" }), [
  tx([link("t2", "boss", "p2"), del("p2")]),
]);
world("cascade/moved-in-the-tx", T({ delete: "data.title == 't1'" }), [
  tx([link("t1", "boss", "p1"), link("t2", "boss", "p1")]),
  tx([link("t2", "boss", "p2"), del("p1")]),
  tx([unlink("t2", "boss", "p1")]),
  tx([link("t1", "boss", "p2"), del("p1")]),
]);
world("combo/delete-missing", T({ delete: "data.title == null", create: "false" }), [
  tx([del("tn")]),
  tx([del("t1")]),
  tx([del("tn"), link("tn", "project", "p1")], { via: "http" }),
]);
world("combo/delete-missing-denied", T({ delete: "data.title == 't1' && data.ref('project.name') == ['p1']" }), [
  tx([del("tn")]),
  tx([del("t1")]),
]);
world("combo/delete-and-relink", T({ delete: "true", create: "false", link: { project: "actions.data == 'update'" } }), [
  tx([del("t1"), link("t1", "project", "p2")]),
]);
world("combo/self-link", T({ link: { parent: "linkedData.title == 't1'", children: "data.title == 't1'" }, unlink: { parent: "data.title == 't2'", children: "true" } }), [
  tx([link("t2", "parent", "t1")]),
  tx([link("t1", "children", "t3")]),
  tx([link("t1", "parent", "t2")]),
  tx([link("t1", "parent", "t1")]),
  tx([unlink("t1", "children", "t3")]),
  tx([unlink("t1", "children", "t2")]),
]);
world("combo/order-pre", { ...T({ update: "false", link: { project: "false" }, unlink: { project: "false" } }), ...P({ update: "false" }) }, [
  tx([up("p1", { name: "x" }), link("t2", "project", "p1")]),
  tx([link("t2", "project", "p1"), up("p1", { name: "x" })]),
  tx([unlink("t1", "project", "p1"), up("p1", { name: "x" })]),
]);
world("combo/order-pre-before-post", { ...T({ create: "false" }), ...P({ update: "false" }) }, [
  tx([up("tn", { title: "tn" }), up("p1", { name: "x" })]),
  tx([up("tn", { title: "tn" }), link("tn", "project", "p1")]),
]);
world("combo/order-refs-last", { ...T({ link: { project: "data.ref('watch.name') == ['no']" } }), ...P({ update: "false" }) }, [
  tx([link("t2", "project", "p1"), up("p1", { name: "x" })]),
]);
world("combo/ref-is-pre-tx", T({ link: { project: "data.ref('watch.name') == ['p1']" } }), [
  tx([link("t2", "watch", "p1"), link("t2", "project", "p1")]),
  tx([link("t1", "project", "p2"), unlink("t1", "watch", "p1")]),
]);
world("combo/ref-is-post-tx-for-a-create", T({ link: { project: "data.ref('watch.name') == ['p1'] && linkedData.ref('tasks.title') == ['tn']" } }), [
  tx([up("tn", { title: "tn" }), link("tn", "watch", "p1"), link("tn", "project", "p2")]),
  tx([up("tm", { title: "tn" }), link("tm", "project", "p2")]),
]);
world("combo/failing-step", T({ link: { project: "false" }, unlink: { project: "true" } }), [
  tx([link("t2", "project", "p1"), create("t2", { title: "again" })]),
  tx([unlink("t1", "project", "p1"), create("t1", { title: "again" })]),
]);
world("combo/merge", T({ update: "newData.title == 'm'", link: { project: "newData.title == 'm'" } }), [
  tx([merge("t2", { title: "m" }), link("t2", "project", "p1")]),
  tx([merge("t3", { title: "n" }), link("t3", "project", "p1")]),
]);

// --- rule params: both ends' reach the checks of both
world("params/fallback", { ...T({ update: "ruleParams.k == 1", create: "ruleParams.k == 1" }), ...P({ view: "ruleParams.v == 1" }) }, [
  tx([link("t2", "project", "p2")]),
  tx([params("p2", { k: 1 }), link("t2", "project", "p2")]),
  tx([params("t2", { k: 1, v: 1 }), link("t2", "project", "p2")]),
  tx([params("p2", { k: 1, v: 1 }), link("tn", "project", "p2")]),
]);
world("params/link", { ...T({ link: { project: "ruleParams.k == 1 && ruleParams.o == 2" } }), ...P({ link: { tasks: "ruleParams.k == 3" } }) }, [
  tx([params("t2", { k: 1 }), params("p2", { k: 3, o: 2 }), link("t2", "project", "p2")]),
  tx([params("t2", { k: 1 }), params("t2", { o: 2 }), link("t2", "project", "p2")]),
  tx([params("t2", { k: 3 }), link("t2", "project", "p2")]),
]);
world("params/unlink", T({ unlink: { project: "ruleParams.k == 1" } }), [
  tx([unlink("t1", "project", "p1")]),
  tx([params("p1", { k: 1 }), unlink("t1", "project", "p1")]),
]);

// --- lookups
// both sides under $default: two checks, though equal
world("combo/self-link-default", T({ link: { $default: "actions.data == 'update'" }, unlink: { $default: "data.title == 't1'" } }), [
  tx([link("t1", "parent", "t1")]),
  tx([link("t1", "parent", "t1")], { via: "http" }),
  tx([unlink("t2", "parent", "t2")]),
  tx([unlink("t1", "parent", "t1")]),
]);
// a link step alone (no `id` over the socket) of cardinality many: the entity
// doesn't exist yet for the next write
world("combo/many-link-only", T({ update: "false", delete: "data.title == null", create: "data.title != 'no'" }), [
  tx([link("tn", "watch", "p1")]),
  tx([up("tn", { title: "no" })]),
  tx([link("t3", "parent", "tn")]),
  tx([del("tn")]),
  tx([link("p1", "watchers", "tn")]),
  tx([up("tn", { title: "tn" })]),
  tx([up("tn", { title: "x" })]),
]);
world("combo/many-link-only-linked", P({ link: { tasks: "actions.linkedData == 'create'", watchers: "actions.linkedData == 'create'" } }), [
  tx([link("tn", "watch", "p1")]),
  tx([link("tn", "watch", "p2")]),
  tx([link("tn", "project", "p2")]),
  tx([link("tn", "watch", "p1")]),
]);
world("lookup/existing", T({ link: { project: "linkedData.name == 'p1'" }, unlink: { project: "linkedData.name == 'p2'" } }), [
  tx([link("~t2", "project", "~p2")]),
  tx([link("~t2", "project", "~p1")]),
  tx([unlink("~t2", "project", "~p1")]),
  tx([link("p1", "tasks", "~t3")], { via: "http" }),
]);
world("lookup/created-entity", T({ link: { project: "actions.data == 'create' && data.slug != null" } }), [
  tx([up("~tn", { title: "tn" }), link("~tn", "project", "p1")]),
  tx([link("~tm", "project", "~p1")], { via: "http" }),
]);
world("lookup/created-target", T({ link: { project: "actions.linkedData == 'create'" } }), [
  tx([up("~pn", { name: "pn" }), link("t2", "project", "~pn")]),
  tx([link("t2", "project", "~p1")]),
]);
world("lookup/created-target-denied", T({ link: { project: "false" } }), [
  tx([up("~pn", { name: "pn" }), link("t2", "project", "~pn")]),
]);
world("lookup/created-target-unbound", T({ link: { project: "linkedData.name == 'pn'" } }), [
  tx([up("~pn", { name: "pn" }), link("t2", "project", "~pn")]),
]);

// --- targets that don't exist
world("missing/lookup-target", { ...T({ link: { watch: "true" } }), ...P({ create: "false" }) }, [
  tx([link("t2", "project", "~pn")]),
  tx([link("t2", "watch", "~pn")], { via: "http" }),
  tx([unlink("t1", "project", "~pn")]),
  // given the lookup's value by the same tx, under its id
  tx([up("p2", { slug: slugOf("pn") }), link("t2", "project", "~pn")]),
  tx([up("pn", { slug: slugOf("pn") }), link("t2", "project", "~pn")], { via: "http" }),
]);
world("missing/target", { ...T({ link: { watch: "true" } }), ...P({ view: "false", link: { tasks: "false" } }) }, [
  tx([link("t2", "project", "px")]),
  tx([link("t2", "watch", "px")], { via: "http" }),
]);
world("missing/target-fallback", P({ view: "false", create: "false" }), [
  tx([link("t2", "project", "px")]),
]);

// --- attrs the tx adds
world("inline-attr/value", T({ update: "false", create: "false" }), [
  tx([up("t2", { brandnew: 1 })], { newAttrs: [["T", "brandnew"]] }),
  tx([up("tn", { brandnew: 1 })], { via: "http" }),
]);
world("inline-attr/link", T({ link: { $default: "false" }, unlink: { $default: "false" } }), [
  tx([link("t2", "brandnewlink", "t3")], { newAttrs: [["T", "brandnewlink", "ref"]] }),
  tx([link("t2", "brandnewlink", "t3")], { via: "http" }),
]);

// --- rules that throw or don't compile
const ERROR_OPS = () => [tx([link("t2", "project", "p1")]), tx([unlink("t1", "project", "p1")], { via: "http" })];
for (const [name, rule] of Object.entries({
  "div-zero": "1 / 0 == 1",
  "div-zero-absorbed": "1 / 0 == 1 || true",
  "select-on-null": "linkedData.nope.x == 1",
  "no-overload": "linkedData.name + 1 == 2",
  "new-data-ref": "newData.ref('project.name') == []",
  "ref-missing-attr": "data.ref('nope.name') == []",
  "ref-missing-attr-absorbed": "data.ref('nope.name') == [] || true",
  "ref-missing-attr-beside-ref": "data.ref('project.name') == [] || data.ref('nope.name') == []",
  "ref-of-a-ref-branch": "data.ref('project.name') == [] ? linkedData.ref('tasks.title') == ['t1'] : linkedData.ref('nope.name') == []",
  "ref-on-rule-params": "ruleParams.ref('x.y') == []",
  "ref-dynamic-path": "data.ref('project' + '.name') == []",
  "linked-ref-missing-attr": "linkedData.ref('nope.name') == []",
  "non-bool": "linkedData.name",
  null: "null",
})) {
  world(`error/fwd-${name}`, T({ link: { project: rule }, unlink: { project: rule } }), ERROR_OPS());
}
world("error/rev-div-zero", P({ link: { tasks: "1 / 0 == 1" }, unlink: { tasks: "1 / 0 == 1" } }), ERROR_OPS());
world("error/beats-denial", { ...T({ update: "false", link: { project: "1 / 0 == 1" } }) }, [
  tx([up("t2", { title: "x" }), link("t2", "project", "p1")]),
]);
for (const [name, rule] of Object.entries({
  syntax: "linkedData.name ==",
  undeclared: "nope == 1",
  "request-field": "request.nope == null",
})) {
  // a broken rule fails the other action and every link of the pair too
  world(`compile/link-${name}`, T({ link: { project: rule } }), ERROR_OPS());
  world(`compile/unlink-${name}`, T({ unlink: { $default: rule } }), [...ERROR_OPS(), tx([link("t2", "watch", "p1")]), tx([up("t2", { title: "x" })])]);
}
world("compile/actions-in-unlink", T({ unlink: { project: "actions.data == 'update'" } }), ERROR_OPS());

// --- sandbox rules-override
world("override/rules", T({ link: { project: "false" } }), [
  tx([link("t2", "project", "p1")], { checkOnly: true, override: T({ link: { project: "linkedData.name == 'p1'" } }) }),
  tx([link("t2", "project", "p1")], { checkOnly: true, override: T({ update: "auth.id ==" }) }),
  tx([link("t2", "project", "p1")], { checkOnly: true, override: T({ link: { project: "auth.id ==" } }) }),
  tx([link("t2", "project", "p1")], { checkOnly: true, override: T({ update: "nope == 1" }) }),
]);

// --- deliberate divergences (docs/PARITY.md), each pinned below
world("gap/rev-bind", P({ link: { tasks: "isP1" } }, ["isP1", "data.name == 'p1'"]), [
  tx([link("t2", "project", "p1")], { exception: "reverse-rule-namespace", checkOnly: true }),
]);
world("gap/rev-data-ref", P({ link: { tasks: "data.ref('tasks.title') == ['t1']" } }), [
  tx([link("t2", "project", "p1")], { exception: "reverse-rule-namespace", checkOnly: true }),
]);
world("gap/linked-ref-of-a-lookup", P({ link: { tasks: "linkedData.ref('project.name') == ['p1']" } }), [
  tx([link("t1", "project", "p2")], { checkOnly: true }),
  tx([link("~t1", "project", "p2")], { exception: "linked-ref-of-a-lookup" }),
]);
world("gap/created-target-without-id", P({ view: "true" }), [
  tx([up("~pn", { name: "pn" }), link("t2", "project", "~pn")], { exception: "created-lookup-target", omitIds: true }),
]);
// ...only without the `id` step every client sends
world("combo/created-target-view", P({ view: "data.name == 'pn'" }), [
  tx([up("~pn", { name: "pn" }), link("t2", "project", "~pn")]),
]);
world("combo/created-target-view-http", P({ view: "data.name == 'pn'" }), [
  tx([up("~pn", { name: "pn" }), link("t2", "project", "~pn")], { via: "http" }),
]);

// ---------------------------------------------------------------------------
// generated worlds

// atoms by the side a rule is on: `own` / `other` are the string fields of
// data and linkedData
const atoms = (side, action) => {
  const own = side === "T" ? "title" : "name";
  const other = side === "T" ? "name" : "title";
  const names = side === "T" ? ["t1", "t2", "new"] : ["p1", "p2", "new"];
  const others = side === "T" ? ["p1", "p2", "new"] : ["t1", "t2", "new"];
  return [
    () => "true",
    () => "false",
    () => `data.${own} == '${pick(names)}'`,
    () => `newData.${own} == '${pick(names)}'`,
    () => `newData.${own} == data.${own}`,
    () => `linkedData.${other} == '${pick(others)}'`,
    () => `linkedData.${other} != null`,
    () => "auth.id != null",
    () => `ruleParams.k == ${pick([1, 2])}`,
    () => `linkedData.ref('${side === "T" ? "tasks.title" : "project.name"}') == ${pick(["[]", `['${pick(names)}']`])}`,
    () => `'${pick(names)}' in linkedData.ref('${side === "T" ? "watchers.title" : "watch.name"}')`,
    () => "1 / 0 == 1",
    () => "data.missing.x == 1",
    ...(action === "link" ? [() => `actions.data == '${pick(["create", "update"])}'`, () => `actions.linkedData == '${pick(["create", "update"])}'`] : []),
    // a reverse rule's data.ref walks the forward namespace on legacy
    // (reverse-rule-namespace), so only forward rules get one
    ...(side === "T" ? [() => `data.ref('${pick(["project", "watch"])}.name') == ${pick(["[]", "['p1']"])}`, () => "'p1' in data.ref('watch.name')"] : []),
  ];
};
function genRule(side, action) {
  const atom = () => pick(atoms(side, action))();
  const r = rand();
  if (r < 0.35) return atom();
  if (r < 0.6) return `${atom()} && ${atom()}`;
  if (r < 0.85) return `${atom()} || ${atom()}`;
  if (r < 0.93) return `!(${atom()})`;
  return `${atom()} ? ${atom()} : ${atom()}`;
}
function genAllow(side) {
  const allow = {};
  const labels = side === "T" ? ["project", "watch", "parent"] : ["tasks", "watchers"];
  for (const action of ["link", "unlink"]) {
    if (chance(0.35)) continue;
    const map = {};
    for (const l of labels) if (chance(0.5)) map[l] = genRule(side, action);
    if (chance(0.3)) map.$default = genRule(side, action);
    if (Object.keys(map).length) allow[action] = map;
  }
  const own = side === "T" ? "title" : "name";
  const simple = () => pick(["false", `data.${own} != 'new'`, "ruleParams.k == 1", "auth.id != null", `data.${own} == '${pick(side === "T" ? ["t1", "t2"] : ["p1", "p2"])}'`]);
  if (chance(0.35)) allow.update = pick([simple, () => `newData.${own} != 'new'`, () => "'project' in request.modifiedFields"])();
  if (chance(0.3)) allow.create = simple();
  if (chance(0.3)) allow.delete = simple();
  // a socket view rule that reads refs or per-user state would add the view
  // cache's own timing to the subscription check
  if (side === "P" && chance(0.35)) allow.view = pick(["data.name != 'new'", "data.name == 'p1'", "ruleParams.k == null"]);
  return allow;
}
function genOp() {
  const t = () => pick(["t1", "t1", "t2", "t3", "tn"]);
  const p = () => pick(["p1", "p1", "p2", "pn"]);
  // a lookup only names an entity that is never deleted: one that creates its
  // entity gets a server-chosen id, which later ops couldn't name
  const maybeLookup = (name) => (["t1", "t2", "p1", "p2"].includes(name) && chance(0.2) ? `~${name}` : name);
  const label = () => pick(["project", "project", "watch"]);
  const rev = { project: "tasks", watch: "watchers" };
  const connectStep = (mk, a = t(), b = p()) => {
    const l = label();
    return chance(0.6) ? mk(maybeLookup(a), l, maybeLookup(b)) : mk(maybeLookup(b), rev[l], maybeLookup(a));
  };
  const val = () => pick(["t1", "p1", "p2", "new", "other"]);
  const steps = pick([
    () => [connectStep(link)],
    () => [connectStep(link)],
    () => [connectStep(unlink)],
    () => [connectStep(unlink)],
    () => [up("tn", { title: val() }), connectStep(link, "tn")],
    () => [up("pn", { name: val() }), connectStep(link, t(), "pn")],
    () => [up("tn", { title: val() }), up("pn", { name: val() }), connectStep(link, "tn", "pn")],
    () => [up(t(), { title: val() }), connectStep(link)],
    () => [connectStep(link), up(p(), { name: val() })],
    () => [connectStep(unlink), connectStep(link)],
    () => [connectStep(link), connectStep(unlink)],
    () => [link(t(), "parent", t())],
    () => [unlink(t(), "parent", t()), link(t(), "watch", "p1", "p2")],
    () => [connectStep(unlink), del(pick(["t3", "tn"]))],
    () => [link(t(), "project", "px")],
    () => [link(pick(["t3", "tn"]), "boss", "pn"), ...(chance(0.5) ? [del("pn")] : [])],
    () => [del("pn")],
    () => [connectStep(link), create(t(), { title: val() })],
  ])();
  if (chance(0.25)) steps.unshift(params(chance(0.5) ? t() : p(), { k: pick([1, 2]) }));
  return tx(steps, { as: chance(0.4) ? "user" : undefined, via: chance(0.5) ? "http" : "ws" });
}
for (let i = 0; i < count; i++) {
  const rules = { T: { allow: genAllow("T") }, P: { allow: genAllow("P") } };
  world(`gen/${seed}-${i}`, rules, Array.from({ length: 6 }, genOp));
}

const ONLY = process.env.ONLY ? new RegExp(process.env.ONLY) : null;
const RUN = WORLDS.map((w, i) => ({ ...w, i })).filter((w) => !ONLY || ONLY.test(w.name));

// ---------------------------------------------------------------------------
// ids: every entity and attr id is chosen here, the same on both servers

const ids = makeIdFactory(appIdLegacy, { mixed: true });
const NAMES = [...SEEDED, "tn", "tm", "pn", "pm", "px"];
const ATTRS = [];
for (const w of RUN) {
  w.ns = { T: `lt${w.i}`, P: `lp${w.i}` };
  w.eids = Object.fromEntries(NAMES.map((n) => [n, ids()]));
  w.attrs = {};
  const attr = (side, label, opts = {}) => {
    const id = ids();
    const a = {
      id,
      "forward-identity": [ids(), w.ns[side], label],
      "value-type": opts.to ? "ref" : "blob",
      cardinality: opts.many ? "many" : "one",
      "unique?": !!opts.unique,
      "index?": !!opts.unique,
      ...(opts.to ? { "reverse-identity": [ids(), w.ns[opts.to], opts.rev] } : {}),
      ...(opts.cascade ? { "on-delete": "cascade" } : {}),
    };
    ATTRS.push(a);
    w.attrs[`${side}.${label}`] = { id, side, label, to: opts.to };
    if (opts.to) w.attrs[`${opts.to}.${opts.rev}`] = { id, side, label, to: opts.to, reverse: true };
  };
  attr("T", "id", { unique: true });
  attr("T", "title");
  attr("T", "n");
  attr("T", "slug", { unique: true });
  attr("P", "id", { unique: true });
  attr("P", "name");
  attr("P", "slug", { unique: true });
  attr("T", "project", { to: "P", rev: "tasks" });
  attr("T", "watch", { to: "P", rev: "watchers", many: true });
  attr("T", "parent", { to: "T", rev: "children" });
  attr("T", "boss", { to: "P", rev: "minions", cascade: true });
  for (const op of w.ops) op.newAttrs = (op.newAttrs ?? []).map(([side, label, ref]) => ({ side, label, ref: !!ref, ids: [ids(), ids(), ids()] }));
}
const ATTR_LABEL = new Map(ATTRS.map((a) => [a.id, a["forward-identity"]]));

function rulesOf(w, rules) {
  const out = {};
  for (const side of ["T", "P"]) if (rules[side]) out[w.ns[side]] = rules[side];
  return out;
}

// a transaction as the admin API's steps
function adminSteps(w, steps) {
  const ref = (name) => (name.startsWith("~") ? `lookup__slug__${JSON.stringify(slugOf(name))}` : w.eids[name]);
  return steps.map(([op, side, name, obj]) => {
    const out = [op, w.ns[side], ref(name)];
    if (op === "link" || op === "unlink") out.push(Object.fromEntries(Object.entries(obj).map(([l, targets]) => [l, targets.map(ref)])));
    else if (obj !== undefined) out.push(obj);
    return out;
  });
}

// ...and as the client's tx-steps (instaml.ts expandLink / expandUpdate / ...)
function txSteps(w, op) {
  const out = [];
  const attrs = { ...w.attrs };
  for (const { side, label, ref, ids: [id, fwd, rev] } of op.newAttrs) {
    out.push([
      "add-attr",
      {
        id,
        "forward-identity": [fwd, w.ns[side], label],
        ...(ref ? { "reverse-identity": [rev, label, w.ns[side]] } : {}),
        "value-type": ref ? "ref" : "blob",
        cardinality: ref ? "many" : "one",
        "unique?": false,
        "index?": false,
      },
    ]);
    attrs[`${side}.${label}`] = { id, side, label };
  }
  const refOf = (name) => (name.startsWith("~") ? [attrs[`${kindOf(name)}.slug`].id, slugOf(name)] : w.eids[name]);
  for (const [action, side, name, obj] of op.steps) {
    const eid = refOf(name);
    const idStep = (mode) => ["add-triple", eid, attrs[`${side}.id`].id, eid, ...(mode ? [{ mode }] : [])];
    if (action === "delete") out.push(["delete-entity", eid, w.ns[side]]);
    else if (action === "ruleParams") out.push(["rule-params", eid, w.ns[side], obj]);
    else if (action === "link" || action === "unlink") {
      if (Array.isArray(eid)) out.push(idStep());
      for (const [label, targets] of Object.entries(obj)) {
        const a = attrs[`${side}.${label}`];
        for (const target of targets) {
          const t = refOf(target);
          out.push([action === "link" ? "add-triple" : "retract-triple", a.reverse ? t : eid, a.id, a.reverse ? eid : t]);
        }
      }
    } else {
      const mode = action === "create" ? "create" : null;
      if (!op.omitIds) out.push(idStep(mode));
      for (const [label, v] of Object.entries(obj))
        out.push([action === "merge" ? "deep-merge-triple" : "add-triple", eid, attrs[`${side}.${label}`].id, v, ...(mode ? [{ mode }] : [])]);
    }
  }
  return out;
}

// ---------------------------------------------------------------------------
// transport helpers

async function call(base, p, body, headers) {
  let res;
  try {
    res = await fetch(base + p, {
      method: "POST",
      headers: { Authorization: `Bearer ${adminToken}`, "content-type": "application/json", ...headers },
      body: JSON.stringify(body),
    });
  } catch (e) {
    return { status: "<no response>", body: String(e.cause?.code ?? e.message) };
  }
  const text = await res.text();
  try {
    return { status: res.status, body: JSON.parse(text) };
  } catch {
    return { status: res.status, body: text };
  }
}

const UUID_RE = /[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/gi;
const DROP_KEYS = new Set(["trace-id", "session-id", "client-event-id", "original-event", "debug-uri", "tx-id"]);
function norm(v) {
  if (typeof v === "string") return v.replace(UUID_RE, (m) => (m.includes("-0000-4000-8000-") ? m : "<uuid>"));
  if (Array.isArray(v)) return v.map(norm);
  if (v && typeof v === "object") {
    const out = {};
    for (const [k, val] of Object.entries(v)) if (!DROP_KEYS.has(k)) out[norm(k)] = norm(val);
    return out;
  }
  return v;
}
const errView = (status, b) => norm({ status, type: b?.type ?? null, message: b?.message ?? null, hint: b?.hint ?? null });
function httpView(res, ok) {
  if (res.status === 200) return { status: 200, ...ok(res.body) };
  if (res.body && typeof res.body === "object") return errView(res.status, res.body);
  return { status: res.status, raw: String(res.body).slice(0, 200) };
}

async function session(server, token) {
  const conn = connect(server.url, server.appId, `${server.name}:linkperms`);
  await conn.open;
  const ceid = uuid();
  conn.send({ "client-event-id": ceid, op: "init", "app-id": server.appId, versions: { "@instantdb/core": "v0.21.0" }, ...(token ? { "refresh-token": token } : {}) });
  const ok = await conn.waitFor((m) => m.op === "init-ok" || m.op === "error");
  if (ok.op !== "init-ok") throw new Error(`[${server.name}] init failed: ${JSON.stringify(ok)}`);
  return conn;
}
async function wsSend(conn, msg) {
  const ceid = uuid();
  conn.send({ "client-event-id": ceid, ...msg });
  try {
    return await conn.waitFor((m) => m["client-event-id"] === ceid, 15000, 0);
  } catch {
    return null;
  }
}

// ---------------------------------------------------------------------------
// state

const stateQuery = (w) => ({ [w.ns.T]: { project: {}, watch: {}, parent: {}, boss: {} }, [w.ns.P]: {} });
const subQuery = (w) => ({ [w.ns.T]: { project: {} } });
const asList = (v) => (v == null ? [] : Array.isArray(v) ? v : [v]);
// by id, after `norm`: an id a server chose sorts as `<uuid>`
const byId = (rows) => [...rows].sort((a, b) => (canon([a.id, a]) < canon([b.id, b]) ? -1 : 1));

// everything stored, read as the admin
function stateView(w, body) {
  const linkIds = (row, l) => asList(row[l]).map((x) => x.id).sort();
  body = norm(body);
  return {
    T: byId(body?.[w.ns.T] ?? []).map((row) => ({ ...row, project: linkIds(row, "project"), watch: linkIds(row, "watch"), parent: linkIds(row, "parent"), boss: linkIds(row, "boss") })),
    P: byId(body?.[w.ns.P] ?? []),
  };
}
// what the guest sees of the subscription's query
const guestView = (w, body) =>
  byId(norm(body?.[w.ns.T] ?? [])).map((row) => ({ ...row, project: byId(asList(row.project)) }));

const SUB_FIELDS = new Set(["title", "n", "name", "slug"]);
// the field triples a client holds for the subscription...
function subFields(w, frames) {
  let result = null;
  for (const m of frames) {
    if (m.op === "add-query-ok" && canon(m.q) === canon(subQuery(w))) result = m.result;
    if (m.op !== "refresh-ok") continue;
    for (const c of m.computations ?? []) if (canon(c["instaql-query"]) === canon(subQuery(w))) result = c["instaql-result"];
  }
  const out = new Set();
  const walk = (nodes) => {
    for (const node of nodes ?? []) {
      for (const rows of node?.data?.["datalog-result"]?.["join-rows"] ?? [])
        for (const [e, a, v] of rows) {
          const [, , label] = ATTR_LABEL.get(a) ?? [];
          if (SUB_FIELDS.has(label) && v !== null) out.add(`${norm(e)}.${label}=${canon(v)}`);
        }
      walk(node?.["child-nodes"]);
    }
  };
  walk(result);
  return [...out].sort();
}
// ...and the ones the same query returns to an impersonated guest
function guestFields(rows) {
  const out = new Set();
  const add = (row) => {
    for (const [label, v] of Object.entries(row)) if (SUB_FIELDS.has(label) && v !== null) out.add(`${row.id}.${label}=${canon(v)}`);
  };
  for (const row of rows) {
    add(row);
    for (const p of row.project) add(p);
  }
  return [...out].sort();
}

// ---------------------------------------------------------------------------
// one server

async function runWorld(server, w) {
  const { url, appId } = server;
  const hdr = { "app-id": appId };
  const principals = {
    guest: { headers: { ...hdr, "as-guest": "true" }, conn: server.guest },
    user: { headers: { ...hdr, "as-email": EMAIL }, conn: server.user },
  };
  // a session of its own for the subscription: the frames of one world
  const sub = await session(server, null);
  const added = await wsSend(sub, { op: "add-query", q: subQuery(w) });
  if (added?.op !== "add-query-ok") throw new Error(`[${server.name}] ${w.name}: add-query failed: ${JSON.stringify(added)?.slice(0, 500)}`);
  const read = async () => {
    const [state, guest] = await Promise.all([
      call(url, "/admin/query", { query: stateQuery(w) }, hdr),
      call(url, "/admin/query", { query: subQuery(w) }, principals.guest.headers),
    ]);
    return { state: httpView(state, (b) => stateView(w, b)), guest: httpView(guest, (b) => ({ rows: guestView(w, b) })) };
  };
  const out = [];
  for (const op of w.ops) {
    const r = {};
    out.push(r);
    const who = principals[op.as ?? "guest"];
    const steps = adminSteps(w, op.steps);
    r.check = httpView(
      await call(url, "/admin/transact_perms_check", { steps, ...(op.override ? { "rules-override": rulesOf(w, op.override) } : {}) }, who.headers),
      (b) => norm({ checks: b["check-results"], allOk: b["all-checks-ok?"], committed: b["committed?"] }),
    );
    if (op.checkOnly) continue;
    if (op.via === "http") {
      r.reply = httpView(await call(url, "/admin/transact", { steps }, who.headers), () => ({}));
    } else {
      const frame = await wsSend(who.conn, { op: "transact", "tx-steps": txSteps(w, op) });
      r.reply = !frame ? { error: "<no reply>" } : frame.op === "error" ? errView(frame.status, frame) : { op: frame.op };
    }
    Object.assign(r, await read());
    // the subscription reaches what the query returns now (at once when the
    // transaction was refused: nothing changed)
    const want = canon(guestFields(r.guest.rows ?? []));
    const deadline = Date.now() + CONVERGE_MS;
    let have = subFields(w, sub.frames);
    while (canon(have) !== want && Date.now() < deadline) {
      await new Promise((done) => setTimeout(done, 25));
      have = subFields(w, sub.frames);
    }
    r.live = canon(have) === want ? "converged" : { stuck: have };
  }
  sub.close();
  return out;
}

async function runOn(name) {
  const server = { name, ...SERVERS[name] };
  const code = Object.assign({}, ...RUN.map((w) => rulesOf(w, w.rules)));
  psql(server.db, `INSERT INTO rules (app_id, code) VALUES ('${server.appId}', $rules$${JSON.stringify(code)}$rules$::jsonb) ON CONFLICT (app_id) DO UPDATE SET code = EXCLUDED.code`);
  const hdr = { "app-id": server.appId };
  const admin = async (what, steps) => {
    const res = await call(server.url, "/admin/transact", { steps }, hdr);
    if (res.status !== 200) throw new Error(`[${name}] ${what} failed: ${JSON.stringify(res.body).slice(0, 500)}`);
  };
  for (let i = 0; i < ATTRS.length; i += 200) await admin("schema", ATTRS.slice(i, i + 200).map((a) => ["add-attr", a]));
  const seedSteps = RUN.map((w) =>
    adminSteps(w, [
      up("t1", { title: "t1", n: 1, slug: slugOf("t1") }),
      up("t2", { title: "t2", n: 2, slug: slugOf("t2") }),
      up("t3", { title: "t3", slug: slugOf("t3") }),
      up("p1", { name: "p1", slug: slugOf("p1") }),
      up("p2", { name: "p2", slug: slugOf("p2") }),
      link("t1", "project", "p1"),
      link("t1", "watch", "p1"),
    ]),
  );
  for (let i = 0; i < seedSteps.length; i += 25) await admin("seed", seedSteps.slice(i, i + 25).flat());
  const minted = await call(server.url, "/admin/refresh_tokens", { email: EMAIL }, hdr);
  const token = minted.body?.user?.refresh_token;
  if (!token) throw new Error(`[${name}] no user: ${JSON.stringify(minted.body)}`);
  await new Promise((done) => setTimeout(done, RULES_SETTLE_MS));
  server.guest = await session(server, null);
  server.user = await session(server, token);
  const results = new Map();
  const queue = [...RUN];
  await Promise.all(
    Array.from({ length: PARALLEL_WORLDS }, async () => {
      for (let w = queue.shift(); w; w = queue.shift()) results.set(w.name, await runWorld(server, w));
    }),
  );
  server.guest.close();
  server.user.close();
  return results;
}

// the servers, databases and apps are independent: run both at once
const [legacy, rust] = await Promise.all([runOn("legacy"), runOn("rust")]);

// ---------------------------------------------------------------------------
// Deliberate divergences (docs/PARITY.md). An `exception` op must show exactly
// the documented pair; a rewrite only applies to the documented shape. Either
// kind fails the run when nothing shows it, so a change on one of the servers
// retires it instead of hiding behind it.

const says = (v, text) => JSON.stringify(v ?? null).includes(text);
const REF_CRASH = "Function '_ref' failed with arg(s)";
const EXCEPTIONS = {
  // a reverse link rule's linkedData is the entity as the steps leave it, and
  // the `id` step of an entity named by a lookup writes the lookup there:
  // legacy's `linkedData.ref` can't read it and throws. This server reads the
  // refs of the entity the lookup found
  "linked-ref-of-a-lookup": (w, l, r) =>
    linkedRefCrash(l) && r.check.allOk === true && r.reply.op === "transact-ok" && r.live === "converged",
  // rule.clj builds a reverse link / unlink program with the forward
  // namespace: its binds are looked up there and `data.ref` walks from there
  "reverse-rule-namespace": (w, l, r) =>
    r.check.status === 200 && r.check.allOk === true && (l.check.status !== 200 || l.check.allOk === false),
  // the check on a link target the same tx creates through a lookup gets the
  // lookup as its eid when no step writes the target's `id`, and legacy refuses
  // it. The sandbox's admin steps always write it, so that check passes
  "created-lookup-target": (w, l, r) =>
    canon(l.check) === canon(r.check) && l.check.allOk === true &&
    l.reply.type === "validation-failed" && says(l.reply, "Could not find the entity for this lookup") &&
    r.reply.op === "transact-ok" &&
    // (the entity has no `id`, so `live` can't match its two views by it)
    [r.guest, r.live].every((seen) => says(seen, "slug-pn")),
};
const linkedRefCrash = (l) =>
  l.check.type === "permission-evaluation-failed" && l.check.hint?.error?.type === "INTERNAL_ERROR" && says(l.check, REF_CRASH);
/// ...which generated ops reach too: a link step whose forward entity is
/// named by a lookup, and a rule of ours that didn't throw that way
const namesForwardByLookup = (w, op) =>
  op.steps.some(([action, side, name, obj]) => {
    if (action !== "link") return false;
    return Object.entries(obj).some(([label, targets]) => (w.attrs[`${side}.${label}`]?.reverse ? targets : [name]).some((n) => n.startsWith("~")));
  });
const hits = new Map([...Object.keys(EXCEPTIONS), "reverse-program-etype", "reverse-error-rule", "reverse-action-key"].map((id) => [id, 0]));
const hit = (id) => hits.set(id, hits.get(id) + 1);

const other = (w, ns) => (ns === w.ns.T ? w.ns.P : w.ns.T);
const isRefAction = (a) => a === "link" || a === "unlink";
// checks legacy listed twice because its program cache dropped their rule
let repeats = 0;
/// legacy's reply with the documented oddities of reverse rules rewritten
function rewriteLegacy(w, l, r) {
  l = structuredClone(l);
  const checks = l.check?.checks ?? [];
  checks.forEach((c) => {
    const mine = r.check?.checks?.find((m) => m.action === c.action && m.etype === c.etype && m.eid === c.eid);
    // the reverse program names the forward namespace
    if (c.etype === w.ns.P && isRefAction(c.action) && c.program?.etype === other(w, c.etype) && mine?.program?.etype === c.etype) {
      c.program.etype = c.etype;
      hit("reverse-program-etype");
    }
    // a debugging leftover in the reverse link pre-check's `data`
    if (c.action === "link" && c.bindings?.data?.$action === "update" && c.bindings.actions?.data === "update") {
      delete c.bindings.data.$action;
      hit("reverse-action-key");
    }
  });
  // `(distinct checks)` compares compiled programs by identity, and legacy's
  // program cache holds 2048 of them (rule.clj:238): a rule evicted between two
  // equal steps is compiled again and its check is listed (and run) twice.
  // Drop exact repeats beyond what this server lists, whose verdict is the
  // same. The two sides of a self link are equal checks that legacy always
  // lists, so those stay. Depends on cache timing: counted, never required
  if (Array.isArray(l.check?.checks) && Array.isArray(r.check?.checks)) {
    const left = new Map();
    for (const c of r.check.checks) left.set(canon(c), (left.get(canon(c)) ?? 0) + 1);
    l.check.checks = l.check.checks.filter((c) => {
      const n = left.get(canon(c));
      const selfLink = c.bindings?.["linked-etype"] === c.etype && c.bindings["linked-data"]?.id === c.eid;
      if (n === undefined || selfLink) return true;
      left.set(canon(c), n - 1);
      if (n > 0) return true;
      repeats++;
      return false;
    });
  }
  // so do the message and `hint.rule` of a reverse rule that throws. Only when
  // this server names the reverse rule of the same action for the same error
  for (const k of ["check", "reply"]) {
    const [rule, mine] = [l[k]?.hint?.rule, r[k]?.hint?.rule];
    if (l[k]?.type !== "permission-evaluation-failed" || !isRefAction(rule?.[1]) || rule[1] !== mine?.[1]) continue;
    if (rule[0] !== w.ns.T || mine[0] !== w.ns.P) continue;
    const [there, here] = [`\`${rule.join(".")}\``, `\`${mine.join(".")}\``];
    l[k].message = l[k].message.replace(there, here);
    l[k].hint.rule = mine;
    l[k].hint.error.message = l[k].hint.error.message.replace(there, here);
    hit("reverse-error-rule");
  }
  return l;
}

let mismatches = 0;
let ops = 0;
const outcomes = {};
for (const w of RUN) {
  const [ls, rs] = [legacy.get(w.name), rust.get(w.name)];
  for (const [i, op] of w.ops.entries()) {
    ops++;
    const r = rs[i];
    const l = op.exception ? ls[i] : rewriteLegacy(w, ls[i], r);
    const kind = r.reply ? (r.reply.type ?? "ok") : "check-only";
    outcomes[kind] = (outcomes[kind] ?? 0) + 1;
    const where = `${w.name} #${i} ${op.as ?? "guest"}/${op.checkOnly ? "check" : (op.via ?? "ws")} ${JSON.stringify(op.steps)}`;
    if (process.env.DUMP) console.log(`${where} rules=${JSON.stringify(w.rules)}\n  legacy: ${JSON.stringify(l)}\n  rust:   ${JSON.stringify(r)}`);
    if (op.exception) {
      if (EXCEPTIONS[op.exception](w, l, r)) {
        hit(op.exception);
        continue;
      }
      console.error(`EXCEPTION ${op.exception} does not hold`);
    } else if (linkedRefCrash(l) && namesForwardByLookup(w, op) && !says(r, "INTERNAL_ERROR") && [200, 400].includes(r.check.status)) {
      hit("linked-ref-of-a-lookup");
      // legacy wrote nothing: from here on the states may differ
      break;
    } else if (canon(l) === canon(r) && r.live !== undefined === !op.checkOnly && (op.checkOnly || r.live === "converged")) continue;
    mismatches++;
    console.error(`MISMATCH ${where}\n  rules: ${JSON.stringify(w.rules)}`);
    for (const k of new Set([...Object.keys(l), ...Object.keys(r)])) {
      if (canon(l[k]) === canon(r[k]) && !op.exception && (k !== "live" || r.live === "converged")) continue;
      console.error(`  ${k}: first difference at ${JSON.stringify(firstDifference(l[k], r[k]))?.slice(0, 400)}`);
      console.error(`    legacy: ${JSON.stringify(l[k])?.slice(0, 900)}`);
      console.error(`    rust:   ${JSON.stringify(r[k])?.slice(0, 900)}`);
    }
    // the states may have parted: the rest of this world says nothing new
    break;
  }
}
if (!ONLY) {
  for (const [id, n] of hits) {
    if (n) continue;
    mismatches++;
    console.error(`STALE EXCEPTION ${id}: nothing showed the documented divergence`);
  }
  // a generator (or fixture) that only ever gets one answer proves nothing
  for (const kind of ["ok", "permission-denied", "permission-evaluation-failed", "validation-failed"]) {
    if (outcomes[kind]) continue;
    mismatches++;
    console.error(`NO COVERAGE: no transaction ended as ${kind}`);
  }
}
console.log(`linkperms seed=${seed}: ${RUN.length} worlds, ${ops} transactions ${JSON.stringify(outcomes)}, exceptions ${JSON.stringify(Object.fromEntries(hits))}, ${repeats} legacy repeats, ${mismatches} mismatches`);
if (mismatches) {
  console.error(`LINKPERMS FAILED: ${mismatches} mismatches (seed ${seed})`);
  process.exit(1);
}
