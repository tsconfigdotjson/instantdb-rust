// Self-test for lib.mjs pagedDisjunctOnly, the fuzz-perms projection of a
// paginated form's where rows. Legacy's page cte keeps one where row per
// entity (SELECT DISTINCT ON (order-val, order-eid), datalog.clj
// add-page-info) and an entity matching several disjuncts keeps a
// plan-dependent one; rust keeps the first. fuzz-perms seed 108282 op 473
// (a `last: 2` walk with `fields: ["p1"]` and `{p2: {$not: ...}}` on the
// unindexed p2) found the implicit disjunction legacy's `$not` coercion
// adds: on an entity whose p2 is a stored null, legacy shipped the `$isNull`
// row (id triple only), rust the `$not` row (the null p2 triple). Pins what
// is left out and, above all, what must still be compared.
import assert from "node:assert/strict";
import { pagedDisjunctOnly } from "./lib.mjs";

const pathAttrs = { p1: ["a-p1"], p2: ["a-p2"], p3: ["a-p3"], tnum: ["a-tnum"], tstr: ["a-tstr"], owner: ["a-owner"], "owner.name": ["a-owner", "a-name"] };
const indexed = ["id", "tnum", "tstr", "owner.id", "owner.name"];
const only = (form) => pagedDisjunctOnly(form, pathAttrs, indexed, "owner");
const keeps = (form, t) => {
  const f = only(form);
  return f ? f(t) : true;
};
const NOT = { p2: { $not: "u1@fuzz.example" } };

// --- seed 108282 op 473: the stored-null p2 triple is left out, nothing else
const walk = { $: { order: { tnum: "asc" }, last: 2, where: NOT, fields: ["p1"] } };
assert.equal(keeps(walk, ["e13", "a-p2", null, 1]), false, "null p2 of the $not row: plan-dependent");
assert.equal(keeps(walk, ["e20", "a-p2", 1, 1]), true, "a non-null p2 only matches the $not branch: compared");
assert.equal(keeps(walk, ["e20", "a-p2", "u2@fuzz.example", 1]), true);
assert.equal(keeps(walk, ["e13", "a-p1", null, 1]), true, "a selected field's null is compared");
assert.equal(keeps(walk, ["e13", "a-tnum", 49, 1]), true, "the order attr is compared");
assert.equal(keeps(walk, ["e13", "a-id", "e13", 1]), true, "the id triple is compared");

// every paginated modifier, not only limit (instaql.clj page-info-of-form)
for (const k of ["order", "limit", "first", "last", "offset", "before", "after"]) {
  const v = k === "order" ? { tnum: "asc" } : k === "before" || k === "after" ? ["e", "a", 1, 1] : 2;
  assert.equal(keeps({ $: { [k]: v, where: NOT, fields: ["p1"] } }, ["e", "a-p2", null, 1]), false, k);
}
// not paginated: every where row ships, both servers return both branches
assert.equal(only({ $: { where: NOT, fields: ["p1"] } }), null);
// the projection reads p2: the entity's own triple ships either way
assert.equal(only({ $: { order: { tnum: "asc" }, limit: 2, where: NOT, fields: ["p2"] } }), null);
assert.equal(only({ $: { order: { tnum: "asc" }, limit: 2, where: NOT } }), null, "no fields: every attr ships");
// an indexed attr's $not has no $isNull branch for its full path: one row
assert.equal(only({ $: { order: { tnum: "asc" }, limit: 2, where: { tstr: { $not: "a" } }, fields: ["p1"] } }), null);
assert.equal(only({ $: { order: { tnum: "asc" }, limit: 2, where: { p2: { $ne: "x" } }, fields: ["p1"] } })(["e", "a-p2", null, 1]), false, "$ne is $not");
// a plain equality / $isNull: false / one-segment $isNull: true is one row
for (const where of [{ p2: "x" }, { p3: { $isNull: false } }, { p3: { $isNull: true } }, { p1: { $in: ["a", "b"] } }]) {
  assert.equal(only({ $: { order: { tnum: "asc" }, limit: 2, where, fields: ["p1"] } }), null, JSON.stringify(where));
}
// the fresh probe's variant wraps the where in an `and` with id conds
const probe = { $: { order: { tnum: "asc" }, last: 2, fields: ["p1"], where: { and: [NOT, { and: [{ id: { $isNull: false } }, { id: { $ne: "x" } }] }] } } };
assert.equal(keeps(probe, ["e13", "a-p2", null, 1]), false);
assert.equal(keeps(probe, ["e13", "a-p2", 1, 1]), true);

// --- explicit `or` (the earlier, limit-only rule): every branch attr outside fields
const or = { $: { order: { tnum: "desc" }, limit: 4, where: { or: [{ tnum: { $gt: 49 } }, { "owner.name": "cy" }] }, fields: ["p1"] } };
assert.equal(keeps(or, ["e", "a-tnum", 51, 1]), false);
assert.equal(keeps(or, ["e", "a-owner", "o", 1]), false);
assert.equal(keeps(or, ["e", "a-name", "cy", 1]), false);
assert.equal(keeps(or, ["e", "a-p1", "b", 1]), true);
const orNested = { ...or, $: { ...or.$, fields: ["owner", "tnum"] }, owner: {} };
assert.equal(keeps(orNested, ["e", "a-tnum", 51, 1]), true, "a selected branch attr ships with the entity");
assert.equal(keeps(orNested, ["e", "a-owner", "o", 1]), true);
assert.equal(keeps(orNested, ["o", "a-name", "cy", 1]), true, "the nested owner form ships the name");
// a multi-segment $not: the link hop and the target attr, whatever the value
const linkNot = { $: { order: { tnum: "asc" }, limit: 2, where: { "owner.name": { $not: "cy" } }, fields: ["p1"] } };
assert.equal(keeps(linkNot, ["e", "a-owner", "o", 1]), false);
assert.equal(keeps(linkNot, ["o", "a-name", "bob", 1]), false);
assert.equal(keeps(linkNot, ["e", "a-p1", "x", 1]), true);

// --- seed 111770 op 165: the nested owner form has a where of its own, so it
// ships no "bob"; that name comes with the `or`'s second branch alone
const orWhere = { $: { order: { tnum: "asc" }, limit: 4, where: { or: [{ tnum: { $gt: 1 } }, { "owner.name": "bob" }] } }, owner: { $: { where: { name: "cy" } } } };
assert.equal(keeps(orWhere, ["o", "a-name", "bob", 1]), false, "the where row's name: plan-dependent");
assert.equal(keeps(orWhere, ["o", "a-name", "cy", 1]), true, "the nested form ships the name it asks for");
assert.equal(keeps(orWhere, ["e", "a-owner", "o", 1]), true, "the link is the entity's own triple");
assert.equal(keeps(orWhere, ["e", "a-tnum", 7, 1]), true);
assert.equal(keeps({ ...orWhere, owner: {} }, ["o", "a-name", "bob", 1]), true, "a nested form without a where ships every name");
assert.equal(keeps({ ...orWhere, owner: { $: { where: { name: { $ne: "cy" } } } } }, ["o", "a-name", "bob", 1]), false, "any other nested where");
assert.equal(only({ $: { order: { tnum: "asc" }, limit: 4, where: { "owner.name": "bob" } }, owner: orWhere.owner }), null, "no disjunction: one where row, compared");
assert.equal(only({ ...orWhere, $: { where: orWhere.$.where } }), null, "not paginated: both branches ship");

console.log("paged-disjunct self-test passed");
