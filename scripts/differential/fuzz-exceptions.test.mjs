// Self-test for fuzz-exceptions.mjs, the parts of fuzz.mjs's documented
// exceptions that nightly seeds 131903, 131915, 131924, 132259 and 132263
// shaped. Pins those shapes and, above all, what must keep failing.
import assert from "node:assert/strict";
import { canon } from "./lib.mjs";
import { cutRolledBack, hollowProjection, mixedLookupShape, pinLeaves, skippedByTruncatedCursor, withoutFields } from "./fuzz-exceptions.mjs";

const ids = new Set(["fuzz.id", "profile.id"]);
const refs = new Set(["fuzz.tags"]);
const shape = (...steps) => mixedLookupShape({ kind: "tx", steps }, ids, refs);
const write38 = ["add-triple", ["profile.id", "p38"], "bio", { k: 1 }];
const delete38 = ["delete-entity", "p38", "profile"];

// --- seed 131903 tx 393: the same refusal, with a delete of another entity
const s = shape(
  write38,
  ["delete-entity", "f27", "fuzz"],
  ["add-triple", "f25", "fuzz.id", "f25", { mode: "update" }],
  ["add-triple", "f25", "p1", null],
  delete38,
);
assert.equal(s.target, "p38");
assert.deepEqual([...s.entities].sort(), ["f25", "f27", "p38"], "only the entities the tx names are masked");
assert.deepEqual(s.deletes, [["f27", "fuzz"], ["p38", "profile"]]);
assert.ok(shape(write38, ["delete-entity", "f27", "fuzz"], delete38), "the other delete alone is an unrelated write");

// --- the refusal needs a lookup-written entity the tx also deletes
assert.equal(shape(write38, ["delete-entity", "f27", "fuzz"]), null, "the deleted entity is not the lookup's");
assert.equal(shape(["add-triple", "p38", "bio", 1], ["delete-entity", "f27", "fuzz"], delete38), null, "a direct id write is no lookup");
assert.equal(shape(["add-triple", ["profile.handle", "h0"], "bio", 1], ["delete-entity", "f27", "fuzz"]), null, "a lookup on another attr");
assert.equal(shape(write38, delete38), null, "the two-step shape has its own exception");
assert.equal(shape(write38, delete38, ["add-triple", ["fuzz.id", "f1"], "p1", 1], ["delete-entity", "f1", "fuzz"]), null, "two such entities");
assert.equal(shape(write38, delete38, ["frobnicate", "f1"]), null, "any other step kind");
// the earlier shapes still match
assert.deepEqual(shape(write38, delete38, ["add-triple", "f1", "fuzz.tags", ["tag.label", "green"]]).unknownLookups, [["tag.label", "green"]]);

// --- seed 131915 slot 348: a wrong has-next flag next to a masked entity
const flags = {
  allows: (segs) => segs.at(-1) === "has-next-page?" && segs.at(-2) === "pageInfo",
  pairs: [[true, false], [false, true]],
};
const page = (next, date, start = "alphabet") => ({
  i: 348,
  pages: [{ result: { triples: [["e21", "tdate", date], ["e28", "tstr", "beta"]], pageInfo: { "start-cursor": start, "has-next-page?": next } } }],
});
const legacy = page(true, "2024-06-15T10:00:00.500Z");
const rust = page(false, 1704067200000);
const pinned = pinLeaves(legacy, rust, flags);
assert.equal(pinned.count, 1);
assert.equal(pinned.l.pages[0].result.pageInfo["has-next-page?"], null);
assert.notEqual(canon(pinned.l), canon(pinned.r), "the entity's difference is left for the rollback mask");
assert.equal(legacy.pages[0].result.pageInfo["has-next-page?"], true, "the originals are kept for the report");
const same = pinLeaves(page(true, 1), page(false, 1), flags);
assert.equal(canon(same.l), canon(same.r), "nothing but the flag differs");
assert.equal(pinLeaves(page(true, 1), page(true, 2), flags), null, "no pinned leaf differs");
assert.equal(pinLeaves(page(null, 1), page(false, 1), flags), null, "only the pinned value pairs");
const cursor = pinLeaves(page(true, 1, "alpha"), page(false, 1), flags);
assert.notEqual(canon(cursor.l), canon(cursor.r), "a cursor difference is still there");

// --- seed 131924 op 330: nested links of an entity with no projected triple
const q = { fuzz: { $: { where: { "profile.fuzz.owner.name": "cy" }, fields: ["tnum", "tstr"] }, owner: {} } };
assert.deepEqual(withoutFields(q), { fuzz: { $: { where: q.fuzz.$.where }, owner: {} } });
assert.equal(withoutFields({ fuzz: { $: { fields: ["tnum"] } } }), null, "no nested link");
assert.equal(withoutFields({ fuzz: { $: {}, owner: {} } }), null, "no fields");
const cy = { id: "o31", name: "cy" };
const full = { fuzz: [{ profile: "p1", owner: cy }, { id: "f24", tnum: 1, owner: cy }] };
const hollow = (l, r, w = full, query = q) => hollowProjection(query, { fuzz: l }, { fuzz: r }, w);
assert.ok(hollow([{ owner: null }], [{ owner: cy }]), "the seed's two answers");
assert.ok(hollow([{ owner: [] }], [{ owner: [cy] }], { fuzz: [{ owner: [cy] }] }), "without inference?");
const full24 = { id: "f24", tnum: 1, owner: cy };
assert.ok(hollow([{ owner: null }, full24], [full24, { owner: cy }]), "next to an entity both return");
assert.equal(hollow([{ owner: null }], [{ owner: { id: "o30", name: "bob" } }]), false, "not the owner legacy names");
assert.equal(hollow([{ owner: null }, { owner: null }], [{ owner: cy }, { owner: cy }]), false, "legacy knows one such entity");
assert.equal(hollow([{ owner: cy }], [{ owner: null }]), false, "the other way round");
assert.equal(hollow([{ id: "f24", owner: null }], [{ id: "f24", owner: cy }]), false, "an entity with its id");
assert.equal(hollow([{ tnum: 1, owner: null }], [{ tnum: 1, owner: cy }]), false, "an entity with a projected value");
assert.equal(hollow([], [{ owner: cy }]), false, "a missing entity");
assert.equal(hollow([{ owner: null }], [{ owner: cy }], { fuzz: [full24] }), false, "legacy's witness only has it with an id");
assert.equal(hollow([{ owner: null }], [{ owner: cy }], null), false, "no witness");
assert.equal(hollow([{ owner: null }], [{ owner: cy }], full, { fuzz: { $: {}, owner: {} } }), false, "no fields projection");
assert.equal(hollow([full24], [full24]), false, "nothing differs");

// --- seed 132263: tx 27 writes #23 through its id lookup, deletes it, and
// also deletes profile #39, which #22 (not in the tx) links to
const scope = {
  entities: new Set(["f21", "f23", "p39"].map(canon)),
  deleted: new Set(["f23", "p39"].map(canon)),
  refAttrIds: new Set(["fuzz.tags", "fuzz.profile", "fuzz.owner"]),
  rootIdAttrs: new Set(["fuzz.id"]),
};
const agree = (l, r, sc = scope) => {
  const [a, b] = cutRolledBack(l, r, sc);
  return canon(a) === canon(b);
};
const f22 = [["f22", "fuzz.id", "f22"], ["f22", "tnum", 0]];
const to39 = ["f22", "fuzz.profile", "p39"];
const blue = [["t34", "tag.id", "t34"], ["t34", "label", "blue"]];
const to34 = ["f23", "fuzz.tags", "t34"];
assert.ok(agree([...f22, to39], f22), "slot 30: the link the delete took away");
assert.ok(agree([["f23", "fuzz.id", "f23"], to34, ...blue], [["f23", "fuzz.id", "f23"]]), "slot 55: a tag only the rolled-back entity links to");
assert.ok(agree([["p39", "handle", "h3"], to39, ["f22", "tnum", 0]], []), "the same through a reverse link, where f22 is no root");
assert.ok(!agree([...f22, ["f22", "fuzz.profile", "p38"]], f22), "a link to an entity the tx did not delete");
assert.ok(!agree([...f22, ["f22", "fuzz.profile", "f21"]], f22), "nor to one it only wrote");
assert.ok(!agree([...f22, to39], [f22[0], ["f22", "tnum", 1]]), "another value of the same entity");
assert.ok(!agree([...f22, to39], []), "a missing root, whatever it links to");
assert.ok(!agree(blue, []), "a one-sided row no rolled-back entity links to");
assert.ok(!agree([to34, ["f22", "fuzz.tags", "t34"], ...f22, ...blue], f22), "a tag another row also links to");
assert.ok(!agree([to34, ...blue], [["f23", "tnum", 1], blue[0], ["t34", "label", "red"]]), "a nested row both sides return");
assert.ok(!agree([...f22, to39], f22, { ...scope, deleted: new Set() }), "no delete");

// --- seed 132259: after legacy skipped a tie at a year-0 cursor, only this
// server's page 22 ended on the first of two -0.5 rows
assert.deepEqual(skippedByTruncatedCursor([-0.5, null], [["e127", -0.5]], "asc"), ["e127"]);
assert.deepEqual(skippedByTruncatedCursor([1.5], [["e1", 1.5]], "desc"), ["e1"]);
assert.deepEqual(skippedByTruncatedCursor([-0.5], [["e127", -0.5]], "desc"), [], "descending, the tied rows come again instead");
assert.deepEqual(skippedByTruncatedCursor([1.5], [["e1", 1.5]], "asc"), [], "the same for a positive one ascending");
assert.deepEqual(skippedByTruncatedCursor([-0.5], [["e1", -1.5], ["e2", null], ["e3", undefined]], "asc"), [], "a row not tied with the cursor");
assert.deepEqual(skippedByTruncatedCursor([null, null], [["e1", null]], "asc"), [], "no fractional cursor");
assert.deepEqual(skippedByTruncatedCursor([-1], [["e1", -1]], "asc"), [], "a whole ms is exact");

console.log("fuzz-exceptions self-test passed");
