// Self-test for fuzz-exceptions.mjs, the parts of fuzz.mjs's documented
// exceptions that nightly seeds 131903, 131915 and 131924 shaped. Pins those
// shapes and, above all, what must keep failing.
import assert from "node:assert/strict";
import { canon } from "./lib.mjs";
import { hollowProjection, mixedLookupShape, pinLeaves, withoutFields } from "./fuzz-exceptions.mjs";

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
assert.equal(hollow([{ owner: null }], [{ owner: cy }], undefined), false, "no witness");
assert.equal(hollow([{ owner: null }], [{ owner: cy }], full, { fuzz: { $: {}, owner: {} } }), false, "no fields projection");
assert.equal(hollow([full24], [full24]), false, "nothing differs");

console.log("fuzz-exceptions self-test passed");
