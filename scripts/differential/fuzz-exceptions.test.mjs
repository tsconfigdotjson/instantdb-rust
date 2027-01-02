// Self-test for fuzz-exceptions.mjs, the parts of fuzz.mjs's documented
// exceptions that nightly seeds 131903, 131915, 131924, 132259 and 139268 and
// fuzz-perms seed 111460 shaped. Pins those shapes and, above all, what must
// keep failing.
import assert from "node:assert/strict";
import { canon } from "./lib.mjs";
import { directIdReplay, hollowProjection, hollowTriples, pinLeaves, skippedByTruncatedCursor, withoutFields } from "./fuzz-exceptions.mjs";

// --- seed 139268 tx 136: the tx legacy refuses, and what is replayed to it
const ids = new Set(["fuzz.id", "profile.id"]);
const replay = (...steps) => directIdReplay({ kind: "tx", steps }, ids);
const look37 = ["add-triple", ["profile.id", "p37"], "bio", null];
const delete37 = ["delete-entity", "p37", "profile"];
const write28 = ["add-triple", "f28", "fuzz.id", "f28", { mode: "update" }];
const params = ["rule-params", "f25", "fuzz", { k: 2 }];
assert.deepEqual(
  replay(params, write28, delete37, ["delete-entity", "f21", "fuzz"], look37),
  [params, write28, delete37, ["delete-entity", "f21", "fuzz"], ["add-triple", "p37", "bio", null]],
  "only the lookup changes: same steps, same order, same options",
);
assert.deepEqual(replay(look37, delete37), [["add-triple", "p37", "bio", null], delete37], "the two-step shape");
assert.deepEqual(
  replay(["deep-merge-triple", ["profile.id", "p37"], "bio", { k: 1 }], ["retract-triple", ["profile.id", "p37"], "bio", 1], delete37),
  [["deep-merge-triple", "p37", "bio", { k: 1 }], ["retract-triple", "p37", "bio", 1], delete37],
  "every step that names the deleted entity through the lookup",
);
const look26 = ["add-triple", ["fuzz.id", "f26"], "p1", 1];
const byHandle = ["add-triple", ["profile.handle", "h0"], "bio", 1];
const linkByHandle = ["add-triple", "f26", "fuzz.profile", ["profile.handle", "h0"]];
assert.deepEqual(
  replay(look37, look26, byHandle, linkByHandle, delete37),
  [["add-triple", "p37", "bio", null], look26, byHandle, linkByHandle, delete37],
  "every other lookup stays",
);
// --- no replay without a lookup-written entity the tx also deletes: legacy's
// refusal is then compared as it is
assert.equal(replay(look37, ["delete-entity", "f27", "fuzz"]), null, "the deleted entity is not the lookup's");
assert.equal(replay(["add-triple", "p37", "bio", 1], delete37), null, "a direct id write is no lookup");
assert.equal(replay(byHandle, ["delete-entity", "h0", "profile"]), null, "a lookup on another attr");
assert.equal(replay(["retract-triple", ["profile.id", "p37"], "bio", 1], delete37), null, "a retract creates nothing");
assert.equal(replay(look37, ["delete-entity", ["profile.id", "p37"], "profile"]), null, "a delete through the lookup");
assert.equal(directIdReplay({ kind: "query", q: {} }, ids), null);

// --- seed 131915 slot 348: a wrong has-next flag next to another difference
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
assert.notEqual(canon(pinned.l), canon(pinned.r), "the entity's difference is left for the other checks");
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

// --- fuzz-perms seed 111460 op 148: the same on an admin socket, as triples
const pq = { pz: { $: { where: { "owner.name": "cy" }, fields: ["tnum", "tstr"] }, owner: { $: { fields: ["name"] } } } };
const pzLinks = { pz: { owner: "pz.owner" } };
const pzFields = { pz: { id: "pz.id", tnum: "pz.tnum", tstr: "pz.tstr", owner: "pz.owner" } };
const toCy = ["e7", "pz.owner", "o3", "<ts>"];
const cyName = ["o3", "owner.name", "cy", "<ts>"];
const cyId = ["o3", "owner.id", "o3", "<ts>"];
const e8 = [["e8", "pz.id", "e8", "<ts>"], ["e8", "pz.tnum", 1, "<ts>"]];
const res = (triples, extra = {}) => ({ triples, "page-info": null, aggregate: null, ...extra });
const hollowT = (l, r, w = [toCy, cyName, cyId], query = pq) =>
  hollowTriples(query, Array.isArray(l) ? res(l) : l, Array.isArray(r) ? res(r) : r, w && res(w), pzLinks, pzFields);
assert.ok(hollowT([toCy, cyName], [toCy, cyName, cyId]), "the seed's two answers");
assert.ok(hollowT([toCy, cyName, ...e8], [toCy, cyName, cyId, ...e8], [toCy, cyName, cyId, ...e8]), "next to an entity both return");
assert.ok(hollowT([["e7", "pz.p1", "a"]], [["e7", "pz.p1", "a"], toCy, cyName, cyId], [["e7", "pz.p1", "a"], toCy, cyName, cyId]), "matched by another attr: the whole link is missing");
assert.equal(hollowT([toCy, cyName], [toCy, cyName]), false, "nothing differs");
assert.equal(hollowT([toCy, cyName, cyId], [toCy, cyName]), false, "the other way round");
assert.equal(hollowT([toCy, cyName, ...e8], [toCy, cyName, cyId]), false, "a triple only legacy has");
assert.equal(hollowT([toCy, cyName], [toCy, cyName, cyId], null), false, "no witness");
assert.equal(hollowT([toCy, cyName], [toCy, cyName, cyId], [toCy, cyName]), false, "a triple legacy's witness lacks");
assert.equal(hollowT([toCy, cyName], [toCy, cyName, cyId, ...e8], [toCy, cyName, cyId, ...e8]), false, "a further entity, link or not");
assert.equal(hollowT([toCy, cyName], [toCy, cyName, ["o3", "owner.id", "o4"]]), false, "another value");
assert.equal(hollowT([["e7", "pz.p1", "a"]], [["e7", "pz.p1", "a"], toCy, cyId], [["e7", "pz.p1", "a"], toCy, cyName, cyId]), false, "only part of the link");
assert.equal(hollowT([], [toCy, cyName, cyId]), false, "an entity legacy did not match");
for (const own of [["e7", "pz.id", "e7"], ["e7", "pz.tstr", null]]) {
  assert.equal(hollowT([toCy, cyName], [toCy, cyName, cyId], [toCy, cyName, cyId, own]), false, `the entity has a ${own[1]} triple`);
}
assert.equal(hollowT([toCy, cyName], [toCy, cyName, cyId], undefined, { pz: { $: { where: pq.pz.$.where }, owner: {} } }), false, "no fields projection");
assert.equal(hollowT([toCy, cyName], [toCy, cyName, cyId], undefined, { pz: { $: { ...pq.pz.$, fields: ["owner"] }, owner: {} } }), false, "the link itself is projected");
assert.equal(hollowT([toCy, cyName], [toCy, cyName, cyId], undefined, { pz: { $: pq.pz.$, creator: {} } }), false, "a link the caller did not name");
assert.equal(hollowT([toCy, cyName], [toCy, cyName, cyId], undefined, { pz: { $: pq.pz.$, owner: { items: {} } } }), false, "a deeper link");
assert.equal(hollowT([toCy, cyName], res([toCy, cyName, cyId], { "page-info": { pz: {} } })), false, "page-info differs");
assert.equal(hollowT({ type: "x", status: 400 }, [toCy, cyName, cyId]), false, "an error");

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
