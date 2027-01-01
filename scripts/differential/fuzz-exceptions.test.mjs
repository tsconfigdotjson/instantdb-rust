// Self-test for fuzz-exceptions.mjs, the parts of fuzz.mjs's documented
// exceptions that nightly seeds 131903, 131915, 131924, 132259, 132263,
// 134286 and 138927 and fuzz-perms seed 111460 shaped. Pins those shapes and, above all, what must keep failing.
import assert from "node:assert/strict";
import { canon, dateInstant } from "./lib.mjs";
import { cutRolledBack, cutRolledBackCursors, hollowProjection, hollowTriples, mixedLookupShape, namedByTx, pinLeaves, rolledBackClaims, skippedByTruncatedCursor, withoutFields } from "./fuzz-exceptions.mjs";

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

// --- seed 134286: tx 187 links #23 to profile #37 and is rolled back on
// legacy alone, so tx 249's claim of #37 commits there and is refused here
const link = (e, p) => ["add-triple", e, "fuzz.profile", p];
const rolledBack187 = [link("f23", "p37"), ["delete-entity", "p39", "profile"], ["add-triple", ["profile.id", "p39"], "bio", null]];
const claim249 = [["add-triple", "f27", "p2", null], link("f26", "p37"), ["add-triple", "f23", "tbool", true]];
// txs: the rolled-back one, then `between`, then the claim
const claimsOf = ({ first = rolledBack187, between = [], claim = claim249, rolledBack = [0], refused = [] } = {}) => {
  const txs = [first, ...between, claim].map((steps) => ({ kind: "tx", steps }));
  return rolledBackClaims(txs, txs.length - 1, {
    uniqueAttrIds: new Set(["fuzz.profile", "profile.handle"]),
    idAttrIds: ids,
    rolledBack,
    committed: (i) => !refused.includes(i),
  });
};
const held = { holder: "f23", claimant: "f26", attr: "fuzz.profile", value: "p37", slot: 0 };
assert.deepEqual(claimsOf(), [held]);
assert.deepEqual(
  claimsOf({ between: [[link("f28", "p38")], [["add-triple", "f23", "p1", 1]], [["delete-entity", "f27", "fuzz"]], [["add-triple", ["profile.id", "p37"], "bio", 1]]] }),
  [held],
  "writes that leave the holder's link alone",
);
assert.deepEqual(claimsOf({ claim: [link(["fuzz.id", "f26"], "p37")] }), [held], "an id lookup names its entity");
const handleTx = [["add-triple", "p36", "profile.handle", "h1"], ...rolledBack187.slice(1)];
assert.deepEqual(
  claimsOf({ first: handleTx, claim: [["add-triple", "p38", "profile.handle", "h1"]] }),
  [{ holder: "p36", claimant: "p38", attr: "profile.handle", value: "h1", slot: 0 }],
  "any unique attr",
);
// everything else is a real divergence
assert.deepEqual(claimsOf({ rolledBack: [] }), [], "both servers committed the holder's link");
assert.deepEqual(claimsOf({ claim: [link("f26", "p38")] }), [], "another value");
assert.deepEqual(claimsOf({ claim: [link("f23", "p37")] }), [], "the holder's own link again");
assert.deepEqual(claimsOf({ claim: [["retract-triple", "f26", "fuzz.profile", "p37"]] }), [], "no claim");
assert.deepEqual(claimsOf({ claim: [link(["profile.handle", "h1"], "p37")] }), [], "a claimant the harness can't name");
assert.deepEqual(claimsOf({ claim: [link("f26", ["profile.handle", "h1"])] }), [], "nor a value it can't");
assert.deepEqual(claimsOf({ first: [["add-triple", "f23", "p1", "p37"], ...rolledBack187.slice(1)], claim: [["add-triple", "f26", "p1", "p37"]] }), [], "an attr that is not unique");
for (const [release, why] of [
  [["delete-entity", "f23", "fuzz"], "the holder is deleted"],
  [["delete-entity", ["fuzz.id", "f23"], "fuzz"], "the same by id lookup"],
  [["delete-entity", "p37", "profile"], "the link's target is deleted"],
  [["delete-entity", ["profile.handle", "h1"], "profile"], "a delete by a lookup that may name either"],
  [["retract-triple", "f23", "fuzz.profile", "p37"], "the holder is unlinked"],
  [link("f23", "p38"), "the holder is linked elsewhere"],
  [link("f23", "p37"), "both servers write the holder's link again"],
  [["delete-attr", "fuzz.profile"], "the attr is deleted"],
  [["update-attr", { id: "fuzz.profile", "unique?": false }], "the attr is changed"],
]) {
  assert.deepEqual(claimsOf({ between: [[release]] }), [], why);
  assert.deepEqual(claimsOf({ between: [[release]], refused: [1] }), [held], `${why}, in a tx refused here`);
  assert.deepEqual(claimsOf({ claim: [release, ...claim249] }), [], `${why}, in the claiming tx`);
  assert.deepEqual(claimsOf({ first: [...rolledBack187, release] }), [], `${why}, in the rolled-back tx`);
}
// what legacy alone wrote is masked like the rolled-back tx's writes
const named = namedByTx([...claim249, ["delete-entity", "f21", "fuzz"], ["add-triple", ["profile.handle", "h1"], "bio", 1]], ids, new Set(["fuzz.profile"]));
assert.deepEqual([...named.entities].sort(), ["f21", "f23", "f26", "f27", "p37"]);
assert.deepEqual(named.deletes, [["f21", "fuzz"]]);
assert.deepEqual(named.unknownLookups, [["profile.handle", "h1"]], "a non-id lookup masks nothing by itself");

// --- seed 132259: after legacy skipped a tie at a year-0 cursor, only this
// server's page 22 ended on the first of two -0.5 rows
assert.deepEqual(skippedByTruncatedCursor([-0.5, null], [["e127", -0.5]], "asc"), ["e127"]);
assert.deepEqual(skippedByTruncatedCursor([1.5], [["e1", 1.5]], "desc"), ["e1"]);
assert.deepEqual(skippedByTruncatedCursor([-0.5], [["e127", -0.5]], "desc"), [], "descending, the tied rows come again instead");
assert.deepEqual(skippedByTruncatedCursor([1.5], [["e1", 1.5]], "asc"), [], "the same for a positive one ascending");
assert.deepEqual(skippedByTruncatedCursor([-0.5], [["e1", -1.5], ["e2", null], ["e3", undefined]], "asc"), [], "a row not tied with the cursor");
assert.deepEqual(skippedByTruncatedCursor([null, null], [["e1", null]], "asc"), [], "no fractional cursor");
assert.deepEqual(skippedByTruncatedCursor([-1], [["e1", -1]], "asc"), [], "a whole ms is exact");

// --- seed 138927 slot 232: tx 208 sets #22.tnum to 7 and is rolled back on
// legacy, so the same three rows start at #22 there and at #27 here
const number = (v) => (typeof v === "number" ? v : NaN);
// rows: [entity, order value] in any order; the cursors default to the page's
// own first and last row as listed
const cursorPage = (rows, { start = rows[0], end = rows.at(-1), attr = "tnum", ...flags } = {}) => ({
  triples: rows.flatMap(([e, v]) => [[e, "fuzz.id", e], ...(v === undefined ? [] : [[e, "tnum", v]])]),
  pageInfo: {
    "start-cursor": [start[0], attr, start[1], "<ts>"],
    "end-cursor": [end[0], attr, end[1], "<ts>"],
    "has-next-page?": false,
    "has-previous-page?": true,
    ...flags,
  },
});
const cursorScope = { movers: new Set([canon("f22")]), rootIdAttr: "fuzz.id", orderAttr: "tnum", dir: "asc", rank: number };
const cutCursors = (l, r, sc = {}) => cutRolledBackCursors(l, r, { ...cursorScope, ...sc });
const legacy232 = [["f22", 1], ["f27", 1], ["f26", 100]];
const rust232 = [["f27", 1], ["f22", 7], ["f26", 100]];
const cut232 = cutCursors(cursorPage(legacy232), cursorPage(rust232));
for (const res of cut232) {
  assert.equal(res.pageInfo["start-cursor"], null, "the moved cursor is blanked");
  assert.deepEqual(res.pageInfo["end-cursor"], ["f26", "tnum", 100, "<ts>"], "the other one is still compared");
}
const nested232 = (rows) => {
  const res = cursorPage(rows);
  return { ...res, triples: [...res.triples, ["o31", "owner.id", "o31"], ["f00", "tnum", -5]] };
};
assert.ok(cutCursors(nested232(legacy232), nested232(rust232)), "a nested row is no root");
assert.ok(cutCursors(cursorPage([...legacy232].reverse()), cursorPage([...rust232].reverse()), { dir: "desc" }), "descending, where the end cursor moves");
assert.ok(cutCursors(cursorPage([["f22", null], ["f21", 0]]), cursorPage([["f21", 0], ["f22", 7]])), "nulls sort first; both cursors move");
assert.ok(cutCursors(cursorPage([["f21", 0], ["f22", null]]), cursorPage([["f22", 7], ["f21", 0]]), { dir: "desc" }), "and last under desc");
assert.ok(
  cutCursors(cursorPage([["f22", "2000-01-01T00:00:00Z"], ["f27", 1704067200000]]), cursorPage([["f27", 1704067200000], ["f22", "2024-06-15"]]), { rank: dateInstant }),
  "dates sort by instant",
);
const flagged = cutCursors(cursorPage(legacy232, { "has-next-page?": true }), cursorPage(rust232));
assert.notEqual(canon(flagged[0].pageInfo), canon(flagged[1].pageInfo), "a flag difference is still there");
// everything else is a real divergence
assert.equal(cutCursors(cursorPage(legacy232), cursorPage(legacy232)), null, "no cursor differs");
assert.equal(cutCursors(cursorPage(legacy232), cursorPage(rust232), { movers: new Set() }), null, "no rolled-back write");
assert.equal(cutCursors(cursorPage(legacy232), cursorPage(rust232), { movers: new Set([canon("f26")]) }), null, "neither cursor names a mover");
assert.equal(cutCursors(cursorPage(legacy232), cursorPage(legacy232, { start: ["f27", 1] })), null, "this server's cursor skips its own first row");
assert.equal(cutCursors(cursorPage(rust232, { start: ["f22", 7] }), cursorPage(rust232)), null, "nor may legacy's");
assert.equal(cutCursors(cursorPage(legacy232), cursorPage(rust232, { start: ["f27", 2] })), null, "a cursor with another value than its row");
assert.equal(cutCursors(cursorPage(legacy232), cursorPage(rust232, { start: ["f28", 1] })), null, "a cursor to a row the page doesn't hold");
assert.equal(cutCursors(cursorPage(legacy232), cursorPage(rust232, { attr: "fuzz.id" })), null, "a cursor on another attr");
assert.equal(cutCursors(cursorPage(legacy232), cursorPage(rust232, { end: ["f22", 7] })), null, "one cursor right, the other wrong");
assert.equal(cutCursors(cursorPage(legacy232), cursorPage(rust232), { dir: "desc" }), null, "the wrong direction");
assert.equal(cutCursors(cursorPage([["f27", 1], ["f22", 1]]), cursorPage([["f27", 1], ["f22", 7]])), null, "only the end cursor's value differs, and legacy's tie is in the wrong order");
assert.equal(cutCursors(cursorPage([["f22", "a"], ["f27", "b"]]), cursorPage([["f27", "b"], ["f22", "c"]])), null, "a value the harness can't rank");
assert.equal(cutCursors(cursorPage([...legacy232, ["f28", undefined]], { end: ["f26", 100] }), cursorPage(rust232)), null, "a root without the order value");
assert.equal(cutCursors(cursorPage(legacy232), { ...cursorPage(rust232), pageInfo: null }), null, "no page-info on one side");
assert.equal(cutCursors(cursorPage(legacy232), cursorPage(rust232, { "start-cursor": null })), null, "a missing cursor");

console.log("fuzz-exceptions self-test passed");
