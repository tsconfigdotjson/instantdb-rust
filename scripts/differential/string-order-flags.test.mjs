// Self-test for the fuzz-perms side of the `string-order-page-info-flags`
// result exception (lib.mjs stringOrderFlagBranches / maskStringOrderFlags).
// Legacy's non-overfetch has-next / has-previous re-query compares string
// values against the literal "cursor-row.sym" (datalog.clj:2360-2385), so
// only those flags of those branches may differ; fuzz-perms seed 9 op 190 (a
// `last: 2` page holding the only matching row, legacy has-next true) is the
// shape that found it. Pins what is excused and, above all, what must keep
// failing: the other flag, the overfetch / constant branches, non-string
// orders, cursors, rows and non-boolean values.
import assert from "node:assert/strict";
import { canon, maskStringOrderFlags, stringOrderFlagBranches } from "./lib.mjs";

const masked = (l, r) => canon(maskStringOrderFlags(l, "pz", "tstr")) === canon(maskStringOrderFlags(r, "pz", "tstr"));

// --- branches (datalog.clj add-page-info has-next-query / has-previous-query)
const T = { order: { tstr: "desc" } };
assert.deepEqual(stringOrderFlagBranches({ ...T, limit: 2 }, "tstr"), [], "limit alone: overfetch has-next, constant has-previous");
assert.deepEqual(stringOrderFlagBranches({ ...T, first: 2 }, "tstr"), []);
assert.deepEqual(stringOrderFlagBranches({ ...T, last: 2 }, "tstr"), ["has-next-page?"], "last: has-next re-query, has-previous overfetch");
assert.deepEqual(stringOrderFlagBranches({ ...T, last: 2, before: ["e", "a", "v", 1] }, "tstr"), ["has-next-page?"]);
assert.deepEqual(stringOrderFlagBranches({ ...T, limit: 2, after: ["e", "a", "v", 1] }, "tstr"), ["has-previous-page?"]);
assert.deepEqual(stringOrderFlagBranches({ ...T, limit: 2, offset: 1 }, "tstr"), ["has-previous-page?"]);
assert.deepEqual(stringOrderFlagBranches({ ...T, limit: 2, before: ["e", "a", "v", 1] }, "tstr"), ["has-next-page?"]);
assert.deepEqual(stringOrderFlagBranches({ ...T, last: 2, after: ["e", "a", "v", 1] }, "tstr"), ["has-next-page?", "has-previous-page?"]);
assert.deepEqual(stringOrderFlagBranches({ order: { tnum: "asc" }, last: 2, after: [] }, "tstr"), [], "a number order is never excused");
assert.deepEqual(stringOrderFlagBranches(undefined, "tstr"), []);

// --- seed 9 op 190 page 0
const info = (next, prev, start = ["e13", "a6", "alpha", "<ts>"]) => ({
  "page-info": { pz: { "start-cursor": start, "end-cursor": start, "has-next-page?": next, "has-previous-page?": prev } },
});
const page = (q$, v, extra = {}) => ({
  i: 190,
  fk: "190.0",
  kind: "query",
  page: 0,
  session: "U1",
  q: { pz: { $: q$ } },
  result: { triples: [["e13", "a6", "alpha", "<ts>"]], aggregate: null, ...v },
  ...extra,
});
const LAST = { order: { tstr: "desc" }, last: 2, where: { tstr: { $in: ["alpha"] } } };
assert.ok(masked(page(LAST, info(true, false)), page(LAST, info(false, false))), "seed 9 op 190: has-next differs");
assert.ok(!masked(page(LAST, info(false, true)), page(LAST, info(false, false))), "has-previous of a last page is the overfetch branch");
assert.ok(!masked(page(LAST, info(true, false, ["e14", "a6", "alpha", "<ts>"])), page(LAST, info(false, false))), "a cursor difference fails");
const other = page(LAST, info(true, false));
other.result.triples = [];
assert.ok(!masked(other, page(LAST, info(false, false))), "a row difference fails");
assert.ok(!masked(page(LAST, info(null, false)), page(LAST, info(false, false))), "non-boolean flags are compared");
const LIMIT = { order: { tstr: "asc" }, limit: 2 };
assert.ok(!masked(page(LIMIT, info(true, false)), page(LIMIT, info(false, false))), "overfetch has-next is compared");
const NUM = { order: { tnum: "desc" }, last: 2 };
assert.ok(!masked(page(NUM, info(true, false)), page(NUM, info(false, false))), "number order is compared");
const AFTER = { order: { tstr: "asc" }, limit: 2, after: ["e1", "a6", "alpha", "<ts>"] };
assert.ok(masked(page(AFTER, info(false, true)), page(AFTER, info(false, false))), "after: has-previous re-query");
assert.ok(!masked(page(AFTER, info(true, false)), page(AFTER, info(false, false))), "after: has-next is overfetch");

// --- admin SSE walk and checkpoint shapes
const sse = (next) => ({ i: 5, kind: "admin-sse-walk", session: "G", pages: [{ q: { pz: { $: LAST } }, result: { pz: [] }, "result-meta": { ...info(next, false), aggregate: {} } }] });
assert.ok(masked(sse(true), sse(false)), "sse result-meta flags");
const KEY = canon({ pz: { $: LAST } });
const cp = (next, prev = false) => ({ i: 9, kind: "checkpoint", state: { U1: { subs: { [KEY]: { triples: [], ...info(next, prev) } }, refreshErrors: [] } } });
assert.ok(masked(cp(true), cp(false)), "checkpoint subscription flags");
assert.ok(!masked(cp(false, true), cp(false, false)), "checkpoint: has-previous of a last page is compared");
const cpErr = (n) => ({ ...cp(false), state: { U1: { ...cp(false).state.U1, refreshErrors: n ? [{ type: "x", status: 500 }] : [] } } });
assert.ok(!masked(cpErr(1), cpErr(0)), "refresh errors are compared");

console.log("string-order-flags: excused only legacy's cursor-row.sym flags; rows, cursors and other flags still fail");
