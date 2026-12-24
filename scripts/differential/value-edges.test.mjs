// Self-tests for the value-edge battery (value-edges.mjs): the stray-query
// re-ask of its socket reads (core fuzz seed 2) and the exception for two
// legacy defects on one live page (core fuzz seed 132410), both from scheduled
// run 49764685297; and which date `$in` lists the legacy-date-in-list-iso
// exception reads as unreadable for legacy (core fuzz seed 135073, scheduled
// run 51383941407).
import assert from "node:assert/strict";
import { RAW_FRAME } from "./lib.mjs";
import { VALUE_NS, compareValueEdges, proj, losslessParse, raw, socketQuery } from "./value-edges.mjs";

// --- socketQuery ------------------------------------------------------------

// A connection whose add-query answers come from `answers` in order.
function fakeConn(answers, { legacy = true, minTx = 0 } = {}) {
  const sent = [];
  let next = null;
  return {
    sent,
    legacy,
    barrier: { minTx, reasked: 0, reregistered: 0, label: "probe", expired: [], stalled: null },
    takeNewFrames: () => [],
    ws: {
      send(text) {
        const m = JSON.parse(text);
        sent.push(m.op);
        const reply = m.op === "add-query" ? { ...answers.shift(), q: m.q } : { op: "remove-query-ok", q: m.q };
        next = { ...reply, "client-event-id": m["client-event-id"] };
        next[RAW_FRAME] = { text: JSON.stringify(next), idx: -1 };
      },
    },
    async waitFor(pred) {
      assert.ok(pred(next), `unexpected frame ${JSON.stringify(next)}`);
      return next;
    },
  };
}
const Q = { [VALUE_NS]: { $: { where: { bool: true } } } };
const ok = (tx) => ({ op: "add-query-ok", "processed-tx-id": tx, result: [] });
const exists = { op: "add-query-exists" };
const empty = { result: { triples: [], pageInfo: null } };

{
  // seed 2: behind the watermark, so asked again, and the refresh of the
  // admin write had registered the removed query again
  const c = fakeConn([ok(4), exists, ok(5)], { minTx: 5 });
  assert.deepEqual(await socketQuery(c, Q), empty);
  assert.deepEqual(c.sent, ["add-query", "remove-query", "add-query", "remove-query", "add-query", "remove-query"]);
  assert.equal(c.barrier.reasked, 1);
  assert.equal(c.barrier.reregistered, 1);
}
{
  // a watermark an earlier read waited the whole deadline on (a tx legacy's
  // invalidator dropped): the next read gives it a moment, not 10s again
  const c = fakeConn(Array(200).fill(ok(4)), { minTx: 5 });
  c.barrier.stalled = { at: 4, minTx: 5 };
  const started = Date.now();
  assert.deepEqual(await socketQuery(c, Q), empty);
  const took = Date.now() - started;
  assert.ok(took >= 500 && took < 5000, `waited ${took}ms`);
  assert.ok(c.barrier.reasked > 0);
  assert.equal(c.barrier.expired.length, 1);
}
for (const stalled of [{ at: 3, minTx: 5 }, { at: 4, minTx: 4 }]) {
  // the watermark moved since, or a newer tx is waited for: the full deadline
  // applies, so an answer past the short wait (15 x 50ms) is still waited for
  const c = fakeConn([...Array(15).fill(ok(4)), ok(5)], { minTx: 5 });
  c.barrier.stalled = stalled;
  assert.deepEqual(await socketQuery(c, Q), empty);
  assert.equal(c.barrier.reasked, 15);
  assert.equal(c.barrier.expired.length, 0);
}
{
  // a query that never goes away is still reported
  const c = fakeConn(Array(9).fill(exists));
  assert.deepEqual(await socketQuery(c, Q), { unexpected: "add-query-exists" });
  assert.equal(c.sent.filter((op) => op === "add-query").length, 4);
}
{
  // this server never registers a removed query again
  const c = fakeConn([exists, ok(1)], { legacy: false });
  assert.deepEqual(await socketQuery(c, Q), { unexpected: "add-query-exists" });
  assert.deepEqual(c.sent, ["add-query"]);
}
{
  // a subscription the battery holds does exist
  const c = fakeConn([ok(1), exists]);
  assert.deepEqual(await socketQuery(c, Q, { keep: true }), empty);
  assert.deepEqual(await socketQuery(c, Q), { unexpected: "add-query-exists" });
  assert.deepEqual(c.sent, ["add-query", "add-query"]);
}
console.log("value-edges: a query legacy's refresh registered again is removed and asked again; other add-query-exists still fail");

// --- legacy-unsent-zero-on-stale-page ---------------------------------------

const A = { id: "a-id", num: "a-num", date: "a-date" };
const num = (src) => proj(losslessParse(src));
const ent = (e, n, date) => [[e, A.id, e], [e, A.num, n], [e, A.date, date]];
const page = (...ents) => ({
  triples: ents.flat(),
  pageInfo: { [VALUE_NS]: { "start-cursor": ["e1", A.date, num("1.5")], "end-cursor": ["e9", A.date, num("9")] } },
});
const e1 = ent("e1", num("7"), num("1.5"));
const zero = ent("e2", num("0.0"), num("5"));
const unsent = ent("e2", null, num("5"));
const unread = ent("e3", null, "2024-167");
const e9 = ent("e9", num("1"), num("9"));
const sub = { k: "sub-final", label: "sub 3 settled", q: { [VALUE_NS]: { $: { order: { date: "asc" }, limit: 25 } } } };
const mismatches = (over = {}, st = sub) => {
  const truth = page(e1, zero, unread, e9);
  const r = { settled: truth, freshMatches: true, fresh: truth, cold: truth, ...over.r };
  const l = { settled: page(e1, unsent, e9), freshMatches: false, fresh: page(e1, zero, e9), cold: truth, ...over.l };
  const plan = { ns: VALUE_NS, attrs: A, labelOf: {}, steps: [st] };
  const log = console.log;
  console.log = () => {};
  try {
    return compareValueEdges(plan, [l], [r], () => {}).mismatches;
  } finally {
    console.log = log;
  }
};
assert.equal(mismatches(), 0, "seed 132410's shape");
for (const [what, over, st] of [
  ["legacy's uncached page also lacks the row", { l: { cold: page(e1, zero, e9) } }],
  ["legacy's uncached page has another value", { l: { cold: page(e1, ent("e2", num("3"), num("5")), unread, e9) } }],
  ["the missing row's date is one legacy reads", {
    r: Object.fromEntries(["settled", "fresh", "cold"].map((k) => [k, page(e1, zero, ent("e3", null, "2024-06-15"), e9)])),
    l: { cold: page(e1, zero, ent("e3", null, "2024-06-15"), e9) },
  }],
  ["legacy's session kept null where a non-zero is stored", {
    r: Object.fromEntries(["settled", "fresh", "cold"].map((k) => [k, page(e1, ent("e2", num("3"), num("5")), unread, e9)])),
    l: { fresh: page(e1, ent("e2", num("3"), num("5")), e9), cold: page(e1, ent("e2", num("3"), num("5")), unread, e9) },
  }],
  ["legacy's session kept an old number", { l: { settled: page(e1, ent("e2", num("4"), num("5")), e9) } }],
  ["this server's session is not its fresh read", { r: { freshMatches: false } }],
  ["this server's uncached page differs", { r: { cold: page(e1, zero, e9) } }],
  ["this server misses a row legacy has", {
    r: Object.fromEntries(["settled", "fresh", "cold"].map((k) => [k, page(e1, zero, unread)])),
  }],
  ["an unpaged subscription", {}, { ...sub, q: { [VALUE_NS]: {} } }],
]) {
  assert.equal(mismatches(over, st), 1, `still fails: ${what}`);
}
console.log("value-edges: legacy's unsent zero on a page missing an unreadable-date row is excused; every other difference still fails");

// --- legacy-date-in-list-iso ------------------------------------------------

const sqlError = (condition) => ({
  status: 500,
  error: { type: "sql-exception", message: `SQL Exception: ${condition}`, hint: { table: null, condition, constraint: null } },
});
const zoneError = sqlError("invalid-time-zone-displacement-value");
const overflow = sqlError("datetime-field-overflow");
const dateWhere = (date, l = zoneError, r = overflow) => {
  const st = { k: "aq", label: "date $in", q: { [VALUE_NS]: { $: { where: { date } } } } };
  const log = console.log;
  console.log = () => {};
  try {
    return compareValueEdges({ ns: VALUE_NS, attrs: A, labelOf: {}, steps: [st] }, [l], [r], () => {}).mismatches;
  } finally {
    console.log = log;
  }
};
const MAX = raw("9223372036854775807");
for (const list of [
  [MAX, raw("0.0")], // seed 135073 probe 277
  [raw("-9223372036854775808"), 0],
  [raw("9223372036854775806"), MAX], // two instants, one double
  [raw("9223372036854775808.0"), 0], // the double 2^63 is Long.MAX
  [raw("9.2e18"), 0],
]) {
  assert.equal(dateWhere({ $in: list }), 0, `excused: ${JSON.stringify(list)}`);
}
for (const [what, date, l, r] of [
  ["a single bound", MAX],
  ["a list of one instant", { $in: [MAX, raw("9223372036854775808.0")] }],
  ["an integer past the long range", { $in: [raw("9223372036854775808"), 0] }],
  ["a double past the long range", { $in: [raw("9223372036854777856.0"), 0] }],
  ["instants of years 1-9999", { $in: [1, raw("0.0")] }],
  ["an overflow for instants Postgres holds", { $in: [253402300800000, 0] }],
  ["a refusal by this server", { $in: [MAX, 0] }, zoneError, { status: 400, error: { type: "validation-failed", message: "x" } }],
  ["an answer by legacy", { $in: [MAX, 0] }, { status: 200, body: {} }],
  ["another legacy error", { $in: [MAX, 0] }, sqlError("invalid-text-representation")],
]) {
  assert.equal(dateWhere(date, l, r), 1, `still fails: ${what}`);
}
console.log("value-edges: a date $in legacy can't write as timestamptz[] is excused up to both ends of the long range; every other difference still fails");
