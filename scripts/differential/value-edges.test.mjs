// Self-tests for the value-edge battery (value-edges.mjs): the stray-query
// re-ask of its socket reads (core fuzz seed 2) and the exception for two
// legacy defects on one live page (core fuzz seed 132410), both from scheduled
// run 49764685297; and which date `$in` lists the legacy-date-in-list-iso
// exception reads as unreadable for legacy (core fuzz seed 135073, scheduled
// run 51383941407); and the barrier its held subscriptions wait on (core fuzz
// seed 137220, scheduled run 52034379717). The two-defect exception also has
// the forms core fuzz seed 138745 (scheduled run 52880954968) hit.
import assert from "node:assert/strict";
import { RAW_FRAME } from "./lib.mjs";
import { VALUE_NS, compareValueEdges, proj, losslessParse, raw, settleSubs, socketQuery } from "./value-edges.mjs";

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

// --- settleSubs -------------------------------------------------------------

// A subscription socket whose last frame came `quietFor` ms ago and which
// receives `later` ([delay ms, frame]) from now on; the last write, `minTx`,
// was answered just now.
function subSocket(frames, later, { minTx, quietFor = 5000 }) {
  let lastFrameAt = Date.now() - quietFor;
  for (const [ms, f] of later) {
    setTimeout(() => {
      frames.push(f);
      lastFrameAt = Date.now();
    }, ms);
  }
  return { frames, barrier: { minTx, wroteAt: Date.now() }, quietSince: () => Date.now() - lastFrameAt };
}
const refresh = (tx) => ({ op: "refresh-ok", "processed-tx-id": tx });
const timed = async (c, opts) => {
  const started = Date.now();
  await settleSubs(c, opts);
  return Date.now() - started;
};

{
  // seed 137220: the socket was silent for longer than the quiet window when
  // the last two writes committed, and their refreshes are still to come,
  // the first one later than the short window
  const c = subSocket([refresh(2958)], [[150, refresh(2961)], [200, refresh(2962)]], { minTx: 2962, quietFor: 880 });
  await timed(c, { quietMs: 50, unseenMs: 1000 });
  assert.equal(c.frames.at(-1)["processed-tx-id"], 2962);
}
{
  // a refresh still under way past the last write's is covered by the window
  const c = subSocket([], [[10, refresh(8)], [40, refresh(9)]], { minTx: 7 });
  await timed(c, { quietMs: 200, unseenMs: 5000 });
  assert.equal(c.frames.length, 2);
}
{
  // no frame for the last write (the refresh before it carried its data, or it
  // was lost): the longer window, from the write, and not once per
  // subscription. An add-query-ok at that tx is not a refresh.
  const c = subSocket([refresh(4), { op: "add-query-ok", "processed-tx-id": 5 }], [], { minTx: 5 });
  assert.ok((await timed(c, { quietMs: 10, unseenMs: 300 })) >= 290, "waited for the longer window");
  assert.ok((await timed(c, { quietMs: 10, unseenMs: 300 })) < 200, "the window has passed already");
}
console.log("value-edges: held subscriptions are read a quiet window after the last write, a longer one until its refresh is seen");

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

// Seed 138745: a str-ordered page. The session kept null where "" and 1e-400
// (0.0) were stored, and an unreadable date went onto an entity already on
// the page, so legacy's fresh read has that entity with its old date.
{
  const S = { ...A, str: "a-str" };
  const row = (e, { str = "s", n = num("1"), date = null } = {}) => [[e, S.id, e], [e, S.num, n], [e, S.str, str], [e, S.date, date]];
  const strPage = (rows, end = "r5") => ({
    triples: rows.flat(),
    pageInfo: { [VALUE_NS]: { "start-cursor": ["r1", S.str, "z"], "end-cursor": [end, S.str, null] } },
  });
  const COMPACT = "20240615T100000Z";
  // the page's rows with the three written values replaced; `last` is the row
  // the uncached page (one longer) adds
  const rows = ({ str = "", n = num("0.0"), date = COMPACT, other = {} } = {}) => [
    row("r1", { str: "z" }), row("r2", { str }), row("r3", { n }), row("r4", { date, ...other }), row("r5", { str: null }),
  ];
  const last = row("r6", { str: null });
  const cold = (over) => strPage([...rows(over), last], "r6");
  const st = { k: "sub-final", label: "sub 2 settled", q: { [VALUE_NS]: { $: { order: { str: "desc" }, limit: 5 } } } };
  // `stored`: what the writes stored; `fresh` / `session`: what legacy's
  // fresh read and its session have instead
  const run = ({ stored = {}, fresh = { date: null }, session = { str: null, n: null }, l = {}, r = {} } = {}) => {
    const truth = strPage(rows(stored));
    return mismatches(
      {
        r: { settled: truth, fresh: truth, cold: cold(stored), ...r },
        l: {
          settled: strPage(rows({ ...stored, ...fresh, ...session })),
          fresh: strPage(rows({ ...stored, ...fresh })),
          cold: cold(stored),
          ...l,
        },
      },
      st,
    );
  };
  assert.equal(run(), 0, "seed 138745's shape");
  assert.equal(run({ session: { str: null } }), 0, "an unsent empty string alone");
  assert.equal(run({ fresh: { date: "2024-06-15" } }), 0, "the old date is a date, not null");
  for (const [what, over] of [
    ["the unsent string is not empty", { stored: { str: " " } }],
    ["the unsent string is \"0\"", { stored: { str: "0" } }],
    ["the unsent value is false", { stored: { str: false } }],
    ["the unsent number is not zero", { stored: { n: num("1e-300") } }],
    ["the session kept an old string, not null", { session: { str: "old" } }],
    ["the session has the empty string where null is stored", { stored: { str: null }, session: { str: "" } }],
    ["the stale date is one legacy reads", { stored: { date: "2024-06-15" } }],
    ["the stale date was retracted", { stored: { date: null }, fresh: { date: COMPACT } }],
    ["another value of the stale-date entity is stale too", { fresh: { date: null, other: { n: num("8") } } }],
    ["a value of another entity is stale too", { fresh: { date: null, n: num("8") }, session: { str: null } }],
    ["the stale-date entity has no date row", {
      l: Object.fromEntries([["settled", { str: null, n: null }], ["fresh", {}]].map(([k, o]) => [k, strPage(rows(o).map((x) => x.filter(([e, a]) => !(e === "r4" && a === S.date))))])),
    }],
    ["legacy's fresh page-info differs", {
      l: { settled: strPage(rows({ str: null, n: null, date: null }), "r4"), fresh: strPage(rows({ date: null }), "r4") },
    }],
    ["legacy's uncached page has the old date too", { l: { cold: cold({ date: null }) } }],
    ["legacy's uncached page has no empty string either", { l: { cold: cold({ str: null }) } }],
    ["this server's uncached page differs", { r: { cold: cold({ str: null }) } }],
    ["this server's session is not its fresh read", { r: { freshMatches: false } }],
  ]) {
    assert.equal(run(over), 1, `still fails: ${what}`);
  }
}
console.log("value-edges: the same for an unsent empty string and an unreadable date on a row the page keeps; neighbouring shapes still fail");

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
