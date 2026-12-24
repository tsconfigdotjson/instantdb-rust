// Regression test for fuzz-schema seed 36 on scheduled run 51483219872:
// legacy lost the refresh of the `sch.dup` unique? off flip, and the next
// refresh ("score index off") failed on both servers because the held query
// orders by the now unindexed attr. Both sessions then kept `sch.score`
// indexed, and the stale-session rule, comparing whole attr maps with the
// fresh sessions, refused legacy's staleness. Pins what legacyStaleState
// accepts and what it leaves to fail.
import assert from "node:assert/strict";
import { legacyStaleState } from "./lib.mjs";

const SESSIONS = ["ADMIN", "USER"];
const I = 103;
const Q = '{"sch":{}}';
const clone = (v) => JSON.parse(JSON.stringify(v));
const attrs = ({ dupUnique = false, scoreIndex = false } = {}) => ({
  "sch.dup": { id: "<uuid>", "unique?": dupUnique, "index?": true, "inferred-types": ["string"] },
  "sch.score": { id: "<uuid>", "unique?": false, "index?": scoreIndex, "inferred-types": ["number"] },
});
const REFUSED = { status: 400, type: "validation-failed", message: "Validation failed for query", hint: null };
const outcome = (flags, kind = "checkpoint") => ({
  i: I,
  kind,
  label: "score index off",
  state: Object.fromEntries(SESSIONS.map((s) => [s, { attrs: attrs(flags), subs: { [Q]: { triples: [["e", "a", 1]] } }, refreshErrors: [clone(REFUSED)] }])),
});
const probes = ({ refreshFailed = true, ...flags } = {}) => ({
  [I]: Object.fromEntries(SESSIONS.map((s) => [s, { attrs: attrs(flags), subs: { [Q]: { triples: [["e", "a", 1]] } }, refreshFailed }])),
});
const fresh = () => ({ legacy: probes(), rust: probes() });
const judge = (l, r, f = fresh(), masked = []) => legacyStaleState(l, r, f, SESSIONS, masked);
// both sessions hold the pre-flip score flag; legacy's ADMIN also the
// pre-flip dup flag
const seed36 = () => {
  const l = outcome({ scoreIndex: true });
  l.state.ADMIN.attrs["sch.dup"]["unique?"] = true;
  return [l, outcome({ scoreIndex: true })];
};

// the seed 36 shape
{
  const [l, r] = seed36();
  assert.deepEqual(judge(l, r), {
    stale: true,
    legacy: ["ADMIN.attrs.sch.dup.unique?"],
    heldBack: ["ADMIN.attrs.sch.score.index?"],
  });
  assert.equal(judge({ ...l, kind: "final-state" }, { ...r, kind: "final-state" }).stale, true);
}
// the same lag on rust is a rust bug
{
  const [l, r] = seed36();
  const v = judge(r, l);
  assert.equal(v.stale, false);
  assert.match(v.why, /sch\.dup\.unique\?: rust's session is behind its own catalog/);
}
// a field both sessions hold back needs a failed refresh on both servers
for (const sides of [["legacy"], ["rust"], ["legacy", "rust"]]) {
  const f = fresh();
  for (const n of sides) f[n] = probes({ refreshFailed: false });
  const v = judge(...seed36(), f);
  assert.equal(v.stale, false, `no failed refresh on ${sides}`);
  assert.match(v.why, /sch\.score\.index\?: both sessions are behind without a failed refresh/);
}
// the servers' catalogs have to agree, on the stale and the held-back field
for (const n of ["legacy", "rust"]) {
  for (const flags of [{ dupUnique: true }, { scoreIndex: true }]) {
    const f = fresh();
    f[n] = probes(flags);
    const v = judge(...seed36(), f);
    assert.equal(v.stale, false, `${n} catalog ${JSON.stringify(flags)}`);
    assert.match(v.why, /the catalogs differ/);
  }
}
// legacy's own catalog behind too: not a session lag
{
  const f = { legacy: probes({ dupUnique: true }), rust: probes({ dupUnique: true }) };
  assert.equal(judge(...seed36(), f).stale, false);
}
// other refresh errors, on either side
for (const k of [0, 1]) {
  const pair = seed36();
  pair[k].state.USER.refreshErrors = [];
  assert.match(judge(...pair).why, /USER: different refresh errors/);
}
// a probe whose init failed proves nothing
{
  const f = fresh();
  f.legacy[I].ADMIN.attrs = null;
  assert.equal(judge(...seed36(), f).stale, false);
}
console.log("stale-session: a lost legacy refresh before a failed one is told apart from a real difference");

// the ordinary case: legacy behind, rust and both catalogs current
{
  const l = outcome({ dupUnique: true });
  const f = { legacy: probes({ refreshFailed: false }), rust: probes({ refreshFailed: false }) };
  assert.deepEqual(judge(l, outcome(), f).heldBack, []);
  assert.equal(judge(l, outcome(), f).stale, true);
  // an attr legacy's session has not heard of yet, or not heard the end of
  const missing = outcome();
  delete missing.state.USER.attrs["sch.dup"];
  assert.equal(judge(missing, outcome(), f).stale, true);
  assert.equal(judge(outcome(), missing, f).stale, false);
  const gone = outcome();
  gone.state.USER.attrs["sch.old"] = { id: "<uuid>", "index?": false };
  assert.equal(judge(gone, outcome(), f).stale, true);
  assert.equal(judge(outcome(), gone, f).stale, false);
}
// subscriptions: legacy's stale result, never rust's
{
  const old = outcome();
  old.state.USER.subs[Q].triples = [["e", "a", 0]];
  assert.deepEqual(judge(old, outcome()).legacy, [`USER.subs ${Q}`]);
  assert.match(judge(outcome(), old).why, /rust's session differs from its fresh probe/);
  const f = fresh();
  delete f.legacy[I].USER.subs[Q];
  assert.match(judge(old, outcome(), f).why, /legacy's fresh probe differs from rust/);
  const none = outcome();
  delete none.state.USER.subs[Q];
  assert.equal(judge(outcome(), none).stale, false);
}
// composes with inferredTypeRaceView's masked fields, and only with those
{
  const l = outcome({ dupUnique: true });
  const r = outcome();
  r.state.ADMIN.attrs["sch.score"]["inferred-types"] = null;
  assert.equal(judge(l, r).stale, false);
  assert.equal(judge(l, r, fresh(), ["ADMIN:sch.score"]).stale, true);
  assert.equal(judge(l, r, fresh(), ["USER:sch.score"]).stale, false);
}
// nothing differs, another op kind, another op
assert.equal(judge(outcome(), outcome()).stale, false);
assert.equal(judge(outcome({ dupUnique: true }, "query"), outcome({}, "query")).stale, false);
assert.equal(judge({ ...outcome({ dupUnique: true }), i: 1 }, outcome()).stale, false);
assert.equal(judge(undefined, outcome()).stale, false);
console.log("stale-session: a stale rust session, catalog or subscription still fails");
