// Self-test for lib.mjs stripDivertedSubs, fuzz-perms' handling of the
// subscriptions a `page-subscribe` makes after legacy's first page was
// excused as stale. Fuzz-perms seed 108291 op 94 (nightly run 47770264863):
// legacy's page 0 under `size(data.ref('owner.id')) > 0` came back empty
// with no cursor, so legacy subscribed to page 0 again while rust subscribed
// to the page after entity 18; every later checkpoint then held a key only
// one server had (56 mismatches). Pins that exactly those two keys stop
// being compared, and what must keep failing.
import assert from "node:assert/strict";
import { canon, stripDivertedSubs } from "./lib.mjs";

const page0 = canon({ pz: { $: { order: { tstr: "desc" }, limit: 2, where: { p2: { $not: "u1" } } } } });
const page1 = canon({ pz: { $: { order: { tstr: "desc" }, limit: 2, after: ["e18", "a6", "gamma", "<ts>"], where: { p2: { $not: "u1" } } } } });
const other = canon({ pz: {} });
const rows = (...ids) => ({ triples: ids.map((e) => [e, "a1", e, "<ts>"]), "page-info": null, aggregate: null });
const cp = (i, subs, errs = []) => ({ i, kind: "checkpoint", state: { G: { subs: {}, refreshErrors: [] }, U2: { subs, refreshErrors: errs } } });
const d = [{ i: 94, session: "U2", legacyKey: page0, rustKey: page1 }];
const fresh = (v) => ({ U2: { [page1]: v } });

// --- seed 108291 op 99: only the diverted keys differ -> equal after stripping
{
  const l = cp(99, { [other]: rows("e14"), [page0]: rows() });
  const r = cp(99, { [other]: rows("e14"), [page1]: rows("e14") });
  const out = stripDivertedSubs(l, r, d, fresh(rows("e14")));
  assert.equal(out.stripped, 2);
  assert.equal(canon(out.l), canon(out.r));
  assert.ok(page0 in l.state.U2.subs && page1 in r.state.U2.subs, "the inputs are not mutated");
}
// another subscription that differs still differs
{
  const l = cp(99, { [other]: rows("e14"), [page0]: rows() });
  const r = cp(99, { [other]: rows("e14", "e18"), [page1]: rows("e14") });
  const out = stripDivertedSubs(l, r, d, fresh(rows("e14")));
  assert.notEqual(canon(out.l), canon(out.r));
}
// a stale rust session (its fresh probe disagrees) keeps its subscription
{
  const l = cp(99, { [page0]: rows() });
  const r = cp(99, { [page1]: rows("e14") });
  const out = stripDivertedSubs(l, r, d, fresh(rows("e14", "e21")));
  assert.equal(out.stripped, 1);
  assert.ok(page1 in out.r.state.U2.subs);
  assert.notEqual(canon(out.l), canon(out.r));
  assert.notEqual(canon(stripDivertedSubs(l, r, d, {}).r), canon(out.l), "no rust probe: kept");
}
// a key both servers hold is an ordinary subscription and stays compared
{
  const l = cp(99, { [page0]: rows() });
  const r = cp(99, { [page0]: rows("e18"), [page1]: rows("e14") });
  const out = stripDivertedSubs(l, r, d, fresh(rows("e14")));
  assert.ok(page0 in out.l.state.U2.subs && page0 in out.r.state.U2.subs);
  assert.notEqual(canon(out.l), canon(out.r));
}
// only checkpoints after the page-subscribe, only its session
{
  const l = cp(94, { [page0]: rows() });
  const r = cp(94, { [page1]: rows("e14") });
  assert.equal(stripDivertedSubs(l, r, d, fresh(rows("e14"))).stripped, 0);
  const g = { i: 99, kind: "checkpoint", state: { G: { subs: { [page0]: rows() }, refreshErrors: [] }, U2: { subs: {}, refreshErrors: [] } } };
  const gr = { i: 99, kind: "checkpoint", state: { G: { subs: { [page1]: rows("e14") }, refreshErrors: [] }, U2: { subs: {}, refreshErrors: [] } } };
  assert.equal(stripDivertedSubs(g, gr, d, { G: { [page1]: rows("e14") } }).stripped, 0);
}
// refresh errors are never touched
{
  const l = cp(99, { [page0]: rows() }, [{ type: "x", status: 500 }]);
  const r = cp(99, { [page1]: rows("e14") });
  assert.notEqual(canon(stripDivertedSubs(l, r, d, fresh(rows("e14"))).l), canon(stripDivertedSubs(l, r, d, fresh(rows("e14"))).r));
}
// a side that added no subscription (null key) strips nothing on that side
{
  const l = cp(99, { [page0]: rows() });
  const r = cp(99, {});
  const out = stripDivertedSubs(l, r, [{ i: 94, session: "U2", legacyKey: page0, rustKey: null }], {});
  assert.equal(out.stripped, 1);
  assert.equal(canon(out.l), canon(out.r));
}
// not a checkpoint pair / no diverted ops: unchanged
assert.equal(stripDivertedSubs({ i: 99, kind: "query" }, { i: 99, kind: "query" }, d, {}).stripped, 0);
assert.equal(stripDivertedSubs(cp(99, {}), cp(99, {}), [], {}).stripped, 0);

console.log("diverted-subs self-test passed");
