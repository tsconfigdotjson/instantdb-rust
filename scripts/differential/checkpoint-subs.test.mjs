// Self-test for lib.mjs excuseCheckpointSubs, fuzz-perms' per-subscription
// judging of a checkpoint whose subscriptions legacy served stale in
// different ways. Fuzz-perms seed 108494 op 219 (scheduled run 48203802306,
// view rule `size(data.ref('owner.id')) > 0`): legacy's G and U2 `{pz: {}}`
// subscriptions omitted entity 16 that rust (and rust's fresh probe) had,
// while legacy's U2 limit-2 page held entity 20 where rust held 15, and a
// fresh legacy session already agreed with rust on that page. Each
// subscription has an excuse, the checkpoint had no single one. Pins that
// such a checkpoint passes and what must keep failing.
import assert from "node:assert/strict";
import { canon, excuseCheckpointSubs } from "./lib.mjs";

const SESSIONS = ["G", "U1", "U2", "ADM"];
const all = canon({ pz: {} });
const page = canon({ pz: { $: { limit: 2, order: { tnum: "desc" } } } });
const rows = (...ids) => ({ triples: ids.map((e) => [e, "a1", e, "<ts>"]), "page-info": null, aggregate: null });
const state = (subs, errs = {}) =>
  Object.fromEntries(SESSIONS.map((s) => [s, { subs: subs[s] ?? {}, refreshErrors: errs[s] ?? [] }]));
const cp = (subs, errs) => ({ i: 219, kind: "checkpoint", state: state(subs, errs) });
const subset = (lv, rv) => {
  const keys = new Set(rv.triples.map((t) => canon(t.slice(0, 3))));
  return lv.triples.every((t) => keys.has(canon(t.slice(0, 3))));
};
// the fresh probes of both servers at op 219, session -> key -> answer
const excuses = (legacyFresh, rustFresh) => ({
  "fresh legacy agreed": (s, k, lv, rv) => canon(legacyFresh[s]?.[k]) === canon(rv) && canon(rustFresh[s]?.[k]) === canon(rv),
  "legacy omitted rows": (s, k, lv, rv) => canon(rustFresh[s]?.[k]) === canon(rv) && subset(lv, rv),
});

const legacy = cp({ G: { [all]: rows("e15", "e18") }, U2: { [all]: rows("e15", "e18"), [page]: rows("e18", "e20") } });
const rust = cp({ G: { [all]: rows("e15", "e16", "e18") }, U2: { [all]: rows("e15", "e16", "e18"), [page]: rows("e18", "e15") } });
const rustFresh = { G: { [all]: rows("e15", "e16", "e18") }, U2: { [all]: rows("e15", "e16", "e18"), [page]: rows("e18", "e15") } };
const legacyFresh = { G: { [all]: rows("e15", "e18") }, U2: { [all]: rows("e15", "e18"), [page]: rows("e18", "e15") } };

// --- seed 108494 op 219: every differing subscription has its own excuse
{
  const out = excuseCheckpointSubs(legacy, rust, SESSIONS, excuses(legacyFresh, rustFresh));
  assert.deepEqual(
    out?.map((x) => `${x.session} ${x.kind}`),
    ["G legacy omitted rows", "U2 legacy omitted rows", "U2 fresh legacy agreed"],
  );
}
// legacy's page holds a row neither rust nor legacy's fresh probe has, and
// no other excuse applies -> fails
{
  const lf = { ...legacyFresh, U2: { ...legacyFresh.U2, [page]: rows("e18", "e20") } };
  assert.equal(excuseCheckpointSubs(legacy, rust, SESSIONS, excuses(lf, rustFresh)), null);
}
// a stale rust session (its own fresh probe disagrees) is never excused
{
  const rf = { ...rustFresh, G: { [all]: rows("e15", "e18") } };
  assert.equal(excuseCheckpointSubs(legacy, rust, SESSIONS, excuses(legacyFresh, rf)), null);
}
// legacy holding a row rust lacks is not an omission
{
  const l = cp({ G: { [all]: rows("e15", "e16", "e18", "e21") } });
  const r = cp({ G: { [all]: rows("e15", "e16", "e18") } });
  assert.equal(excuseCheckpointSubs(l, r, SESSIONS, excuses({}, { G: { [all]: rows("e15", "e16", "e18") } })), null);
}
// different refresh errors fail even when every subscription is excused
{
  const l = cp({ G: { [all]: rows("e15", "e18") } }, { U1: [{ type: "permission-denied", status: 400 }] });
  const r = cp({ G: { [all]: rows("e15", "e16", "e18") } });
  assert.equal(excuseCheckpointSubs(l, r, SESSIONS, excuses({}, { G: { [all]: rows("e15", "e16", "e18") } })), null);
}
// a subscription only one server holds fails
{
  const l = cp({ G: { [all]: rows("e15") } });
  const r = cp({ G: { [all]: rows("e15"), [page]: rows("e15") } });
  assert.equal(excuseCheckpointSubs(l, r, SESSIONS, excuses({ G: { [page]: rows("e15") } }, { G: { [page]: rows("e15") } })), null);
}
// identical checkpoints have nothing to excuse
assert.equal(excuseCheckpointSubs(rust, rust, SESSIONS, excuses({}, {})), null);
// only checkpoints of the same op are judged
assert.equal(excuseCheckpointSubs(legacy, { ...rust, i: 220 }, SESSIONS, excuses(legacyFresh, rustFresh)), null);

console.log("checkpoint-subs: a checkpoint passes only when each differing subscription has its own stale-legacy excuse");
