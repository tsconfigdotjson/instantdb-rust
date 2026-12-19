// Regression test for fuzz-schema seed 42 (PR run 50454767507): the refresh
// for the schema transact reached rust's sessions before the seed-link-target
// transact typed its attrs and legacy's after it, and the timing rule knew
// only the first of the six attrs that transact types. Pins what
// inferredTypeRaceView masks and what it leaves to fail.
import assert from "node:assert/strict";
import { canon, inferredTypeRaceView } from "./lib.mjs";

const SEEDED = ["schowner.id", "schowner.name", "schtag.id", "schtag.label", "schprofile.id", "schprofile.handle"];
const SESSIONS = ["ADMIN", "USER"];
const clone = (v) => JSON.parse(JSON.stringify(v));
const attrs = (types) => Object.fromEntries([...SEEDED, "sch.score"].map((k) => [k, { "unique?": false, "inferred-types": types }]));
const state = (types) => Object.fromEntries(SESSIONS.map((s) => [s, { attrs: attrs(types), subs: {} }]));
const view = (types) => {
  const v = { i: 5, kind: "checkpoint", label: "setup", state: state(types) };
  // typed one transact later, so equal on both sides here
  for (const s of SESSIONS) v.state[s].attrs["sch.score"]["inferred-types"] = null;
  return v;
};
const OP = { kind: "checkpoint" };
const fresh = () => ({ legacy: { 5: state(["string"]) }, rust: { 5: state(["string"]) } });
const excused = (l, r, f = fresh(), op = OP) => {
  const race = inferredTypeRaceView(op, l, r, f, SESSIONS);
  return race !== null && canon(race.left) === canon(race.right);
};

// the seed 42 shape, and the same race the other way round
assert.equal(excused(view(["string"]), view(null)), true);
assert.equal(excused(view(null), view(["string"])), true);
assert.deepEqual(
  inferredTypeRaceView(OP, view(["string"]), view(null), fresh(), SESSIONS).masked.sort(),
  SESSIONS.flatMap((s) => SEEDED.map((k) => `${s}:${k}`)).sort(),
);

// a server that never recorded the type still fails, for each attr
for (const key of SEEDED) {
  for (const n of ["legacy", "rust"]) {
    const f = fresh();
    f[n][5].USER.attrs[key]["inferred-types"] = null;
    assert.equal(excused(view(["string"]), view(null), f), false, `${n} did not record ${key}`);
  }
}
// so does a type the servers did not record
assert.equal(excused(view(["number"]), view(null)), false);
// two different lists are no null-or-typed race
assert.equal(excused(view(["string"]), view(["string", "number"])), false);
// any other attr, or any other field of a masked attr, is still compared
{
  const l = view(["string"]);
  l.state.ADMIN.attrs["sch.score"]["inferred-types"] = ["string"];
  assert.equal(excused(l, view(null)), false);
  const r = view(null);
  r.state.ADMIN.attrs["schowner.name"]["unique?"] = true;
  assert.equal(excused(view(["string"]), r), false);
}
// only checkpoints have fresh probes to check against
assert.equal(excused({ ...view(["string"]), kind: "query" }, { ...view(null), kind: "query" }, fresh(), { kind: "query" }), false);
// nothing to mask
assert.equal(inferredTypeRaceView(OP, view(null), clone(view(null)), fresh(), SESSIONS), null);

console.log("inferred-type refresh race self-test passed");
