// Regression test for the scheduled schema-push failure of seed 106031 (run
// 50916468102, round 97): a push dropped posts.title's type, index and
// uniqueness at once, and Postgres aborted legacy's remove-index batch as a
// deadlock victim, which legacy reports as `unexpected-error`. Pins which
// legacy failures the harness has legacy run again (lib.mjs
// legacyDeadlockVictims), and that the second run is then compared as it came
// out (rerunInPlaceOf), so nothing but a proven deadlock is excused.
import assert from "node:assert/strict";
import { canon, LEGACY_DEADLOCK_DETAIL, legacyDeadlockVictims, rerunInPlaceOf } from "./lib.mjs";

const job = (id, job_type, over = {}) => ({
  id,
  app_id: "app",
  group_id: "group",
  attr_id: "title",
  attr_name: "posts.title",
  job_type,
  job_status: "completed",
  job_stage: "update-attr-done",
  error: null,
  checked_data_type: null,
  done_at: "2026-12-21T22:53:36Z",
  ...over,
});
const lost = (id, job_type, over = {}) => job(id, job_type, { job_status: "errored", job_stage: "update-triples", error: "unexpected-error", done_at: null, ...over });
const ids = (jobs) => jobs.map((j) => j.id);

// round 97 as legacy answered it
const required = job("j-req", "required", { job_status: "errored", job_stage: "validate", error: "missing-required-error", done_at: null });
const group = [job("j-type", "remove-data-type"), job("j-uniq", "remove-unique"), required, lost("j-index", "remove-index")];
assert.deepEqual(ids(legacyDeadlockVictims(group, { "j-index": LEGACY_DEADLOCK_DETAIL })), ["j-index"]);

// the message legacy records: throw+ (util/exception.clj:94-101) around
// default-psql-throw! (:616-623) for 40P01 (jdbc/pgerrors.clj)
assert.equal(LEGACY_DEADLOCK_DETAIL, "[instant-exception] SQL Exception: deadlock-detected");

// no recorded reason, or any other one, proves nothing
for (const detail of [
  undefined,
  null,
  "",
  "[instant-exception] SQL Exception: query-canceled",
  "[instant-exception] SQL Exception: serialization-failure",
  "Connection is closed",
  `value was "${LEGACY_DEADLOCK_DETAIL}"`,
]) {
  assert.deepEqual(legacyDeadlockVictims(group, { "j-index": detail }), [], `detail ${detail}`);
}
// a deadlock recorded for one job says nothing about another
assert.deepEqual(legacyDeadlockVictims(group, { "j-type": LEGACY_DEADLOCK_DETAIL }), []);

// only an unexpected-error of a rewriting batch qualifies
const all = (jobs) => Object.fromEntries(jobs.map((j) => [j.id, LEGACY_DEADLOCK_DETAIL]));
for (const j of [
  lost("a", "remove-index", { error: "invalid-attr-state-error" }),
  lost("b", "remove-index", { job_stage: "update-attr-done" }),
  lost("c", "remove-index", { job_status: "processing" }),
  // these catch the exception themselves and undo the flag
  lost("d", "index"),
  lost("e", "unique"),
  lost("f", "required"),
  required,
]) {
  assert.deepEqual(legacyDeadlockVictims([j], all([j])), [], canon(j));
}
for (const type of ["check-data-type", "remove-data-type", "remove-index", "remove-unique"]) {
  const j = lost("g", type);
  assert.deepEqual(ids(legacyDeadlockVictims([j], all([j]))), ["g"], type);
}

// a second run that completes compares equal to rust's job...
const victim = lost("j-index", "remove-index");
const again = (over = {}) => job("j-second", "remove-index", { group_id: null, ...over });
assert.equal(canon(rerunInPlaceOf(victim, again())), canon(job("j-index", "remove-index")));
// ...one that fails still differs from it, with its own error
const failed = rerunInPlaceOf(victim, again({ job_status: "errored", error: "invalid-attr-state-error" }));
assert.notEqual(canon(failed), canon(job("j-index", "remove-index")));
assert.equal(failed.error, "invalid-attr-state-error");
// another job's outcome can't stand in for the victim's
for (const over of [{ attr_id: "body" }, { attr_name: "posts.body" }, { job_type: "remove-unique" }, { checked_data_type: "string" }, { app_id: "other" }]) {
  assert.throws(() => rerunInPlaceOf(victim, again(over)), /is another job/, canon(over));
}
assert.throws(() => rerunInPlaceOf(victim, undefined), /is another job/);

console.log("job-deadlock.test.mjs PASSED");
