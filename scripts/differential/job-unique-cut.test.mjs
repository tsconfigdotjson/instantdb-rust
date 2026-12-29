// Regression test for the scheduled schema-push failure of seed 106639 (run
// 52374483986, round 41): a background `unique` job over the duplicated value
// [1,2] errored with `unexpected-error` on legacy, which cut the value at its
// comma and crashed casting `[1` to jsonb, while rust named the duplicate.
// Pins exception `unique-job-cut-value` (docs/PARITY.md): which legacy jobs
// and values it covers, and that rust's job is then compared with what
// legacy's own rows say, not waved through.
import assert from "node:assert/strict";
import { canon, LEGACY_BAD_CAST_DETAIL, LEGACY_DEADLOCK_DETAIL, legacyBadCastUniqueJobs, legacyCutsUniqueValue, legacyDetailValue, uncutUniqueJob } from "./lib.mjs";

// parse-unique-detail-column! on the value of Postgres' detail
assert.equal(legacyDetailValue("[1, 2]"), "[1");
assert.equal(legacyDetailValue('{"a": 1, "b": 2}'), '{"a": 1');
assert.equal(legacyDetailValue("[1]"), "[1]");
assert.equal(legacyDetailValue('"a, b"'), '"a, b"');
assert.equal(legacyDetailValue('["a, b"]'), '["a, b"]');
assert.equal(legacyDetailValue('"say \\"a, b\\""'), '"say \\"a, b\\""');

for (const v of [[1, 2], { a: 1, b: 2 }, [[1, 2]], { k: [1, 2] }, ["a", "b"]]) assert.equal(legacyCutsUniqueValue(v), true, canon(v));
// legacy reads these whole, or they are scalars: never excused
for (const v of [null, undefined, 1, true, "dup", "a, b", "[1, 2]", [], {}, [1], ["a, b"], { a: 1 }, { nested: { a: [1] } }]) {
  assert.equal(legacyCutsUniqueValue(v), false, JSON.stringify(v));
}

// the message legacy records: throw+ (util/exception.clj:94-101) around
// default-psql-throw! (:616-623) for 22P02 (jdbc/pgerrors.clj)
assert.equal(LEGACY_BAD_CAST_DETAIL, "[instant-exception] SQL Exception: invalid-text-representation");

// round 41 as the two servers answered it
const holder = (entity_id, value = [1, 2]) => ({ entity_id, value, json_type: "array" });
const legacyJob = (over = {}) => ({
  id: "j",
  attr_name: "tags.CamelCase",
  job_type: "unique",
  job_status: "errored",
  job_stage: "update-triples",
  error: "unexpected-error",
  invalid_unique_value: null,
  invalid_triples_sample: null,
  ...over,
});
const collision = { value: [1, 2], sample: [holder("e6"), holder("e17")] };
const rustJob = (over = {}) => legacyJob({ error: "triple-not-unique-error", invalid_unique_value: [1, 2], invalid_triples_sample: collision.sample, ...over });
const picked = (over, detail) => legacyBadCastUniqueJobs([legacyJob(over)], { j: detail }).length;

assert.equal(picked({}, LEGACY_BAD_CAST_DETAIL), 1);
for (const over of [
  { job_type: "index" },
  { job_type: "check-data-type" },
  { job_stage: "update-attr-done" },
  { job_status: "completed" },
  { error: "triple-not-unique-error" },
  { error: "invalid-attr-state-error" },
]) {
  assert.equal(picked(over, LEGACY_BAD_CAST_DETAIL), 0, canon(over));
}
for (const detail of [undefined, null, "", LEGACY_DEADLOCK_DETAIL, "[instant-exception] SQL Exception: query-canceled", `x ${LEGACY_BAD_CAST_DETAIL}`]) {
  assert.equal(picked({}, detail), 0, `detail ${detail}`);
}
// one job's recorded reason says nothing about another
assert.equal(legacyBadCastUniqueJobs([legacyJob()], { other: LEGACY_BAD_CAST_DETAIL }).length, 0);

const same = (rust) => canon(uncutUniqueJob(legacyJob(), collision)) === canon(rust);
assert.equal(same(rustJob()), true, "rust names the duplicate and its holders");
// rust has to report exactly what legacy's rows hold
for (const over of [
  { error: "unexpected-error" },
  { invalid_unique_value: null },
  { invalid_unique_value: [1] },
  { invalid_unique_value: [2, 1] },
  { invalid_triples_sample: null },
  { invalid_triples_sample: [holder("e6")] },
  { invalid_triples_sample: [holder("e6"), holder("e18")] },
  { job_stage: "update-attr-start" },
  { attr_name: "tags.other" },
]) {
  assert.equal(same(rustJob(over)), false, canon(over));
}
// a copy of the crash is not parity either
assert.equal(same(legacyJob()), false);

// no duplicate, a single holder, or a value legacy doesn't cut: the job stays
// as legacy answered it and still differs from rust's
const job = legacyJob();
for (const c of [
  null,
  undefined,
  { value: [1, 2], sample: null },
  { value: [1, 2], sample: [holder("e6")] },
  { value: [1], sample: [holder("e6", [1]), holder("e17", [1])] },
  { value: "a, b", sample: [holder("e6", "a, b"), holder("e17", "a, b")] },
]) {
  assert.equal(uncutUniqueJob(job, c), job, canon(c ?? null));
}

console.log("job-unique-cut.test.mjs PASSED");
