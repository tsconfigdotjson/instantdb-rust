// Regression test for the nightly fuzz-perms seed 9 failure (run 45620798435,
// op 73): legacy sent session U1 a typeless 500 refresh error because another
// session's shared datalog computation was cancelled (lib.mjs
// legacyCancelledRefresh). Pins what the rule excuses and, above all, what it
// must keep failing: any rust refresh error, a rust session that missed a
// refresh, other legacy errors, and subscription differences legacy's own
// fresh probe does not explain.
import assert from "node:assert/strict";
import { isLegacyCancelledRefreshError, isLegacyPreloadRaceRefreshError, legacyCancelledRefresh } from "./lib.mjs";

const SESSIONS = ["G", "U1", "U2", "ADM"];
const YIKES = "Yikes, something broke on our end! Sorry about that.";
const messages = new WeakMap();
const err = (type, status, message) => {
  const e = { type, status };
  messages.set(e, message);
  return e;
};
const messageOf = (e) => messages.get(e);

const KEY = '{"pz":{}}';
const OLD = { triples: [["e1", "p1", "a"]] };
const NEW = { triples: [["e1", "p1", "b"]] };
// one checkpoint: every session holds KEY; `over` patches one session
const checkpoint = (over = {}) => ({
  i: 73,
  kind: "checkpoint",
  state: Object.fromEntries(SESSIONS.map((s) => [s, { subs: { [KEY]: NEW }, refreshErrors: [], ...(over[s] ?? {}) }])),
});
const probes = (over = {}) => Object.fromEntries(SESSIONS.map((s) => [s, { [KEY]: over[s] ?? NEW }]));
const check = (l, r, lf = probes(), rf = probes()) => legacyCancelledRefresh(l, r, lf, rf, messageOf, SESSIONS);

// the seed 9 shape: legacy U1 got the typeless 500 and its subscription
// stayed behind; legacy's fresh probe and rust both have the new result
const seed9 = checkpoint({ U1: { subs: { [KEY]: OLD }, refreshErrors: [err(null, 500, YIKES)] } });
assert.equal(check(seed9, checkpoint()), true, "seed 9 shape is excused");
// the refresh failed but the session's result had not changed yet
assert.equal(check(checkpoint({ U1: { refreshErrors: [err(null, 500, YIKES)] } }), checkpoint()), true);
// the typed flavours of the same cancellation
for (const [type, msg] of [["sql-exception", "SQL Exception: connection-failure"], ["timeout", "The query took too long to complete."]]) {
  assert.equal(check(checkpoint({ U2: { refreshErrors: [err(type, 500, msg)] } }), checkpoint()), true, type);
}
// a matching error pair that both servers sent stays a match next to it
assert.equal(
  check(
    checkpoint({ U1: { refreshErrors: [err("permission-denied", 400, "x"), err(null, 500, YIKES)] } }),
    checkpoint({ U1: { refreshErrors: [err("permission-denied", 400, "x")] } }),
  ),
  true,
);
console.log("cancelled-refresh: seed 9 shape excused");

// rust's own refresh errors are never excused: a rust typeless 500, timeout
// or handler timeout (a deadlocked refresh) still fails
for (const re of [err(null, 500, YIKES), err("timeout", 500, "The query took too long to complete."), err("operation-timed-out", 500, "Operation timed out: handle-receive")]) {
  assert.equal(check(checkpoint(), checkpoint({ U1: { refreshErrors: [re] } })), false, `rust ${re.type}`);
  assert.equal(check(seed9, checkpoint({ U1: { refreshErrors: [re] } })), false, `rust ${re.type} beside legacy's`);
}
// other legacy errors are not this bug
for (const le of [
  err(null, 500, "Something else broke"),
  err(null, 503, YIKES),
  err("operation-timed-out", 500, "Operation timed out: handle-receive"),
  err("sql-exception", 500, "SQL Exception: unique-violation"),
  err("permission-denied", 400, "Permission denied"),
  err(null, 500, undefined),
]) {
  assert.equal(check(checkpoint({ U1: { refreshErrors: [le] } }), checkpoint()), false, `legacy ${le.type} ${le.status} ${messageOf(le)}`);
}
assert.equal(isLegacyCancelledRefreshError({ type: null, status: 500 }, YIKES), true);
assert.equal(isLegacyCancelledRefreshError({ type: undefined, status: 500 }, YIKES), true);
// rust's session missed the refresh legacy failed: rust's fresh probe moved on
assert.equal(check(seed9, checkpoint({ U1: { subs: { [KEY]: OLD } } }), probes(), probes({ U1: NEW })), false, "stale rust session");
assert.equal(check(seed9, checkpoint(), probes(), probes({ U1: OLD })), false, "rust probe disagrees with rust session");
// legacy's stale subscription is not explained by its own fresh probe
assert.equal(check(seed9, checkpoint(), probes({ U1: OLD })), false, "legacy probe disagrees with rust");
// a difference on another session must still be legacy staleness
assert.equal(check(checkpoint({ U1: { refreshErrors: [err(null, 500, YIKES)] }, U2: { subs: { [KEY]: OLD } } }), checkpoint(), probes({ U2: OLD })), false);
// different subscription sets
assert.equal(check(checkpoint({ U1: { subs: {}, refreshErrors: [err(null, 500, YIKES)] } }), checkpoint()), false, "missing sub");
// nothing to excuse: not this rule's shape
assert.equal(check(checkpoint(), checkpoint()), false);
// only checkpoints
assert.equal(check({ ...seed9, kind: "query" }, { ...checkpoint(), kind: "query" }), false);
console.log("cancelled-refresh: rust errors, stale rust sessions and other differences still fail");

// ---------------------------------------------------------------------------
// the same consequence from legacy's non-snapshot `fields` preload (nightly
// storagefuzz seed 104830 periodic-50, run 47770264863): a $files view rule
// evaluated on an entity deleted between the query and the preload
const MSG =
  "Could not evaluate permission rule for `$files.view`. You may have a typo. Debug this in the sandbox and then update your permission rules.";
const preloadErr = (over = {}) => ({
  status: 400,
  type: "permission-evaluation-failed",
  message: MSG,
  hint: { rule: ["$files", "view"], error: { type: "OVERLOAD_NOT_FOUND", message: MSG, hint: "You may have a typo" } },
  ...over,
});
const FILES_FIELDS = JSON.stringify({ $files: { $: { fields: ["path", "size", "content-type"], where: { path: { $like: "u/%" } } } } });
const FILES_ALL = JSON.stringify({ $files: { $: { order: { path: "desc" } } } });
const LINKED_FIELDS = JSON.stringify({ sf: { file: { $: { fields: ["path"] } } } });
const S3 = ["ADMIN", "GUEST", "USER"];
const OLD_F = { triples: [["f1", "path", "u/a.txt"]] };
const NEW_F = { triples: [["f1", "path", "u/a.txt"], ["f2", "path", "u/b.txt"]] };
const storageCheckpoint = (over = {}) => ({
  i: 123,
  kind: "checkpoint",
  state: Object.fromEntries(S3.map((s) => [s, { subs: { [FILES_FIELDS]: NEW_F }, refreshErrors: [], ...(over[s] ?? {}) }])),
});
const storageProbes = (over = {}) => Object.fromEntries(S3.map((s) => [s, { [FILES_FIELDS]: over[s] ?? NEW_F }]));
const preloadCheck = (l, r, lf = storageProbes(), rf = storageProbes()) =>
  legacyCancelledRefresh(l, r, lf, rf, (e) => e.message, S3, (e, _m, ls) => isLegacyPreloadRaceRefreshError(e, ls));

// the seed 104830 shape, with and without the session already behind
const raced = storageCheckpoint({ USER: { subs: { [FILES_FIELDS]: OLD_F }, refreshErrors: [preloadErr()] } });
assert.equal(preloadCheck(raced, storageCheckpoint()), true, "seed 104830 shape is excused");
assert.equal(preloadCheck(storageCheckpoint({ USER: { refreshErrors: [preloadErr()] } }), storageCheckpoint()), true);
console.log("cancelled-refresh: fields-preload race shape excused");
// a nested link form is keyed by the link label (`file`), not the etype, and
// the predicate has no attrs to resolve it: it is not recognised (kept strict)
assert.equal(isLegacyPreloadRaceRefreshError(preloadErr(), { subs: { [LINKED_FIELDS]: NEW_F } }), false, "nested link fields form");

// without a `fields` projection on that etype legacy checks the rows its
// query read (no separate preload), so the error is not this race
assert.equal(isLegacyPreloadRaceRefreshError(preloadErr(), { subs: { [FILES_ALL]: NEW_F } }), false, "no fields form");
// storagefuzz seed 105327: the `fields` query the refresh failed on was
// unsubscribed before the checkpoint; the error carries the queries held
// when it arrived (non-enumerable `heldKeys`), and only a `fields` one counts
const stamped = (keys) => {
  const e = preloadErr();
  Object.defineProperty(e, "heldKeys", { value: keys, enumerable: false });
  return e;
};
assert.equal(isLegacyPreloadRaceRefreshError(stamped([FILES_FIELDS]), { subs: { [FILES_ALL]: NEW_F } }), true, "fields query held when the error arrived");
assert.equal(isLegacyPreloadRaceRefreshError(stamped([FILES_ALL]), { subs: { [FILES_ALL]: NEW_F } }), false, "no fields query held then either");
const allProbes = () => ({ ...storageProbes(), USER: { [FILES_ALL]: NEW_F } });
assert.equal(
  preloadCheck(
    storageCheckpoint({ USER: { subs: { [FILES_ALL]: NEW_F }, refreshErrors: [stamped([FILES_FIELDS, FILES_ALL])] } }),
    storageCheckpoint({ USER: { subs: { [FILES_ALL]: NEW_F } } }),
    allProbes(),
    allProbes(),
  ),
  true,
  "seed 105327 shape is excused",
);
assert.equal(
  isLegacyPreloadRaceRefreshError(preloadErr({ hint: { rule: ["sf", "view"], error: { type: "OVERLOAD_NOT_FOUND" } } }), {
    subs: { [FILES_FIELDS]: NEW_F },
  }),
  false,
  "fields form on another etype",
);
// other rule kinds, CEL errors, types and statuses
for (const e of [
  preloadErr({ hint: { rule: ["$files", "delete"], error: { type: "OVERLOAD_NOT_FOUND" } } }),
  preloadErr({ hint: { rule: ["$files", "view"], error: { type: "NO_SUCH_FIELD" } } }),
  preloadErr({ hint: { rule: ["$files", "view"] } }),
  preloadErr({ type: "permission-denied" }),
  preloadErr({ status: 500 }),
]) {
  assert.equal(isLegacyPreloadRaceRefreshError(e, { subs: { [FILES_FIELDS]: NEW_F } }), false, `${e.type} ${e.status} ${JSON.stringify(e.hint)}`);
}
// this predicate does not excuse the cancelled-computation shapes
assert.equal(preloadCheck(storageCheckpoint({ USER: { refreshErrors: [err(null, 500, YIKES)] } }), storageCheckpoint()), false);
// rust failing the rule too is a real failure
assert.equal(preloadCheck(raced, storageCheckpoint({ USER: { refreshErrors: [preloadErr()] } })), false, "rust error kept");
// legacy's own fresh probe disagrees with rust (the rule fails on current data)
assert.equal(preloadCheck(raced, storageCheckpoint(), storageProbes({ USER: OLD_F })), false, "legacy probe disagrees");
// rust's session missed the refresh legacy failed
assert.equal(preloadCheck(raced, storageCheckpoint({ USER: { subs: { [FILES_FIELDS]: OLD_F } } }), storageProbes(), storageProbes({ USER: NEW_F })), false, "stale rust session");
console.log("cancelled-refresh: fields-preload race keeps rust errors, stale rust sessions and other shapes failing");
