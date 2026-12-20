// Self-test for auth-plan.mjs, fuzz-auth's plan generator. Authfuzz seed
// 105790 (scheduled run 50194974977) crashed with "token state t29 missing":
// the plan tracked users by label, two labels shared one email, and deleting
// that user through one label left the other label's tokens "active". Pins the
// model of the servers' auth state, what the tail may build on, and that a
// wrong model is reported at the action that shows it.
import assert from "node:assert/strict";
import { buildAuthPlan, makeAuthModel, missingState, planDrift } from "./auth-plan.mjs";
import { makeIdFactory } from "./lib.mjs";

const planFor = (seed, rounds = 80) =>
  buildAuthPlan({ seed, rounds, mk: makeIdFactory("a0a0a0a0-0000-4000-8000-000000000000") }).script;
const signup = (m, email, n, extra = {}) => {
  m.code(`c${n}`, email);
  return m.verify({ email, codeLabel: `c${n}`, assignUser: `M${n}`, assignToken: `t${n}`, ...extra });
};

// --- seed 105790's shape: two labels, one user
{
  const m = makeAuthModel();
  m.adminRefresh({ email: "r4", assignUser: "U3", assignToken: "t3" });
  assert.equal(signup(m, "r4", 4), true);
  m.adminRefresh({ email: "r5", assignUser: "U5", assignToken: "t5" });
  m.deleteUser({ by: "refresh_token", token: "t3" });
  assert.deepEqual(m.activeTokens(), ["t5"]);
  assert.deepEqual(m.activeUsers(), ["U5"]);
  // an upgrade with the dead token is rejected and leaves the code usable
  assert.equal(signup(m, "r29", 29, { guestToken: "t4" }), false);
  assert.ok(!m.allTokens().includes("t29"));
  assert.equal(m.verify({ email: "r29", codeLabel: "c29", assignUser: "M29", assignToken: "t29" }), true);
  assert.equal(m.verify({ email: "r29", codeLabel: "c29" }), false, "a code works once");
  // the freed email signs up a new user; the old labels stay dead
  assert.equal(signup(m, "r4", 6), true);
  assert.deepEqual(m.activeUsers(), ["U5", "M29", "M6"]);
}
// --- a sign-out by email reaches every label's tokens, and keeps the user
{
  const m = makeAuthModel();
  m.adminRefresh({ email: "r1", assignUser: "U1", assignToken: "t0" });
  signup(m, "r1", 1);
  m.signOut({ by: "email", user: "U1" });
  assert.deepEqual(m.activeTokens(), []);
  assert.deepEqual(m.activeUsers(), ["U1", "M1"]);
}
// --- guests: a fresh email upgrades in place, a taken one links + cascades
{
  const m = makeAuthModel();
  m.guest({ assignUser: "G1", assignToken: "g1" });
  signup(m, "r1", 1, { guestToken: "g1" });
  m.guest({ assignUser: "G2", assignToken: "g2" });
  signup(m, "r1", 2, { guestToken: "g2" });
  // g1 belongs to a signed-up user now: upgrading with it makes a new user
  signup(m, "r3", 3, { guestToken: "g1" });
  // the runner never saw an email for G1, so "by email" names nobody
  m.deleteUser({ by: "email", user: "G1" });
  assert.deepEqual(m.activeTokens(), ["g1", "t1", "g2", "t2", "t3"]);
  m.deleteUser({ by: "id", user: "G1" });
  assert.deepEqual(m.activeTokens(), ["t3"], "r1, its upgraded guest token and the linked guest are gone");
  assert.deepEqual(m.activeUsers(), ["M3"]);
}

// --- test users: the static code works every time, next to the sent ones,
// for its own email only, until the test user is deleted
{
  const m = makeAuthModel();
  const statically = (email, staticCode) => m.verify({ email, staticCode, assignUser: "T", assignToken: "t" });
  assert.equal(statically("r1", "942424"), false);
  m.addTestUser(" R1 ", "942424");
  assert.equal(statically("r1", "942424"), true);
  assert.equal(statically("R1 ", " 942424 "), true);
  assert.equal(statically("r1", "942425"), false);
  assert.equal(statically("r2", "942424"), false);
  assert.equal(m.verify({ email: "r1" }), false, "no code at all");
  assert.equal(signup(m, "r1", 1), true);
  assert.equal(m.verify({ email: "r1", codeLabel: "c1" }), false, "a sent code still works once");
  assert.equal(statically("r1", "942424"), true);
  m.removeTestUser("r1");
  assert.equal(statically("r1", "942424"), false);
  // a static code equal to a sent one outlives it
  m.code("c2", "r2");
  m.addTestUser("r2", "c2");
  m.expireCode("c2");
  assert.equal(m.verify({ email: "r2", codeLabel: "c2" }), true);
}

// --- every plan: what an action builds on was produced before it
{
  const seeds = [501, 502, 503, 104831, 105728, 105790, 105932];
  for (let s = 1; s <= 300; s++) seeds.push(s);
  for (const seed of seeds) {
    const state = { tokens: {}, users: {}, codes: {}, testUsers: {} };
    for (const a of planFor(seed)) {
      assert.equal(missingState(a, state), null, `seed ${seed} ${a.name}`);
      if (a.assignUser) assert.equal(a.mints, true, `seed ${seed} ${a.name} assigns ${a.assignUser}`);
      if (a.assignUser) state.users[a.assignUser] = {};
      if (a.assignToken) state.tokens[a.assignToken] = {};
      if (a.kind === "admin_code" || a.kind === "admin_send_code") state.codes[a.codeLabel] = {};
      if (a.kind === "test_user_create") state.testUsers[a.testUser] = "id";
    }
  }
}
// --- seed 105790 still deletes the shared user at PR depth, and never
// upgrades with one of its tokens afterwards
{
  const script = planFor(105790, 30);
  const at = script.findIndex((a) => a.kind === "users_delete" && a.token === "t3");
  const email = "authfuzz-105790-r4@fuzz.example";
  const owned = script.slice(0, at).filter((a) => a.email === email && a.assignToken);
  assert.deepEqual([...new Set(owned.map((a) => a.assignUser))], ["rndU3", "rndM4"]);
  const dead = new Set(owned.map((a) => a.assignToken));
  assert.ok(!planFor(105790).slice(at).some((a) => dead.has(a.guestToken)));
}
// --- the fixed prefix upgrades with dead tokens on both routes, then uses
// the same code
{
  const probes = planFor(501, 0).filter((a) => a.codeLabel === "cM5" && a.kind !== "admin_code");
  assert.deepEqual(
    probes.map((a) => [a.kind, a.guestToken, a.mints]),
    [
      ["verify_code", "tU3", false],
      ["admin_verify_code", "tU1", false],
      ["verify_code", "tG5", false],
      ["verify_code", undefined, true],
    ],
  );
}

// --- every plan ends with the signup-check probes: wrong, valid and expired
// codes for new and existing emails, with signups closed and then open. The
// test-user probes follow them
const suffixFor = (seed) => {
  const script = planFor(seed, 30);
  const start = script.findIndex((a) => a.kind === "set_rules");
  const testUsers = script.findIndex((a) => a.name === "testuser-not-created");
  return { signupCheck: script.slice(start, testUsers), testUsers: script.slice(testUsers) };
};
for (const seed of [501, 502, 105790]) {
  const tail = suffixFor(seed).signupCheck;
  assert.deepEqual(
    tail.map((a) => [a.kind === "set_rules" ? a.rules.$users.allow.create : a.name, a.mints]),
    [
      ["false", undefined],
      ["signup-check-before-code-denied", undefined],
      ["signup-check-before-code-denied-nocode", undefined],
      ["signup-check-before-code-unknown-field", undefined],
      ["closed-existing-wrong-code", undefined],
      ["closed-existing-unknown-field", undefined],
      ["closed-admin-wrong-code", undefined],
      ["closed-admin-unknown-field", undefined],
      ["closed-admin-system-field", undefined],
      ["closed-admin-existing-unknown-field", undefined],
      ["closed-valid-code", undefined],
      ["closed-expired-code", false],
      ["closed-existing-valid-code", true],
      ["data.email != null && data.email.endsWith('@fuzz.example')", undefined],
      ["open-wrong-code", undefined],
      ["open-valid-code", true],
      ["open-expired-code", false],
      ["open-expired-code-again", false],
    ],
    `seed ${seed}`,
  );
}

// --- then the test-user probes: who signs in with a static code, and when
for (const seed of [501, 502, 105790]) {
  const tail = suffixFor(seed).testUsers;
  const named = tail.filter((a) => a.name.startsWith("testuser-") || a.kind.startsWith("test_user") || a.kind === "set_rules");
  assert.deepEqual(
    named.map((a) => [a.name.startsWith("testuser-") ? a.name : a.kind, a.mints]),
    [
      ["testuser-not-created", false],
      ["test_user_create", undefined],
      ["test_user_create", undefined],
      ["test_users_list", undefined],
      ["testuser-wrong-code", false],
      ["testuser-admin-wrong-code", false],
      ["testuser-other-static-code", false],
      ["testuser-short-code", false],
      ["testuser-code-for-plain-user", false],
      ["testuser-signup", true],
      ["testuser-init", undefined],
      ["testuser-reuse", true],
      ["testuser-admin-reuse", true],
      ["testuser-sent-code", true],
      ["testuser-sent-code-again", false],
      ["testuser-expired-code", false],
      ["test_user_create", undefined],
      ["testuser-expired-equal-code", true],
      ["testuser-dead-guest-token", false],
      ["testuser-guest-upgrade", true],
      ["testuser-admin-guest-link", true],
      ["set_rules", undefined],
      ["test_user_create", undefined],
      ["testuser-closed-signup", undefined],
      ["testuser-closed-existing", true],
      ["testuser-closed-admin-unknown-field", undefined],
      ["testuser-closed-admin", true],
      ["test_user_delete", undefined],
      ["test_users_list", undefined],
      ["testuser-deleted", false],
      ["testuser-admin-deleted", false],
    ],
    `seed ${seed}`,
  );
  // legacy allows 20 verifies an hour per email, on both routes together
  const tries = {};
  for (const a of tail) {
    if (!a.kind.endsWith("verify_code")) continue;
    const email = a.email.trim().toLowerCase();
    tries[email] = (tries[email] ?? 0) + 1;
  }
  assert.ok(Math.max(...Object.values(tries)) < 20, JSON.stringify(tries));
}

// --- drift and missing state are reported, not thrown
{
  const ok = { status: 200, body: { user: { refresh_token: "<token:t1>" } } };
  const rejected = { status: 400, body: { type: "record-not-found" } };
  const script = [{ name: "a", mints: true }, { name: "b", mints: false }, { name: "c" }];
  assert.deepEqual(planDrift(script, [ok, rejected, rejected]), []);
  assert.deepEqual(planDrift(script, [rejected, ok, rejected]).map((d) => d.name), ["a", "b"]);
  assert.deepEqual(planDrift(script, [{ kind: "unsent", missing: "token t0" }, rejected, ok]).map((d) => d.name), ["a"]);

  const state = { tokens: {}, users: {}, codes: {}, testUsers: {} };
  assert.equal(missingState({ kind: "verify_code", guestToken: "t29" }, state), "token t29");
  assert.equal(missingState({ kind: "test_user_delete", testUser: "TN" }, state), "test user TN");
  assert.equal(missingState({ kind: "admin_refresh", idLabel: "G1" }, state), "user G1");
  assert.equal(missingState({ kind: "expire_code", codeLabel: "e1" }, state), "code e1");
  assert.equal(missingState({ kind: "admin_code", codeLabel: "e1" }, state), null);
}
console.log("auth-plan self-test passed");
