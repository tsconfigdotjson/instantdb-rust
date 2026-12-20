// Seeded auth-flow fuzz layer of the differential harness.
//
// Random sequences over the auth surface a shipped client uses
// (@instantdb/core / react / admin), run live against both servers:
//   - guest sign-in over /runtime/auth/sign_in_guest and /admin/sign_in_guest;
//   - magic-code send over /runtime/auth/send_magic_code, codes read through
//     /admin/magic_code, and verify over /runtime/auth/verify_magic_code and
//     /admin/verify_magic_code, including wrong, reused and expired-shaped
//     codes and guest -> signed-in upgrades;
//   - /runtime/auth/verify_refresh_token and both sign-out routes
//     (/runtime/signout, /admin/sign_out by email / id / refresh_token);
//   - /admin/refresh_tokens creation by email / id / both, and
//     /admin/users GET+DELETE by email / id / refresh_token, including missing,
//     malformed and unknown parameters;
//   - the signup check against the code lookup (wrong, valid and expired
//     codes for new and existing emails while the create rule denies, then
//     allows): which error wins, and that a refused verify keeps the code;
//   - dashboard test users, created, listed and deleted over
//     /dash/apps/:id/test_users: the static code on both verify routes (again
//     and again, as a guest, with signups closed, after the delete), next to
//     wrong, sent and expired codes for the same email;
//   - extra-fields signups against generated $users attrs and generated
//     $users.allow.create / $users.allow.view rules;
//   - socket init with every resulting token, comparing the auth identity in
//     init-ok and the $users query result under the generated view rule.
//
// The fixed prefix guarantees every surface and the security-relevant
// sequences run for every seed: a signed-out token, a deleted user's token,
// a reused code, an expired code and malformed parameters. The random tail
// explores mixtures of the same actions. A create rule that allows anonymous
// guests and @fuzz.example emails (with a seed-chosen extra condition) keeps
// the generated signup path exercising real tokens, while @denied.example
// signups exercise the denial path unless the seed chose the open rule.
//
// Compared: HTTP status, type / message / hint / key set and the whole
// normalized response body; socket init-ok auth identity / admin flag; and the
// folded $users query result. Only server-chosen ids, tokens, codes and
// timestamps are normalized; fixed ids stay raw. Codes are read through the
// admin route (one per server), so their random values never need to match.
//
// Usage: node fuzz-auth.mjs <app-id-legacy> <app-id-rust> <admin-token> [seed] [rounds]
// Env: LEGACY_URL, RUST_URL, LEGACY_DATABASE_URL, RUST_DATABASE_URL

import { createHash } from "node:crypto";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { buildAuthPlan, missingState, planDrift } from "./auth-plan.mjs";
import {
  canon,
  connect,
  describeAllowVerdict,
  DIVERGENCE_PREFIXES,
  firstDifference,
  isFixedId,
  loadAllowlist,
  makeIdFactory,
  psql,
  uuid,
} from "./lib.mjs";

const here = path.dirname(fileURLToPath(import.meta.url));

const appIdLegacy = process.argv[2];
const appIdRust = process.argv[3];
const adminToken = process.argv[4];
const seed = Number(process.argv[5] ?? 501);
const rounds = Number(process.argv[6] ?? 40);
if (!appIdLegacy || !appIdRust || !adminToken)
  throw new Error("usage: node fuzz-auth.mjs <app-id-legacy> <app-id-rust> <admin-token> [seed] [rounds]");

const SERVERS = {
  legacy: {
    url: process.env.LEGACY_URL || "http://localhost:8891",
    db: process.env.LEGACY_DATABASE_URL || "postgres://instant:instant@localhost:8890/instant",
    appId: appIdLegacy,
  },
  rust: {
    url: process.env.RUST_URL || "http://localhost:8888",
    db: process.env.RUST_DATABASE_URL || "postgres://instant:instant@localhost:5432/instant",
    appId: appIdRust,
  },
};

// legacy loads rules off the WAL feed (the other seeded layers use the same)
const RULES_SETTLE_MS = 1500;
const UUID_RE = /[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/gi;
const ISO_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}/;
const VOLATILE_KEYS = new Set([
  "trace-id",
  "duration-ms",
  "session-id",
  "client-event-id",
  "instaql-query-hash",
  "isn",
  "processed-isn",
  "tx-id",
  "processed-tx-id",
]);

// ---------------------------------------------------------------------------
// comparison helpers

function isFixed(id) {
  return typeof id === "string" && isFixedId(id);
}

function normalizer(state) {
  return (value, key = null) => {
    const ids = new Map();
    const tokenIds = new Map();
    const codeIds = new Map();
    for (const [label, u] of Object.entries(state.users)) {
      if (u.id) ids.set(String(u.id).toLowerCase(), `<user:${label}>`);
    }
    for (const [label, t] of Object.entries(state.tokens)) {
      if (t.token) tokenIds.set(String(t.token).toLowerCase(), `<token:${label}>`);
    }
    for (const [label, c] of Object.entries(state.codes)) {
      if (c.code) codeIds.set(String(c.code), `<code:${label}>`);
    }
    const norm = (value, key = null) => {
      if (typeof value === "string") {
        const lower = value.toLowerCase();
        if (ids.has(lower)) return ids.get(lower);
        if (tokenIds.has(lower)) return tokenIds.get(lower);
        if (codeIds.has(value)) return codeIds.get(value);
        if (key === "code" && /^\d{6}$/.test(value)) return "<code>";
        if (VOLATILE_KEYS.has(key)) return "<volatile>";
        if (key === "created_at" || key === "createdAt" || ISO_RE.test(value)) return "<ts>";
        return value.replace(UUID_RE, (m) => (isFixed(m) ? m : "<uuid>"));
      }
      if (typeof value === "number") {
        if (key === "created_at" || key === "createdAt") return "<ts>";
        return value > 1e12 ? "<ts>" : value;
      }
      if (Array.isArray(value)) return value.map((v) => norm(v));
      if (value !== null && typeof value === "object") {
        const out = {};
        for (const [k, v] of Object.entries(value)) out[k] = norm(v, k);
        return out;
      }
      return value;
    };
    return norm(value, key);
  };
}

function projectSocketResult(result, norm) {
  const triples = [];
  const walk = (nodes) => {
    for (const node of nodes ?? []) {
      for (const rows of node?.data?.["datalog-result"]?.["join-rows"] ?? []) {
        for (const t of rows) triples.push(norm(t));
      }
      walk(node?.["child-nodes"]);
    }
  };
  walk(result);
  const sorted = triples.map((t) => norm(t));
  sorted.sort((x, y) => (canon(x) < canon(y) ? -1 : 1));
  const deduped = [...new Map(sorted.map((t) => [canon(t), t])).values()];
  return {
    triples: deduped,
    "page-info": norm(result?.[0]?.data?.["page-info"] ?? null),
    aggregate: norm(result?.[0]?.data?.aggregate ?? null),
  };
}

function httpOutcome(res, norm) {
  const body = res.body;
  const object = body && typeof body === "object" && !Array.isArray(body) ? body : null;
  return {
    kind: "http",
    status: res.status,
    type: object?.type ?? null,
    message: object?.message ?? object?.error ?? null,
    hint: norm(object?.hint ?? null),
    keys: object ? Object.keys(object).sort() : ["<non-json>"],
    body: object ? norm(object) : { "<non-json>": String(res.text ?? "").slice(0, 300) },
  };
}

// ---------------------------------------------------------------------------
// one run of the plan against one server

async function httpJson(url, method, pathName, { body, headers = {} } = {}) {
  const h = { ...headers };
  if (body !== undefined) h["content-type"] = "application/json";
  const res = await fetch(url + pathName, {
    method,
    headers: h,
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  const text = await res.text();
  let parsed = null;
  try {
    parsed = JSON.parse(text);
  } catch {
    parsed = null;
  }
  return { status: res.status, body: parsed, text };
}

async function setupSchema(url, appId, schema) {
  const c = connect(url, appId, "authfuzz:setup");
  await c.open;
  c.send({ "client-event-id": uuid(), op: "init", "app-id": appId, "__admin-token": adminToken, versions: { "@instantdb/core": "v0.21.0" } });
  const ok = await c.waitFor((m) => m.op === "init-ok" || m.op === "error");
  if (ok.op !== "init-ok") throw new Error(`schema setup init failed: ${JSON.stringify(ok).slice(0, 400)}`);
  c.takeNewFrames();
  const ceid = c.send({ "client-event-id": uuid(), op: "transact", "tx-steps": schema });
  const reply = await c.waitFor((m) => m["client-event-id"] === ceid && (m.op === "transact-ok" || m.op === "error"));
  c.close();
  if (reply.op !== "transact-ok") throw new Error(`schema setup failed: ${JSON.stringify(reply).slice(0, 400)}`);
}

async function installRules(db, appId, rules) {
  psql(db, `UPDATE rules SET code = $rules$${JSON.stringify(rules)}$rules$::jsonb WHERE app_id = '${appId}'; INSERT INTO rules (app_id, code) SELECT '${appId}', $rules$${JSON.stringify(rules)}$rules$::jsonb WHERE NOT EXISTS (SELECT 1 FROM rules WHERE app_id = '${appId}')`);
  await new Promise((r) => setTimeout(r, RULES_SETTLE_MS));
}

async function runOn(serverName, plan) {
  const { url, db, appId } = SERVERS[serverName];
  await setupSchema(url, appId, plan.schema);
  await installRules(db, appId, plan.rules);
  // a dashboard login of the app's creator, for the test-user routes
  const dashToken = uuid();
  psql(db, `INSERT INTO instant_user_refresh_tokens (id, user_id) SELECT '${dashToken}', creator_id FROM apps WHERE id = '${appId}'`);

  const state = { users: {}, tokens: {}, codes: {}, testUsers: {} };
  const adminHeaders = { "app-id": appId, authorization: `Bearer ${adminToken}` };
  const testUsersApi = (method, body) =>
    httpJson(url, method, `/dash/apps/${appId}/test_users`, { body, headers: { authorization: `Bearer ${dashToken}` } });
  const norm = normalizer(state);
  const outcomes = [];

  const tokenOf = (action) => {
    if (action.literalToken !== undefined) return action.literalToken;
    if (!action.tokenLabel) return undefined;
    return state.tokens[action.tokenLabel].token;
  };
  const rememberToken = (label, user, token) => {
    if (label) state.tokens[label] = { token, user };
  };
  const rememberUser = (label, user) => {
    if (label) state.users[label] = { id: user?.id ?? state.users[label]?.id ?? null, email: user?.email ?? state.users[label]?.email ?? null };
  };
  const rememberCode = (label, code) => {
    if (label) state.codes[label] = { code, email: state.codes[label]?.email };
  };
  const markUserTokens = (label) => {
    for (const t of Object.values(state.tokens)) if (t.user === label) t.active = false;
  };
  // Every guest linked to a primary user, as /admin/query sees it, taken just
  // before each users_delete. Not compared as an outcome; the comparison uses
  // it (deletedFoldsLinkedGuests) to tell legacy's folded `deleted` body
  // apart from any other difference, and requires both servers' lists equal.
  const linkedGuests = {};
  const guestsByPrimary = async () => {
    const res = await httpJson(url, "POST", "/admin/query", {
      body: { query: { $users: { linkedPrimaryUser: {} } } },
      headers: adminHeaders,
    });
    if (res.status !== 200 || !Array.isArray(res.body?.$users)) {
      return { error: { status: res.status, body: norm(res.body ?? null) } };
    }
    const out = [];
    for (const u of res.body.$users) {
      const link = u.linkedPrimaryUser;
      const primary = Array.isArray(link) ? link[0] : link;
      if (!primary?.id) continue;
      const { linkedPrimaryUser: _link, ...fields } = u;
      out.push({ primary: norm(primary.id), fields: norm({ ...fields, linkedPrimaryUser: primary.id }) });
    }
    out.sort((a, b) => (canon(a) < canon(b) ? -1 : 1));
    return out;
  };

  for (const action of plan.script) {
    // An earlier sign-in (or code) this action builds on failed here. Keep
    // going: that earlier action is what the comparison / planDrift reports,
    // and a server that did produce the state still mismatches this outcome.
    const missing = missingState(action, state);
    if (missing) {
      outcomes.push({ name: action.name, kind: "unsent", missing });
      continue;
    }
    let outcome;
    switch (action.kind) {
      case "admin_refresh": {
        const body = {};
        if (action.email !== undefined) body.email = action.email;
        if (action.id !== undefined) body.id = action.id;
        if (action.idLabel) body.id = state.users[action.idLabel].id;
        if (action.extraFields !== undefined) body["extra-fields"] = action.extraFields;
        const res = await httpJson(url, "POST", "/admin/refresh_tokens", { body, headers: adminHeaders });
        if (res.body?.user) {
          rememberUser(action.assignUser, res.body.user);
          rememberToken(action.assignToken, action.assignUser, res.body.user.refresh_token);
        }
        outcome = httpOutcome(res, norm);
        break;
      }
      case "guest":
      case "admin_guest": {
        const body = { "app-id": appId };
        if (action.extraFields !== undefined) body["extra-fields"] = action.extraFields;
        const res = await httpJson(
          url,
          "POST",
          action.kind === "guest" ? "/runtime/auth/sign_in_guest" : "/admin/sign_in_guest",
          { body, headers: action.kind === "guest" ? {} : adminHeaders },
        );
        if (res.body?.user) {
          rememberUser(action.assignUser, res.body.user);
          rememberToken(action.assignToken, action.assignUser, res.body.user.refresh_token);
        }
        outcome = httpOutcome(res, norm);
        break;
      }
      case "admin_code":
      case "admin_send_code": {
        const pathName = action.kind === "admin_code" ? "/admin/magic_code" : "/admin/send_magic_code";
        const res = await httpJson(url, "POST", pathName, { body: { email: action.email }, headers: adminHeaders });
        if (typeof res.body?.code === "string") rememberCode(action.codeLabel, res.body.code);
        outcome = httpOutcome(res, norm);
        break;
      }
      case "expire_code": {
        const { code } = state.codes[action.codeLabel];
        const hash = createHash("sha256").update(code).digest("hex");
        const email = String(action.email).replaceAll("'", "''");
        psql(
          db,
          `UPDATE triples SET created_at = created_at - 3 * 24 * 60 * 60 * 1000 WHERE app_id = '${appId}' AND entity_id IN (SELECT a.entity_id FROM triples a JOIN triples b ON b.app_id = a.app_id AND b.entity_id = a.entity_id WHERE a.app_id = '${appId}' AND a.value = to_jsonb('${email}'::text) AND b.value = to_jsonb('${hash}'::text))`,
        );
        outcome = { kind: "expire", code: `<code:${action.codeLabel}>`, email: action.email };
        break;
      }
      case "set_rules": {
        await installRules(db, appId, action.rules);
        outcome = { kind: "rules", rules: action.rules };
        break;
      }
      case "test_user_create": {
        const code = action.code ?? state.codes[action.codeLabel].code;
        const res = await testUsersApi("POST", { email: action.email, code });
        const created = res.body?.["test-user"];
        if (created?.id) state.testUsers[action.testUser] = created.id;
        // httpOutcome folds every 6-digit `code`; this one is the plan's own
        outcome = { ...httpOutcome(res, norm), staticCode: norm(created?.code ?? null) };
        break;
      }
      case "test_user_delete": {
        const res = await testUsersApi("DELETE", { id: state.testUsers[action.testUser] });
        outcome = { ...httpOutcome(res, norm), staticCode: norm(res.body?.["test-user"]?.code ?? null) };
        break;
      }
      case "test_users_list": {
        const res = await testUsersApi("GET");
        // neither server orders the list
        const list = res.body?.["test-users"];
        if (Array.isArray(list)) list.sort((a, b) => (a.email < b.email ? -1 : 1));
        outcome = { ...httpOutcome(res, norm), staticCodes: Array.isArray(list) ? list.map((u) => norm(u.code)) : null };
        break;
      }
      case "runtime_send_code": {
        const body = {};
        if (!action.missingEmail) body.email = action.email;
        body["app-id"] = appId;
        const res = await httpJson(url, "POST", "/runtime/auth/send_magic_code", { body });
        outcome = httpOutcome(res, norm);
        break;
      }
      case "verify_code":
      case "admin_verify_code": {
        const body = { email: action.email };
        if (action.codeLabel) body.code = state.codes[action.codeLabel]?.code;
        else if (action.literalCode !== undefined) body.code = action.literalCode;
        if (action.guestToken) body["refresh-token"] = tokenOf({ tokenLabel: action.guestToken });
        if (action.extraFields !== undefined) body["extra-fields"] = action.extraFields;
        if (action.kind === "verify_code") body["app-id"] = appId;
        const res = await httpJson(
          url,
          "POST",
          action.kind === "verify_code" ? "/runtime/auth/verify_magic_code" : "/admin/verify_magic_code",
          { body, headers: action.kind === "verify_code" ? {} : adminHeaders },
        );
        if (res.body?.user) {
          rememberUser(action.assignUser, res.body.user);
          rememberToken(action.assignToken, action.assignUser, res.body.user.refresh_token);
        }
        outcome = httpOutcome(res, norm);
        break;
      }
      case "verify_refresh": {
        const body = { "app-id": appId };
        if (!action.missing) body["refresh-token"] = tokenOf(action);
        const res = await httpJson(url, "POST", "/runtime/auth/verify_refresh_token", { body });
        outcome = httpOutcome(res, norm);
        break;
      }
      case "runtime_signout": {
        const body = {};
        if (!action.missingApp) body.app_id = appId;
        if (!action.missingToken) body.refresh_token = tokenOf(action);
        const res = await httpJson(url, "POST", "/runtime/signout", { body });
        outcome = httpOutcome(res, norm);
        break;
      }
      case "admin_signout": {
        const body = {};
        if (action.literal !== undefined) {
          body[action.by] = action.literal;
        } else if (action.by === "email") body.email = state.users[action.user]?.email;
        else if (action.by === "id") body.id = state.users[action.user]?.id;
        else if (action.by === "refresh_token") body.refresh_token = state.tokens[action.token]?.token;
        const res = await httpJson(url, "POST", "/admin/sign_out", { body, headers: adminHeaders });
        outcome = httpOutcome(res, norm);
        break;
      }
      case "users_get":
      case "users_delete": {
        if (action.kind === "users_delete") linkedGuests[action.name] = await guestsByPrimary();
        let query = "";
        if (action.rawQuery) query = action.rawQuery;
        else if (action.by === "email") query = `?email=${encodeURIComponent(state.users[action.user]?.email ?? "")}`;
        else if (action.by === "id") query = `?id=${encodeURIComponent(state.users[action.user]?.id ?? "")}`;
        else if (action.by === "refresh_token") query = `?refresh_token=${encodeURIComponent(state.tokens[action.token]?.token ?? "")}`;
        const res = await httpJson(url, action.kind === "users_get" ? "GET" : "DELETE", `/admin/users${query}`, { headers: adminHeaders });
        outcome = httpOutcome(res, norm);
        break;
      }
      case "init": {
        const c = connect(url, appId, `${serverName}:authfuzz:init:${action.name}`);
        await c.open;
        const msg = { "client-event-id": uuid(), op: "init", "app-id": appId, versions: { "@instantdb/core": "v0.21.0" } };
        if (action.noVersions) delete msg.versions;
        else if ("versions" in action) msg.versions = action.versions;
        if (action.tokenLabel) msg["refresh-token"] = tokenOf(action);
        else if (action.literalToken !== undefined) msg["refresh-token"] = action.literalToken;
        if (action.admin) msg["__admin-token"] = adminToken;
        c.send(msg);
        const reply = await c.waitFor((m) => m.op === "init-ok" || m.op === "error");
        if (reply.op === "error") {
          outcome = {
            kind: "init",
            status: reply.status,
            type: reply.type,
            message: reply.message,
            hint: norm(reply.hint ?? null),
            keys: Object.keys(reply).sort(),
          };
        } else {
          const auth = reply.auth ?? {};
          outcome = {
            kind: "init",
            authKeys: Object.keys(auth).sort(),
            // legacy leaves admin? nil when no token was sent, rust sets
            // false: both mean "not an admin" to the client
            admin: Boolean(auth["admin?"] ?? false),
            app: norm(auth.app?.id ?? null),
            user: auth.user
              ? { id: norm(auth.user.id ?? null), email: auth.user.email ?? null }
              : null,
          };
          if (action.query) {
            const ceid = c.send({ "client-event-id": uuid(), op: "add-query", q: { $users: {} } });
            const result = await c.waitFor((m) => m["client-event-id"] === ceid && (m.op === "add-query-ok" || m.op === "error"));
            outcome.query =
              result.op === "add-query-ok"
                ? projectSocketResult(result.result, norm)
                : {
                    kind: "query-error",
                    status: result.status,
                    type: result.type,
                    message: result.message,
                    hint: norm(result.hint ?? null),
                  };
          }
        }
        c.close();
        break;
      }
      default:
        throw new Error(`unknown auth fuzz action ${action.kind}`);
    }
    outcomes.push({ name: action.name, ...outcome });
  }
  return { outcomes, linkedGuests };
}

// ---------------------------------------------------------------------------
// both servers + comparison

const plan = buildAuthPlan({ seed, rounds, mk: makeIdFactory(appIdLegacy) });
console.log(
  `fuzz-auth: seed=${seed} rounds=${rounds} actions=${plan.script.length} create=${JSON.stringify(plan.rules.$users.allow.create)} view=${JSON.stringify(plan.rules.$users.allow.view)}`,
);
console.log("running against legacy…");
const legacy = await runOn("legacy", plan);
console.log("running against rust…");
const rust = await runOn("rust", plan);

const allowlist = loadAllowlist(path.join(here, "allowed-divergences.json"), {
  prefixes: DIVERGENCE_PREFIXES.authfuzz,
});
let mismatches = 0;
let allowed = 0;

// DELETE /admin/users of a user that guests were linked to. Legacy's
// delete-by-id! returns delete-entity!'s rows folded into one map
// (system_catalog_ops.clj delete-entity! -> triples->db-format), and those
// rows include every entity the delete cascaded: `$users.linkedPrimaryUser` is
// on-delete cascade (system_catalog.clj), so a guest that upgraded with the
// user's email is deleted with it and its triples land in the same map. The
// body then mixes two users (`type: "guest"`, `isGuest: true`, the guest's
// `linkedPrimaryUser`, possibly its `id` / extra fields). This server returns
// the deleted user's own record; the cascade itself is the same on both
// (the guest's tokens die, compared strictly by the following actions).
// Accepted only when every condition holds:
//   - both answered 200 and everything outside `body.deleted` is identical;
//   - both servers listed the same linked guests just before the delete, and
//     at least one of them is linked to rust's deleted user;
//   - rust's user is not itself a guest and has no linkedPrimaryUser, while
//     legacy's body carries linkedPrimaryUser = rust's id (a guest's triple
//     was folded in) and isGuest consistent with its own `type`;
//   - every other key of legacy's body equals rust's value or the value one
//     of those linked guests holds, and legacy keeps every key rust has.
function deletedFoldsLinkedGuests(action, l, r) {
  if (action?.kind !== "users_delete" || l?.status !== 200 || r?.status !== 200) return false;
  const L = l.body?.deleted;
  const R = r.body?.deleted;
  if (!L || !R || typeof L !== "object" || typeof R !== "object") return false;
  const outside = (o) => ({ ...o, body: { ...o.body, deleted: null } });
  if (canon(outside(l)) !== canon(outside(r))) return false;
  const lg = legacy.linkedGuests[action.name];
  const rg = rust.linkedGuests[action.name];
  if (!Array.isArray(lg) || canon(lg) !== canon(rg)) return false;
  const guests = lg.filter((g) => g.primary === R.id);
  if (!guests.length) return false;
  if (R.linkedPrimaryUser !== undefined || R.isGuest !== false || R.type === "guest") return false;
  if (L.linkedPrimaryUser !== R.id || L.isGuest !== (L.type === "guest")) return false;
  for (const k of new Set([...Object.keys(L), ...Object.keys(R)])) {
    if (k === "isGuest" || canon(L[k]) === canon(R[k])) continue;
    if (L[k] === undefined) return false;
    if (!guests.some((g) => g.fields[k] !== undefined && canon(g.fields[k]) === canon(L[k]))) return false;
  }
  return true;
}
const foldedDeletes = new Set();

function compare(p, legacyValue, rustValue, action) {
  if (canon(legacyValue) === canon(rustValue)) return;
  if (deletedFoldsLinkedGuests(action, legacyValue, rustValue)) {
    foldedDeletes.add(action.name);
    console.log(`${p}: legacy folded the cascaded linked guest's triples into the deleted user; rust returned the user's own record`);
    return;
  }
  const verdict = allowlist.check(p, legacyValue, rustValue);
  if (verdict.entry) {
    allowed++;
    console.log(`[ALLOWED] ${p}: ${verdict.differed.join(", ") || "(whole value)"}`);
    return;
  }
  mismatches++;
  const fd = firstDifference(legacyValue, rustValue);
  console.error(`DIVERGENCE ${p}`);
  if (verdict.rejected.length) for (const line of describeAllowVerdict(verdict)) console.error(line);
  console.error(`  at ${fd?.p || "(whole value)"}:`);
  console.error(`    legacy ${JSON.stringify(fd?.a)?.slice(0, 1200)}`);
  console.error(`    rust   ${JSON.stringify(fd?.b)?.slice(0, 1200)}`);
}

const n = Math.max(legacy.outcomes.length, rust.outcomes.length);
for (let i = 0; i < n; i++) {
  const l = legacy.outcomes[i];
  const r = rust.outcomes[i];
  const action = plan.script[i];
  if (l?.name !== r?.name) {
    mismatches++;
    console.error(`OUTCOME NAME MISMATCH at ${i}: legacy ${JSON.stringify(l?.name)} rust ${JSON.stringify(r?.name)}`);
    continue;
  }
  if (action?.kind === "users_delete") {
    // the linked-guest snapshot taken before the delete is itself compared
    compare(`authfuzz:${action.name}/linked-guests`, legacy.linkedGuests[action.name], rust.linkedGuests[action.name]);
  }
  compare(`authfuzz:${action?.name ?? `outcome-${i}`}`, l, r, action);
}
// The fixed U5 delete (a user with a linked guest) must hit the exception: if
// legacy stops folding cascaded guests into `deleted`, the exception goes.
const fixedCascade = plan.script.find((a) => a.kind === "users_delete" && a.by === "id" && a.user === "U5");
if (!fixedCascade || !foldedDeletes.has(fixedCascade.name)) {
  mismatches++;
  console.error(
    `authfuzz:${fixedCascade?.name ?? "users_delete U5"} did not show legacy's folded linked-guest body; ` +
      "if legacy now returns the user's own record, drop deletedFoldsLinkedGuests and its PARITY.md row",
  );
}

for (const { name, expected, outcome } of planDrift(plan.script, legacy.outcomes)) {
  mismatches++;
  console.error(
    `PLAN DRIFT authfuzz:${name}: the plan's model says this action ${expected ? "signs a user in" : "is rejected"}, ` +
      `legacy answered ${JSON.stringify(outcome)?.slice(0, 600)}; fix makeAuthModel (auth-plan.mjs)`,
  );
}

const stale = allowlist.reportStale();
if (mismatches || stale) {
  console.error(`FUZZ-AUTH FAILED: ${mismatches} mismatches, ${stale} stale allowlist entries (seed ${seed})`);
  process.exit(1);
}
const httpActions = plan.script.filter((a) => !["init", "expire_code", "set_rules"].includes(a.kind)).length;
const inits = plan.script.filter((a) => a.kind === "init").length;
console.log(
  `FUZZ-AUTH PASSED: ${plan.script.length} actions (${httpActions} HTTP, ${inits} socket inits), ${allowed} allowed divergences, ${foldedDeletes.size} legacy folded linked-guest deletes (seed ${seed})`,
);
