// Seeded, stateful dashboard / platform route fuzz layer of the differential
// harness.
//
// dash.mjs replays the exact CLI / dashboard sequences once each: one
// invitee, one role change, one revoke, one org. This layer drives random
// interleavings of the same routes from several dashboard users at once, so
// the role and membership state machine is explored instead of one path
// through it:
//   - apps: POST /dash/apps (fresh, duplicate, malformed id, blank title,
//     into an org the caller may or may not create apps in, with rules),
//     GET / DELETE /dash/apps/:id, rename, admin-token rotation;
//   - rules / perms pull, schema pull, schema push plan;
//   - app and org invites (send to members, strangers, accounts that do not
//     exist, malformed addresses, every role including invalid ones),
//     revoke (own and other apps' / orgs' invites), accept / decline by the
//     invitee and by everyone else, accepting an aged (expired) invite,
//     re-inviting a member, accepting as an existing member;
//   - members update / remove at every role pair, including the creator,
//     self-removal and promotion above the caller's own role;
//   - orgs: create, get, rename, delete (with and without apps), app
//     transfer into an org;
//   - OAuth provider creation, the /auth summary, the webhook list;
//   - every per-app route called as each user, with the app's admin token,
//     another app's admin token, a personal access token, an unknown token,
//     a malformed bearer and no token at all; plus malformed JSON bodies;
//   - apps and orgs with and without a members-capable plan (a self-hosted
//     Pro / Startup subscription row), since legacy's role check
//     (roles.clj get-app-with-role!) admits non-owner members only on one.
// Snapshots of GET /dash (apps with members / invites / roles, orgs,
// pending invites) for every user and GET /dash/orgs/:id are interleaved and
// taken at the end, so a write that answers the same on both servers but
// leaves different state is caught by the next read.
//
// Compared: status, error type / message / hint / key set, and the fields the
// dashboard and instant-cli read off every success body. Server-chosen ids
// are replaced by semantic labels (`<inv:A1:u2>` is the app invite of user u2
// on app A1, `<mem:...>` a membership, `<org:N1>` the first org a script
// created), read back from each server's own tables, so a response naming
// the wrong invite or member still differs; timestamps become `<ts>`. Users,
// apps and admin tokens are scenario-chosen and compared raw.
//
// Usage: node fuzz-dash.mjs <app-id-legacy> <app-id-rust> <admin-token> [seed] [rounds]
//   (the provisioned app stands in for "another app": its admin token is
//    used against this layer's apps)
// Env: LEGACY_URL, RUST_URL, LEGACY_DATABASE_URL, RUST_DATABASE_URL,
//      DUMP=1 prints every outcome

import { execSync } from "node:child_process";
import { canon, firstDifference, isFixedId, makeIdFactory } from "./lib.mjs";

const appIdLegacy = process.argv[2];
const appIdRust = process.argv[3];
const foreignAdminToken = process.argv[4];
const seed = Number(process.argv[5] ?? 701);
const rounds = Number(process.argv[6] ?? 80);
if (!appIdLegacy || !appIdRust || !foreignAdminToken)
  throw new Error("usage: node fuzz-dash.mjs <app-id-legacy> <app-id-rust> <admin-token> [seed] [rounds]");

const SERVERS = {
  legacy: {
    url: process.env.LEGACY_URL || "http://localhost:8891",
    db: process.env.LEGACY_DATABASE_URL || "postgres://instant:instant@localhost:8890/instant",
    foreignApp: appIdLegacy,
  },
  rust: {
    url: process.env.RUST_URL || "http://localhost:8888",
    db: process.env.RUST_DATABASE_URL || "postgres://instant:instant@localhost:5432/instant",
    foreignApp: appIdRust,
  },
};

const UUID_G = /[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/gi;
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const ISO_RE = /^\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}/;
const PAT_RE = /per_[0-9a-f]{64}/g;

function prng(a) {
  return () => {
    a |= 0; a = (a + 0x6d2b79f5) | 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

function psqlRows(db, sql) {
  const out = execSync(`psql "${db}" -At -F '\t' -v ON_ERROR_STOP=1 -f -`, { input: sql, encoding: "utf8" });
  return out.split("\n").filter(Boolean).map((l) => l.split("\t"));
}
function psqlExec(db, sql) {
  execSync(`psql "${db}" -q -v ON_ERROR_STOP=1 -f -`, { input: sql });
}
const sqlStr = (s) => `'${String(s).replaceAll("'", "''")}'`;

// ---------------------------------------------------------------------------
// the scenario universe (identical on both servers)

const mk = makeIdFactory(appIdLegacy);
const prefix = appIdLegacy.replaceAll("-", "").slice(0, 8);
const USERS = ["u0", "u1", "u2", "u3", "u4"];
const user = {};
for (const u of USERS) {
  user[u] = { id: mk(), token: mk(), email: `dashfuzz-${seed}-${prefix}-${u}@example.com` };
}
// an address with no account yet, and one that is not an address
const GHOST_EMAIL = `dashfuzz-${seed}-${prefix}-ghost@example.com`;
const emailOf = (who) => (who === "ghost" ? GHOST_EMAIL : who === "malformed" ? "not an email" : user[who].email);
const emailLabel = new Map([[GHOST_EMAIL, "ghost"], ...USERS.map((u) => [user[u].email, u])]);

// seeded apps: A1 (u0's, Pro plan), A2 (u0's, free plan), A3 (in O1), A4 (in
// O2); D1.. are created by the script through POST /dash/apps; X never exists
const SEEDED_APPS = ["A1", "A2", "A3", "A4"];
const DYN_APPS = ["D1", "D2", "D3", "D4", "D5", "D6"];
const app = {};
for (const a of [...SEEDED_APPS, ...DYN_APPS, "X"]) app[a] = { id: mk(), token: mk() };
// seeded orgs: O1 (u0 owner, Startup plan), O2 (u1 owner, free plan); N1..
// are created by the script (server-chosen ids); XO never exists
const org = { O1: { id: mk() }, O2: { id: mk() }, XO: { id: mk() } };
const DYN_ORGS = ["N1", "N2", "N3", "N4"];
const BAD_TOKEN = mk();
const UNKNOWN_ID = mk();
// tokens a script rotates admin tokens to
const ROTATIONS = Array.from({ length: 12 }, () => mk());
// every other scenario id, drawn once here: the id factory must hand both
// servers the same values, so nothing calls mk() while a server runs
const SPARE_TOKEN = mk();
const SETUP_IDS = { o1Owner: mk(), o2Owner: mk(), a1Sub: mk(), o1Sub: mk() };
const PLAN_SUB_IDS = Array.from({ length: 64 }, () => mk());

function setupSql() {
  const lines = [];
  for (const u of USERS) {
    lines.push(`INSERT INTO instant_users (id, email) VALUES ('${user[u].id}', ${sqlStr(user[u].email)});`);
    lines.push(`INSERT INTO instant_user_refresh_tokens (id, user_id) VALUES ('${user[u].token}', '${user[u].id}');`);
  }
  lines.push(`INSERT INTO orgs (id, title) VALUES ('${org.O1.id}', 'fuzz org one'), ('${org.O2.id}', 'fuzz org two');`);
  lines.push(`INSERT INTO org_members (id, org_id, user_id, role) VALUES ('${SETUP_IDS.o1Owner}', '${org.O1.id}', '${user.u0.id}', 'owner');`);
  lines.push(`INSERT INTO org_members (id, org_id, user_id, role) VALUES ('${SETUP_IDS.o2Owner}', '${org.O2.id}', '${user.u1.id}', 'owner');`);
  lines.push(`INSERT INTO apps (id, creator_id, title) VALUES ('${app.A1.id}', '${user.u0.id}', 'fuzz app one');`);
  lines.push(`INSERT INTO apps (id, creator_id, title) VALUES ('${app.A2.id}', '${user.u0.id}', 'fuzz app two');`);
  lines.push(`INSERT INTO apps (id, org_id, title) VALUES ('${app.A3.id}', '${org.O1.id}', 'fuzz org app three');`);
  lines.push(`INSERT INTO apps (id, org_id, title) VALUES ('${app.A4.id}', '${org.O2.id}', 'fuzz org app four');`);
  for (const a of SEEDED_APPS) {
    lines.push(`INSERT INTO app_admin_tokens (app_id, token) VALUES ('${app[a].id}', '${app[a].token}');`);
  }
  // self-hosted plans, as activate-self-hosted-app! / -org! write them
  // (instant_subscription.clj:117-130 + create-q)
  const s1 = SETUP_IDS.a1Sub;
  const s2 = SETUP_IDS.o1Sub;
  lines.push(
    `INSERT INTO instant_subscriptions (id, user_id, app_id, subscription_type_id, source) VALUES ('${s1}', '${user.u0.id}', '${app.A1.id}', 2, 'self-hosted');`,
  );
  lines.push(`UPDATE apps SET subscription_id = '${s1}' WHERE id = '${app.A1.id}';`);
  lines.push(
    `INSERT INTO instant_subscriptions (id, user_id, org_id, subscription_type_id, source) VALUES ('${s2}', '${user.u0.id}', '${org.O1.id}', 3, 'self-hosted');`,
  );
  lines.push(`UPDATE orgs SET subscription_id = '${s2}' WHERE id = '${org.O1.id}';`);
  return lines.join("\n");
}

// ---------------------------------------------------------------------------
// the plan: a deterministic action list from the seed, with a planner-side
// model of the state that only steers the picks (both servers run the same
// list whatever it predicts)

function buildPlan() {
  const rand = prng(seed * 7919 + 17);
  const pick = (arr) => arr[Math.floor(rand() * arr.length)];
  const chance = (p) => rand() < p;
  const weighted = (pairs) => {
    const total = pairs.reduce((s, [, w]) => s + w, 0);
    let r = rand() * total;
    for (const [v, w] of pairs) if ((r -= w) < 0) return v;
    return pairs[pairs.length - 1][0];
  };

  // planner model
  const m = {
    apps: { A1: { creator: "u0" }, A2: { creator: "u0" }, A3: { org: "O1" }, A4: { org: "O2" } },
    orgs: { O1: { owner: "u0" }, O2: { owner: "u1" } },
    invites: [], // {kind, fk, email}
    members: [], // {kind, fk, user}
    rotations: 0,
    grants: 0,
    dynApps: 0,
    dynOrgs: 0,
  };
  const liveApps = () => Object.keys(m.apps).filter((a) => !m.apps[a].deleted);
  const knownOrgs = () => Object.keys(m.orgs).filter((o) => !m.orgs[o].deleted);
  const relevantActors = (kind, fk) => {
    const out = new Set();
    if (kind === "app") {
      const a = m.apps[fk];
      if (a?.creator) out.add(a.creator);
      if (a?.org) for (const mm of m.members) if (mm.kind === "org" && mm.fk === a.org) out.add(mm.user);
      if (a?.org && m.orgs[a.org]?.owner) out.add(m.orgs[a.org].owner);
    } else if (m.orgs[fk]?.owner) out.add(m.orgs[fk].owner);
    for (const mm of m.members) if (mm.kind === kind && mm.fk === fk) out.add(mm.user);
    return [...out];
  };
  const actorFor = (kind, fk) => {
    const rel = relevantActors(kind, fk);
    if (rel.length && chance(0.6)) return pick(rel);
    return weighted([
      [pick(USERS), 10],
      [kind === "app" ? `admin:${fk}` : pick(USERS), 2],
      [`admin:${pick(SEEDED_APPS)}`, 1],
      ["admin:P", 1],
      [pick(["pat:u0", "pat:u1"]), 1],
      ["bad", 0.5],
      ["malformed", 0.5],
      ["none", 0.5],
    ]);
  };
  const appTarget = () =>
    weighted([
      [pick(liveApps()), 12],
      [pick(Object.keys(m.apps)), 3],
      ["X", 0.6],
      ["P", 0.4],
      ["nope", 0.4],
    ]);
  const orgTarget = () => weighted([[pick(knownOrgs()), 12], [pick(Object.keys(m.orgs)), 2], ["XO", 0.6], ["nope", 0.4]]);
  const role = () =>
    weighted([
      ["collaborator", 6],
      ["admin", 5],
      ["owner", 3],
      ["creator", 0.6],
      ["boss", 0.6],
      ["", 0.3],
      [undefined, 0.3],
    ]);
  const title = () =>
    weighted([
      [`fuzz title ${Math.floor(rand() * 1000)}`, 10],
      ["   ", 0.8],
      ["", 0.4],
      [undefined, 0.4],
      [42, 0.3],
      ["x".repeat(141), 0.3],
      ["ünïcode ✓ title", 0.6],
    ]);
  const inviteRef = (kind = null) => {
    const pool = m.invites.filter((i) => !kind || i.kind === kind);
    return weighted([
      [pool.length ? { ...pick(pool) } : "unknown", 12],
      ["unknown", 1],
      ["missing", 0.5],
      ["nope", 0.5],
    ]);
  };
  const memberRef = (kind, fk) => {
    const own = m.members.filter((mm) => mm.kind === kind && mm.fk === fk);
    const any = m.members.filter((mm) => mm.kind === kind);
    return weighted([
      [own.length ? { ...pick(own) } : "unknown", 10],
      [any.length ? { ...pick(any) } : "unknown", 2],
      ["unknown", 1],
      ["missing", 0.5],
      ["nope", 0.4],
    ]);
  };
  const rulesCode = () =>
    weighted([
      [{ posts: { allow: { view: "true", create: "auth.id != null" } } }, 5],
      [{ posts: { allow: { view: `auth.email == '${user.u1.email}'` } }, $users: { allow: { view: "auth.id == data.id" } } }, 3],
      [{ posts: { allow: { view: "auth.id ==" } } }, 2],
      [{ $magicCodes: { allow: { view: "true" } } }, 1],
      ["not-an-object", 0.5],
      [undefined, 0.5],
    ]);

  const script = [];
  let seq = 0;
  const push = (a) => script.push({ name: `${String(seq++).padStart(3, "0")}-${a.kind}`, ...a });
  const pendingAfterSend = (kind, fk, email, r) => {
    if (!["collaborator", "admin", "owner"].includes(r) || email === "malformed") return;
    if (!m.invites.some((i) => i.kind === kind && i.fk === fk && i.email === email)) m.invites.push({ kind, fk, email });
  };

  // --- fixed prefix: every surface and the security-relevant sequences run
  // for every seed
  push({ kind: "pat", actor: "u0" });
  push({ kind: "pat", actor: "u1" });
  // PAT_ON_REFRESH_TOKEN_ROUTE and NON_MAP_RULES regressions
  push({ kind: "inviteSend", actor: "pat:u0", side: "app", target: "A1", email: "u2", role: "collaborator" });
  push({ kind: "appGet", actor: "pat:u0", target: "X" });
  push({ kind: "rulesPost", actor: "u0", target: "A2", code: "not-an-object" });
  // a malformed app id outranks a missing or malformed bearer on the app
  // routes: legacy answers the failed superadmin branch from
  // req->app-and-user!, which reads the app_id param first (seeds 106339,
  // 106412, 106420, 106434 and others); an org title over 140 characters is
  // legacy's validation-failed orgs_title_check message on create too (seeds
  // 106380, 106392)
  push({ kind: "appGet", actor: "none", target: "nope" });
  push({ kind: "permsPull", actor: "malformed", target: "nope" });
  push({ kind: "schemaPlan", actor: "bad", target: "nope", variant: "bad" });
  push({ kind: "orgCreate", actor: "u0", title: "x".repeat(141), label: null });
  for (const u of ["u0", "u1"]) push({ kind: "dash", actor: u });
  const fixedInvite = (kind, fk, who, r, by = "u0") => {
    push({ kind: "inviteSend", actor: by, side: kind, target: fk, email: who, role: r });
    pendingAfterSend(kind, fk, who, r);
    push({ kind: "inviteAccept", actor: who, ref: { kind, fk, email: who } });
    m.members.push({ kind, fk, user: who });
  };
  fixedInvite("app", "A1", "u1", "admin");
  fixedInvite("org", "O1", "u2", "collaborator");
  fixedInvite("app", "A2", "u3", "collaborator");
  fixedInvite("org", "O2", "u3", "admin", "u1");
  // members of a free-plan app / org are refused with insufficient-plan;
  // org members of a Startup org reach its apps
  push({ kind: "appGet", actor: "u3", target: "A2" });
  push({ kind: "appGet", actor: "u3", target: "A4" });
  push({ kind: "appGet", actor: "u2", target: "A3" });
  push({ kind: "rulesPost", actor: "u1", target: "A1", code: { posts: { allow: { view: "true" } } } });
  push({ kind: "appRename", actor: "u1", target: "A1", title: "renamed by admin" });
  push({ kind: "orgRename", actor: "u3", target: "O2", title: "renamed by org admin" });
  // the invite-revoke scope regression (CROSS_SCOPE_REVOKE below): u0
  // admins both A1 and A2 and revokes A2's pending invite through A1's path
  push({ kind: "inviteSend", actor: "u0", side: "app", target: "A2", email: "ghost", role: "collaborator" });
  pendingAfterSend("app", "A2", "ghost", "collaborator");
  push({ kind: "inviteRevoke", actor: "u0", side: "app", target: "A1", ref: { kind: "app", fk: "A2", email: "ghost" } });
  // accepting an invite as an existing member, and an aged invite
  push({ kind: "inviteSend", actor: "u0", side: "app", target: "A1", email: "u1", role: "collaborator" });
  push({ kind: "inviteAccept", actor: "u1", ref: { kind: "app", fk: "A1", email: "u1" } });
  push({ kind: "inviteSend", actor: "u0", side: "org", target: "O1", email: "u4", role: "admin" });
  pendingAfterSend("org", "O1", "u4", "admin");
  push({ kind: "ageInvite", ref: { kind: "org", fk: "O1", email: "u4" } });
  push({ kind: "inviteAccept", actor: "u4", ref: { kind: "org", fk: "O1", email: "u4" } });
  // an app-only member of an org app (A3 in the Startup org O1) sees the org
  // as `app-member`, without its members / invites, and is refused by the
  // org-gated routes as holding no member role
  fixedInvite("app", "A3", "u4", "collaborator");
  push({ kind: "orgGet", actor: "u4", target: "O1" });
  push({ kind: "orgRename", actor: "u4", target: "O1", title: "renamed by app member" });
  push({ kind: "inviteSend", actor: "u4", side: "org", target: "O1", email: "ghost", role: "collaborator" });
  for (const u of ["u0", "u1", "u2", "u3", "u4"]) push({ kind: "dash", actor: u });

  // --- random tail
  for (let r = 0; r < rounds; r++) {
    const kind = weighted([
      ["inviteSend", 14],
      ["inviteAccept", 10],
      ["inviteDecline", 3],
      ["inviteRevoke", 5],
      ["memberUpdate", 7],
      ["memberRemove", 5],
      ["appCreate", 6],
      ["appGet", 6],
      ["appDelete", 2.5],
      ["appRename", 3],
      ["appTokens", 2.5],
      ["rulesPost", 3],
      ["permsPull", 3],
      ["schemaPull", 2.5],
      ["schemaPlan", 2],
      ["orgCreate", 3],
      ["orgGet", 5],
      ["orgRename", 2.5],
      ["orgDelete", 1.5],
      ["transfer", 2.5],
      ["ageInvite", 1.5],
      ["grantPlan", 1.5],
      ["providerCreate", 1.5],
      ["authGet", 2],
      ["webhooksGet", 1.5],
      ["dash", 6],
      ["malformedBody", 2],
    ]);
    switch (kind) {
      case "inviteSend": {
        const side = chance(0.6) ? "app" : "org";
        const target = side === "app" ? appTarget() : orgTarget();
        const email = weighted([[pick(USERS), 10], ["ghost", 2], ["malformed", 0.6], [undefined, 0.3]]);
        const r0 = role();
        push({ kind, actor: actorFor(side, target), side, target, email, role: r0 });
        if (email) pendingAfterSend(side, target, email, r0);
        break;
      }
      case "inviteAccept":
      case "inviteDecline": {
        const ref = inviteRef();
        const invitee = typeof ref === "object" && USERS.includes(ref.email) ? ref.email : null;
        const actor = invitee && chance(0.75) ? invitee : weighted([[pick(USERS), 10], ["none", 0.5], ["bad", 0.5]]);
        push({ kind, actor, ref });
        if (typeof ref === "object" && actor === invitee) {
          m.invites = m.invites.filter((i) => !(i.kind === ref.kind && i.fk === ref.fk && i.email === ref.email));
          if (kind === "inviteAccept" && !m.members.some((mm) => mm.kind === ref.kind && mm.fk === ref.fk && mm.user === invitee)) {
            m.members.push({ kind: ref.kind, fk: ref.fk, user: invitee });
          }
        }
        break;
      }
      case "inviteRevoke": {
        const side = chance(0.6) ? "app" : "org";
        const ref = inviteRef(chance(0.8) ? side : null);
        // mostly through the invite's own app / org
        const target = typeof ref === "object" && chance(0.75) ? ref.fk : side === "app" ? appTarget() : orgTarget();
        const actualSide = typeof ref === "object" && target === ref.fk ? ref.kind : side;
        push({ kind, actor: actorFor(actualSide, target), side: actualSide, target, ref });
        break;
      }
      case "memberUpdate":
      case "memberRemove": {
        const side = chance(0.6) ? "app" : "org";
        const target = side === "app" ? appTarget() : orgTarget();
        const ref = memberRef(side, target);
        const a = { kind, actor: actorFor(side, target), side, target, ref };
        if (kind === "memberUpdate") a.role = role();
        push(a);
        if (kind === "memberRemove" && typeof ref === "object" && chance(0.5)) {
          m.members = m.members.filter((mm) => !(mm.kind === ref.kind && mm.fk === ref.fk && mm.user === ref.user));
        }
        break;
      }
      case "appCreate": {
        const actor = weighted([[pick(USERS.slice(0, 4)), 10], ["pat:u0", 1], ["admin:A1", 0.5], ["none", 0.4]]);
        let target;
        let fresh = false;
        if (m.dynApps < DYN_APPS.length && chance(0.8)) {
          target = DYN_APPS[m.dynApps++];
          fresh = true;
        } else target = weighted([[pick(Object.keys(m.apps)), 5], ["nope", 1], [undefined, 0.5]]);
        const inOrg = chance(0.35) ? orgTarget() : null;
        const t = chance(0.85) ? `fuzz app ${target}` : title();
        const withRules = chance(0.2) ? rulesCode() : undefined;
        const tokenKind = weighted([["fresh", 10], ["nope", 0.5], ["missing", 0.5]]);
        push({ kind, actor, target, org: inOrg, title: t, rules: withRules, tokenKind });
        if (fresh && !m.apps[target]) {
          m.apps[target] = inOrg && m.orgs[inOrg] ? { org: inOrg } : { creator: actor.startsWith("u") ? actor : actor === "pat:u0" ? "u0" : null };
        }
        break;
      }
      case "appGet":
      case "appDelete":
      case "appRename":
      case "permsPull":
      case "schemaPull":
      case "schemaPlan":
      case "providerCreate":
      case "authGet":
      case "webhooksGet": {
        const target = appTarget();
        const a = { kind, actor: actorFor("app", target), target };
        if (kind === "appRename") a.title = title();
        if (kind === "providerCreate") a.provider = pick(["github", "google", "apple", "clerk", "", undefined]);
        if (kind === "schemaPlan") a.variant = pick(["add", "same", "bad"]);
        push(a);
        if (kind === "appDelete" && m.apps[target] && chance(0.6)) m.apps[target].deleted = true;
        break;
      }
      case "rulesPost": {
        const target = appTarget();
        push({ kind, actor: actorFor("app", target), target, code: rulesCode() });
        break;
      }
      case "appTokens": {
        const target = appTarget();
        const tk = weighted([["rotate", 10], ["nope", 1], ["missing", 1]]);
        push({ kind, actor: actorFor("app", target), target, tokenKind: tk, rotation: tk === "rotate" ? m.rotations++ % ROTATIONS.length : null });
        break;
      }
      case "orgCreate": {
        const actor = weighted([[pick(USERS), 10], ["none", 0.4], ["admin:A1", 0.3]]);
        const t = chance(0.85) ? `fuzz org ${m.dynOrgs}` : title();
        push({ kind, actor, title: t, label: m.dynOrgs < DYN_ORGS.length ? DYN_ORGS[m.dynOrgs] : null });
        if (m.dynOrgs < DYN_ORGS.length && actor.startsWith("u")) m.orgs[DYN_ORGS[m.dynOrgs]] = { owner: actor };
        m.dynOrgs++;
        break;
      }
      case "orgGet":
      case "orgRename":
      case "orgDelete": {
        const target = orgTarget();
        const a = { kind, actor: actorFor("org", target), target };
        if (kind === "orgRename") a.title = title();
        push(a);
        if (kind === "orgDelete" && m.orgs[target] && chance(0.3)) m.orgs[target].deleted = true;
        break;
      }
      case "transfer": {
        const target = appTarget();
        const into = orgTarget();
        push({ kind, actor: actorFor("app", target), target, org: into });
        break;
      }
      case "ageInvite": {
        const ref = inviteRef();
        if (typeof ref === "object") push({ kind, ref });
        break;
      }
      case "grantPlan": {
        const sub = PLAN_SUB_IDS[m.grants++ % PLAN_SUB_IDS.length];
        if (chance(0.5)) push({ kind, side: "app", target: pick(Object.keys(m.apps)), sub });
        else push({ kind, side: "org", target: pick(Object.keys(m.orgs)), sub });
        break;
      }
      case "dash":
        push({ kind, actor: pick(USERS) });
        break;
      case "malformedBody": {
        const route = pick(["inviteSend", "memberUpdate", "appCreate", "orgCreate", "rulesPost", "inviteAccept"]);
        push({ kind, actor: pick(USERS.slice(0, 3)), route, target: route === "orgCreate" || route === "inviteAccept" ? null : pick(liveApps()), raw: pick(["{", "[]", "null", '"str"', "{\"a\":"]) });
        break;
      }
      default:
        throw new Error(`unplanned kind ${kind}`);
    }
  }

  // --- final settled state: every user's dashboard and every org as every user
  for (const u of USERS) push({ kind: "dash", actor: u });
  for (const o of Object.keys(m.orgs)) for (const u of USERS.slice(0, 4)) push({ kind: "orgGet", actor: u, target: o, final: true });
  return { script };
}

// ---------------------------------------------------------------------------
// running a plan against one server

async function runOn(serverName, plan) {
  const { url, db, foreignApp } = SERVERS[serverName];
  psqlExec(db, setupSql());
  const state = {
    tokens: Object.fromEntries([...SEEDED_APPS].map((a) => [a, app[a].token])),
    pats: {},
    orgIds: { O1: org.O1.id, O2: org.O2.id, XO: org.XO.id },
    aliases: new Map(),
  };
  // every id this run knows a label for
  const fkLabel = () => {
    const out = new Map();
    for (const [a, v] of Object.entries(app)) out.set(v.id, a);
    for (const [o, id] of Object.entries(state.orgIds)) out.set(id, o);
    return out;
  };
  const refreshAliases = () => {
    const fks = fkLabel();
    const appIds = Object.values(app).map((v) => `'${v.id}'`).join(",");
    const orgIds = Object.values(state.orgIds).map((id) => `'${id}'`).join(",");
    const rows = psqlRows(
      db,
      `SELECT 'inv', id, app_id, invitee_email FROM app_member_invites WHERE app_id IN (${appIds})
       UNION ALL SELECT 'oinv', id, org_id, invitee_email FROM org_member_invites WHERE org_id IN (${orgIds})
       UNION ALL SELECT 'mem', id, app_id, user_id::text FROM app_members WHERE app_id IN (${appIds})
       UNION ALL SELECT 'omem', id, org_id, user_id::text FROM org_members WHERE org_id IN (${orgIds})`,
    );
    const userLabel = new Map(USERS.map((u) => [user[u].id, u]));
    const aliases = new Map();
    for (const [o, id] of Object.entries(state.orgIds)) if (!org[o]) aliases.set(id, `<org:${o}>`);
    for (const [t, id, fk, who] of rows) {
      const whoLabel = t.endsWith("inv") ? emailLabel.get(who) ?? "other" : userLabel.get(who) ?? "other";
      aliases.set(id, `<${t}:${fks.get(fk) ?? "?"}:${whoLabel}>`);
    }
    for (const [u, tok] of Object.entries(state.pats)) aliases.set(tok, `<pat:${u}>`);
    state.aliases = aliases;
  };
  const resolveInvite = (ref) => {
    if (ref === "unknown") return UNKNOWN_ID;
    if (ref === "missing") return undefined;
    if (ref === "nope") return "nope";
    const fk = ref.kind === "app" ? app[ref.fk]?.id : state.orgIds[ref.fk];
    if (!fk) return UNKNOWN_ID;
    const [row] = psqlRows(
      db,
      ref.kind === "app"
        ? `SELECT id FROM app_member_invites WHERE app_id = '${fk}' AND invitee_email = ${sqlStr(emailOf(ref.email))}`
        : `SELECT id FROM org_member_invites WHERE org_id = '${fk}' AND invitee_email = ${sqlStr(emailOf(ref.email))}`,
    );
    return row?.[0] ?? UNKNOWN_ID;
  };
  const resolveMember = (ref) => {
    if (ref === "unknown") return UNKNOWN_ID;
    if (ref === "missing") return undefined;
    if (ref === "nope") return "nope";
    const fk = ref.kind === "app" ? app[ref.fk]?.id : state.orgIds[ref.fk];
    if (!fk) return UNKNOWN_ID;
    const [row] = psqlRows(
      db,
      ref.kind === "app"
        ? `SELECT id FROM app_members WHERE app_id = '${fk}' AND user_id = '${user[ref.user].id}'`
        : `SELECT id FROM org_members WHERE org_id = '${fk}' AND user_id = '${user[ref.user].id}'`,
    );
    return row?.[0] ?? UNKNOWN_ID;
  };
  const appIdOf = (label) => (label === "P" ? foreignApp : label === "nope" ? "nope" : app[label]?.id ?? UNKNOWN_ID);
  const orgIdOf = (label) => (label === "nope" ? "nope" : state.orgIds[label] ?? org.XO.id);
  const bearer = (actor) => {
    if (actor === "none") return null;
    if (actor === "bad") return `Bearer ${BAD_TOKEN}`;
    if (actor === "malformed") return "Bearer nope";
    if (actor.startsWith("admin:")) {
      const a = actor.slice(6);
      return `Bearer ${a === "P" ? foreignAdminToken : state.tokens[a] ?? BAD_TOKEN}`;
    }
    if (actor.startsWith("pat:")) return `Bearer ${state.pats[actor.slice(4)] ?? BAD_TOKEN}`;
    return `Bearer ${user[actor].token}`;
  };
  async function call(method, p, { actor = "none", body, raw } = {}) {
    const h = { "X-Instant-Source": "instant-cli", "X-Instant-Version": "v0.22.0" };
    const auth = bearer(actor);
    if (auth) h.Authorization = auth;
    if (body !== undefined || raw !== undefined) h["content-type"] = "application/json";
    const res = await fetch(url + p, { method, headers: h, body: raw !== undefined ? raw : body !== undefined ? JSON.stringify(body) : undefined });
    const text = await res.text();
    let json;
    try {
      json = JSON.parse(text);
    } catch {
      json = { "<non-json>": text.slice(0, 200) };
    }
    return { status: res.status, body: json };
  }

  // normalization: labels for known server-chosen ids, `<uuid>` / `<ts>` for
  // the rest
  const norm = (v) => {
    if (typeof v === "string") {
      if (state.aliases.has(v)) return state.aliases.get(v);
      if (isFixedId(v)) return v;
      if (UUID_RE.test(v)) return "<uuid>";
      if (ISO_RE.test(v)) return "<ts>";
      return v
        .replace(UUID_G, (x) => state.aliases.get(x) ?? (isFixedId(x) ? x : "<uuid>"))
        .replace(PAT_RE, "<per-token>");
    }
    if (typeof v === "number") return v > 1e12 ? "<ts>" : v;
    if (Array.isArray(v)) return v.map(norm);
    if (v && typeof v === "object") {
      const out = {};
      for (const [k, val] of Object.entries(v)) {
        if (k === "trace-id") continue;
        out[k] = norm(val);
      }
      return out;
    }
    return v;
  };
  // null and absent stay distinguishable from an empty list
  const sorted = (arr) =>
    arr === undefined ? "<absent>" : arr === null ? null : [...arr].map(norm).sort((a, b) => (canon(a) < canon(b) ? -1 : 1));
  const errView = (res) => {
    const b = res.body ?? {};
    const view = norm({ status: res.status, type: b.type, message: b.message, hint: b.hint ?? null, keys: Object.keys(b).sort() });
    if (view.hint?.["data-type"] === "rule" && Array.isArray(view.hint.errors)) {
      view.hint.errors = [...view.hint.errors].sort((a, c) => (canon(a) < canon(c) ? -1 : 1));
    }
    if (typeof view.message === "string" && /Validation failed for rule: /.test(view.message)) view.message = "Validation failed for rule: <sorted-hint>";
    return view;
  };
  const ok = (res, view) => (res.status === 200 ? { status: 200, ...view(res.body) } : errView(res));
  const plain = (res) => ok(res, (b) => ({ body: norm(b) }));
  // the app row fields the dashboard / CLI read (key sets are not compared:
  // the legacy image runs migrations newer than the vendored source)
  const appRow = (a) =>
    norm({
      id: a?.id,
      title: a?.title,
      creator_id: a?.creator_id ?? null,
      org_id: a?.org_id ?? null,
      status: a?.status ?? null,
      deletion_marked_at: a?.deletion_marked_at ?? null,
    });
  const listedApp = (a) => ({
    ...appRow(a),
    user_app_role: a.user_app_role ?? null,
    admin_token: norm(a.admin_token ?? null),
    effective_status: a.effective_status ?? null,
    org: norm(a.org ?? null),
    rules: norm(a.rules ?? null),
    rules_version: a.rules_version ?? null,
    pro: a.pro ?? null,
    members: sorted(a.members),
    invites: sorted(a.invites),
  });
  const orgRow = (o) => norm({ id: o?.id, title: o?.title, role: o?.role ?? null, paid: o?.paid ?? null });

  const outcomes = [];
  refreshAliases();
  for (const action of plan.script) {
    let outcome;
    const appPath = (suffix = "") => `/dash/apps/${appIdOf(action.target)}${suffix}`;
    const orgPath = (suffix = "") => `/dash/orgs/${orgIdOf(action.target)}${suffix}`;
    const sidePath = (suffix) => (action.side === "app" ? appPath(suffix) : orgPath(suffix));
    switch (action.kind) {
      case "pat": {
        const res = await call("POST", "/dash/personal_access_tokens", { actor: action.actor, body: { name: `fuzz ${action.actor}` } });
        if (res.status === 200 && res.body?.data?.token) state.pats[action.actor] = res.body.data.token;
        refreshAliases();
        outcome = ok(res, (b) => ({ keys: Object.keys(b).sort(), data: norm({ name: b.data?.name, user_id: b.data?.user_id, token: b.data?.token, keys: Object.keys(b.data ?? {}).sort() }) }));
        break;
      }
      case "dash": {
        const res = await call("GET", "/dash", { actor: action.actor });
        outcome = ok(res, (b) => ({
          user: norm(b.user),
          superuser: b.superuser ?? null,
          apps: (b.apps ?? []).map(listedApp).sort((a, c) => (canon(a) < canon(c) ? -1 : 1)),
          orgs: (b.orgs ?? []).map(orgRow).sort((a, c) => (canon(a) < canon(c) ? -1 : 1)),
          invites: sorted(b.invites),
        }));
        break;
      }
      case "inviteSend": {
        const body = {};
        if (action.email !== undefined) body["invitee-email"] = emailOf(action.email);
        if (action.role !== undefined) body.role = action.role;
        outcome = plain(await call("POST", sidePath("/invite/send"), { actor: action.actor, body }));
        break;
      }
      case "inviteRevoke": {
        const id = resolveInvite(action.ref);
        const body = id === undefined ? {} : { "invite-id": id };
        const before = statusOfInvite(db, action.ref, id);
        const res = await call("DELETE", sidePath("/invite/revoke"), { actor: action.actor, body });
        outcome = plain(res);
        // the referenced invite's status afterwards: a revoke through
        // another app's / org's path must leave it alone
        const after = statusOfInvite(db, action.ref, id);
        outcome.invite = { before, after };
        if (
          serverName === "legacy" &&
          crossScope(action) &&
          before === "pending" &&
          after === "revoked"
        ) {
          // undo legacy's unscoped revoke so both servers continue from the
          // same state (CROSS_SCOPE_REVOKE, the comparison pins it)
          const table = action.ref.kind === "app" ? "app_member_invites" : "org_member_invites";
          psqlExec(db, `UPDATE ${table} SET status = 'pending' WHERE id = '${id}'`);
          outcome.restoredLegacyRevoke = true;
        }
        break;
      }
      case "inviteAccept":
      case "inviteDecline": {
        const id = resolveInvite(action.ref);
        const body = id === undefined ? {} : { "invite-id": id };
        outcome = plain(await call("POST", action.kind === "inviteAccept" ? "/dash/invites/accept" : "/dash/invites/decline", { actor: action.actor, body }));
        outcome.invite = statusOfInvite(db, action.ref, id);
        break;
      }
      case "memberUpdate":
      case "memberRemove": {
        const id = resolveMember(action.ref);
        const body = {};
        if (id !== undefined) body.id = id;
        if (action.kind === "memberUpdate" && action.role !== undefined) body.role = action.role;
        outcome = plain(
          await call(action.kind === "memberUpdate" ? "POST" : "DELETE", sidePath(action.kind === "memberUpdate" ? "/members/update" : "/members/remove"), {
            actor: action.actor,
            body,
          }),
        );
        break;
      }
      case "appCreate": {
        const body = {};
        if (action.target !== undefined) body.id = action.target === "nope" ? "nope" : appIdOf(action.target);
        if (action.title !== undefined) body.title = action.title;
        const fresh = action.target && app[action.target] ? app[action.target].token : SPARE_TOKEN;
        if (action.tokenKind === "fresh") body.admin_token = fresh;
        else if (action.tokenKind === "nope") body.admin_token = "nope";
        if (action.org) body.org_id = orgIdOf(action.org);
        if (action.rules !== undefined) body.rules = { code: action.rules };
        const res = await call("POST", "/dash/apps", { actor: action.actor, body });
        if (res.status === 200 && action.target && app[action.target] && action.tokenKind === "fresh") state.tokens[action.target] = fresh;
        outcome = ok(res, (b) => ({ keys: Object.keys(b).sort(), app: { ...appRow(b.app), "admin-token": norm(b.app?.["admin-token"] ?? null) } }));
        break;
      }
      case "appGet": {
        const res = await call("GET", appPath(), { actor: action.actor });
        outcome = ok(res, (b) => ({ keys: Object.keys(b).sort(), app: appRow(b.app) }));
        break;
      }
      case "appDelete":
        outcome = plain(await call("DELETE", appPath(), { actor: action.actor }));
        break;
      case "appRename": {
        const body = action.title === undefined ? {} : { title: action.title };
        outcome = plain(await call("POST", appPath("/rename"), { actor: action.actor, body }));
        break;
      }
      case "appTokens": {
        const body =
          action.tokenKind === "rotate" ? { "admin-token": ROTATIONS[action.rotation] } : action.tokenKind === "nope" ? { "admin-token": "nope" } : {};
        const res = await call("POST", appPath("/tokens"), { actor: action.actor, body });
        if (res.status === 200 && action.tokenKind === "rotate" && app[action.target]) state.tokens[action.target] = ROTATIONS[action.rotation];
        outcome = plain(res);
        break;
      }
      case "rulesPost": {
        const body = action.code === undefined ? {} : { code: action.code };
        outcome = ok(await call("POST", appPath("/rules"), { actor: action.actor, body }), (b) => ({
          rules: norm({ code: b.rules?.code ?? null, keys: Object.keys(b.rules ?? {}).sort() }),
          keys: Object.keys(b).sort(),
        }));
        break;
      }
      case "permsPull":
        outcome = plain(await call("GET", appPath("/perms/pull"), { actor: action.actor }));
        break;
      case "schemaPull": {
        const res = await call("GET", appPath("/schema/pull"), { actor: action.actor });
        outcome = ok(res, (b) => ({
          keys: Object.keys(b).sort(),
          "app-title": b["app-title"] ?? null,
          attrs: (b.attrs ?? []).map((a) => (a["forward-identity"] ?? []).slice(1).join(".")).sort(),
        }));
        break;
      }
      case "schemaPlan": {
        const schema =
          // a well-formed schema the planner refuses (cascade on a `many`
          // side); malformed shapes are fuzz-schema-push's business
          action.variant === "bad"
            ? {
                entities: { posts: { attrs: {} } },
                links: { postsRelated: { forward: { on: "posts", has: "many", label: "related", onDelete: "cascade" }, reverse: { on: "posts", has: "many", label: "relatedBy" } } },
              }
            : action.variant === "same"
              ? { entities: {}, links: {} }
              : { entities: { posts: { attrs: { title: { valueType: "string", config: { unique: false, indexed: true } } } } }, links: {} };
        const res = await call("POST", appPath("/schema/push/plan"), { actor: action.actor, body: { schema, check_types: true, supports_background_updates: true } });
        outcome = ok(res, (b) => ({
          keys: Object.keys(b).sort(),
          steps: (b.steps ?? []).map((s) => (Array.isArray(s) ? [s[0], s[1]?.["forward-identity"]?.slice(1) ?? null] : s)).sort((x, y) => (canon(x) < canon(y) ? -1 : 1)),
        }));
        break;
      }
      case "providerCreate": {
        const body = action.provider === undefined ? {} : { provider_name: action.provider };
        const res = await call("POST", appPath("/oauth_service_providers"), { actor: action.actor, body });
        outcome = ok(res, (b) => ({ keys: Object.keys(b.provider ?? {}).sort(), provider_name: b.provider?.provider_name ?? null }));
        break;
      }
      case "authGet": {
        const res = await call("GET", appPath("/auth"), { actor: action.actor });
        outcome = ok(res, (b) => ({
          keys: Object.keys(b).sort(),
          providers: (b.oauth_service_providers ?? []).map((p) => p.provider_name).sort(),
          clients: (b.oauth_clients ?? []).length,
          origins: (b.authorized_redirect_origins ?? null) === null ? null : b.authorized_redirect_origins.length,
        }));
        break;
      }
      case "webhooksGet":
        outcome = plain(await call("GET", appPath("/webhooks"), { actor: action.actor }));
        break;
      case "orgCreate": {
        const body = action.title === undefined ? {} : { title: action.title };
        const res = await call("POST", "/dash/orgs", { actor: action.actor, body });
        if (res.status === 200 && res.body?.org?.id && action.label) {
          state.orgIds[action.label] = res.body.org.id;
          refreshAliases();
        }
        outcome = ok(res, (b) => ({ keys: Object.keys(b).sort(), org: orgRow(b.org) }));
        break;
      }
      case "orgGet": {
        const res = await call("GET", orgPath(), { actor: action.actor });
        outcome = ok(res, (b) => ({
          keys: Object.keys(b).sort(),
          org: orgRow(b.org),
          apps: (b.apps ?? []).map(listedApp).sort((a, c) => (canon(a) < canon(c) ? -1 : 1)),
          members: sorted(b.members),
          invites: sorted(b.invites),
        }));
        break;
      }
      case "orgRename": {
        const body = action.title === undefined ? {} : { title: action.title };
        outcome = plain(await call("POST", orgPath("/rename"), { actor: action.actor, body }));
        break;
      }
      case "orgDelete":
        outcome = plain(await call("DELETE", orgPath(), { actor: action.actor }));
        break;
      case "transfer": {
        const res = await call("POST", `/dash/apps/${appIdOf(action.target)}/transfer_to_org/${orgIdOf(action.org)}`, { actor: action.actor });
        outcome = ok(res, (b) => ({
          ...norm(b),
          app_member_changes: { ...norm(b.app_member_changes), removed: sorted(b.app_member_changes?.removed) },
        }));
        break;
      }
      case "ageInvite": {
        const id = resolveInvite(action.ref);
        const table = action.ref.kind === "app" ? "app_member_invites" : "org_member_invites";
        const rows = psqlRows(db, `UPDATE ${table} SET sent_at = sent_at - interval '4 days' WHERE id = '${id}' RETURNING status`);
        outcome = { kind: "psql", aged: rows.map((r) => r[0]) };
        break;
      }
      case "grantPlan": {
        // a self-hosted Pro (app) / Startup (org) subscription; legacy's
        // role check and listings read instant_subscriptions directly
        let rows;
        if (action.side === "app") {
          // like create-q, also point apps.subscription_id at it: the
          // listings read the plan through that column, the role check
          // through the app's latest subscription row
          rows = psqlRows(
            db,
            `WITH s AS (INSERT INTO instant_subscriptions (id, user_id, app_id, subscription_type_id, source)
               SELECT '${action.sub}', NULL, id, 2, 'self-hosted' FROM apps WHERE id = '${appIdOf(action.target)}'
                 AND NOT EXISTS (SELECT 1 FROM instant_subscriptions WHERE app_id = apps.id)
               RETURNING id, app_id)
             UPDATE apps SET subscription_id = s.id FROM s WHERE apps.id = s.app_id RETURNING 'granted'`,
          );
        } else {
          const sid = action.sub;
          rows = psqlRows(
            db,
            `WITH s AS (INSERT INTO instant_subscriptions (id, user_id, org_id, subscription_type_id, source)
               SELECT '${sid}', NULL, id, 3, 'self-hosted' FROM orgs WHERE id = '${orgIdOf(action.target)}' AND subscription_id IS NULL
               RETURNING id, org_id)
             UPDATE orgs SET subscription_id = s.id FROM s WHERE orgs.id = s.org_id RETURNING 'granted'`,
          );
        }
        outcome = { kind: "psql", granted: rows.length };
        break;
      }
      case "malformedBody": {
        const pathFor = {
          inviteSend: () => appPath("/invite/send"),
          memberUpdate: () => appPath("/members/update"),
          appCreate: () => "/dash/apps",
          orgCreate: () => "/dash/orgs",
          rulesPost: () => appPath("/rules"),
          inviteAccept: () => "/dash/invites/accept",
        };
        const method = "POST";
        outcome = plain(await call(method, pathFor[action.route](), { actor: action.actor, raw: action.raw }));
        break;
      }
      default:
        throw new Error(`unknown dash fuzz action ${action.kind}`);
    }
    refreshAliases();
    if (process.env.DUMP) console.log(`[${serverName}] ${action.name} ${JSON.stringify(action)} -> ${JSON.stringify(outcome).slice(0, 1500)}`);
    outcomes.push({ name: action.name, ...outcome });
  }
  return { outcomes };
}

function statusOfInvite(db, ref, id) {
  if (typeof ref !== "object" || !id || !UUID_RE.test(id)) return null;
  const table = ref.kind === "app" ? "app_member_invites" : "org_member_invites";
  const [row] = psqlRows(db, `SELECT status FROM ${table} WHERE id = '${id}'`);
  return row?.[0] ?? null;
}

// a revoke through one app's / org's path of an invite that belongs to
// another app / org of the same kind
function crossScope(action) {
  return typeof action.ref === "object" && action.ref.kind === action.side && action.ref.fk !== action.target;
}

// ---------------------------------------------------------------------------
// deliberate divergences (docs/PARITY.md "Deliberate divergences"): each one
// is pinned to the exact action shape and to both servers' exact outcomes;
// everything else in the outcome must still match.

const isLegacyPatUuidCast = (l) =>
  l?.status === 500 && l.type === "sql-exception" && l.message === "SQL Exception: unknown" && l.hint?.condition === "unknown";
const EXCEPTIONS = [
  {
    // member_invites.clj:166-172 reject-by-id-and-foreign-key formats the
    // id-only reject query (`reject-by-id-qs`), so an app / org admin
    // revokes any pending invite of the same kind by id, also another
    // app's or org's. This server scopes the revoke to the app / org in the
    // path (tenant isolation; dash step 37 pins the org case). The harness
    // restores the invite on legacy afterwards, so the rest of the script
    // runs on the same state. Only the invite's status may differ.
    name: "cross-scope-invite-revoke",
    matches: (action) => action.kind === "inviteRevoke" && crossScope(action),
    legacy: (l) => subset({ invite: { before: "pending", after: "revoked" }, restoredLegacyRevoke: true }, l),
    rust: (r) => subset({ invite: { before: "pending", after: "pending" } }, r) && !("restoredLegacyRevoke" in r),
    strip: (o) => {
      const { invite, restoredLegacyRevoke, ...rest } = o;
      return rest;
    },
  },
  {
    // A personal access token on a route that authenticates with a
    // dashboard refresh token (req->auth-user! / req->app-and-user! /
    // req->org-and-user!), or on a superadmin-accepting route whose
    // superadmin branch failed for another reason than an admin-token
    // mismatch (req->app-accepting-superadmin-or-ref-token! then retries
    // req->app-and-user!): coerce-bearer-token turns the `per_` string into a
    // PersonalAccessToken record (util/token.clj:44-55) and
    // get-by-refresh-token binds it to `?::uuid` (instant_user.clj:112-122),
    // so legacy answers 500 `sql-exception` "SQL Exception: unknown". This
    // server answers the refresh-token path's 401 record-not-found for
    // instant-user, or, where the superadmin branch ran, that branch's own
    // error (the app's record-not-found, the role check). The whole error
    // envelope is the outcome, so only these exact two shapes are allowed.
    name: "pat-on-refresh-token-route",
    matches: (action) => typeof action.actor === "string" && action.actor.startsWith("pat:"),
    legacy: isLegacyPatUuidCast,
    rust: (r) =>
      (r?.status === 401 && r.type === "record-not-found" && r.message === "Record not found: instant-user") ||
      (r?.status === 400 && ["record-not-found", "permission-denied", "validation-failed"].includes(r.type)),
  },
  {
    // POST /dash/apps/:id/rules (or POST /dash/apps' `rules`) with a `code`
    // that is not a map: legacy's
    // rule-validation-errors calls (dissoc rules "$rateLimits") on the
    // string and the ClassCastException is a typeless 500
    // (model/rule.clj:381-392). This server refuses it with the 400
    // validation-failed legacy's own catch-all uses for a rule it cannot
    // evaluate ("There was an unexpected error evaluating the rules",
    // rule.clj:378-380). instant-cli always sends the object of
    // instant.perms.ts.
    name: "non-map-rules-code",
    matches: (action) => {
      const code = action.kind === "rulesPost" ? action.code : action.kind === "appCreate" ? action.rules : undefined;
      return code !== undefined && (code === null || typeof code !== "object");
    },
    legacy: (l) => l?.status === 500 && l.type === "unknown" && l.message === "Something went wrong. Sorry about this!",
    rust: (r) =>
      r?.status === 400 &&
      r.type === "validation-failed" &&
      canon(r.hint?.errors) === canon([{ message: "There was an unexpected error evaluating the rules", in: [] }]),
  },
];

const subset = (pin, value) => {
  if (pin && typeof pin === "object" && !Array.isArray(pin)) {
    if (!value || typeof value !== "object") return false;
    return Object.entries(pin).every(([k, v]) => subset(v, value[k]));
  }
  return canon(pin) === canon(value);
};

// ---------------------------------------------------------------------------
// both servers + comparison

const plan = buildPlan();
const counts = {};
for (const a of plan.script) counts[a.kind] = (counts[a.kind] ?? 0) + 1;
console.log(`fuzz-dash: seed=${seed} rounds=${rounds} actions=${plan.script.length} ${JSON.stringify(counts)}`);
console.log("running against legacy…");
const legacy = await runOn("legacy", plan);
console.log("running against rust…");
const rust = await runOn("rust", plan);

let mismatches = 0;
const exceptionHits = {};
const n = Math.max(legacy.outcomes.length, rust.outcomes.length);
for (let i = 0; i < n; i++) {
  const l = legacy.outcomes[i];
  const r = rust.outcomes[i];
  const action = plan.script[i];
  const p = `dashfuzz:${action?.name ?? `outcome-${i}`}`;
  if (canon(l) === canon(r)) continue;
  const ex = EXCEPTIONS.find((x) => x.matches(action) && x.legacy(l) && x.rust(r));
  if (ex) {
    if (ex.strip && canon(ex.strip(l)) !== canon(ex.strip(r))) {
      mismatches++;
      const fd = firstDifference(ex.strip(l), ex.strip(r));
      console.error(`DIVERGENCE ${p} (outside the ${ex.name} exception's fields)`);
      console.error(`  action ${JSON.stringify(action)}`);
      console.error(`  at ${fd?.p || "(whole value)"}:\n    legacy ${JSON.stringify(fd?.a)?.slice(0, 1500)}\n    rust   ${JSON.stringify(fd?.b)?.slice(0, 1500)}`);
      continue;
    }
    exceptionHits[ex.name] = (exceptionHits[ex.name] ?? 0) + 1;
    console.log(`[ALLOWED] ${p}: ${ex.name}`);
    continue;
  }
  mismatches++;
  const fd = firstDifference(l, r);
  console.error(`DIVERGENCE ${p}`);
  console.error(`  action ${JSON.stringify(action)}`);
  console.error(`  at ${fd?.p || "(whole value)"}:\n    legacy ${JSON.stringify(fd?.a)?.slice(0, 1500)}\n    rust   ${JSON.stringify(fd?.b)?.slice(0, 1500)}`);
  console.error(`  full legacy ${JSON.stringify(l)?.slice(0, 2500)}`);
  console.error(`  full rust   ${JSON.stringify(r)?.slice(0, 2500)}`);
}
// the fixed prefix carries a regression for every exception: one that no
// longer fires means the divergence (or the harness's detection of it) moved
const unhit = EXCEPTIONS.filter((x) => !exceptionHits[x.name]).map((x) => x.name);
if (unhit.length) console.error(`EXCEPTIONS NOT HIT (their fixed regression no longer diverges as pinned): ${unhit.join(", ")}`);
if (mismatches || unhit.length) {
  console.error(`FUZZ-DASH FAILED: ${mismatches} mismatches (seed ${seed}; rerun with FUZZ_DASH_SEEDS=${seed} FUZZ_DASH_ROUNDS=${rounds} LAYERS=dashfuzz)`);
  process.exit(1);
}
const ok200 = legacy.outcomes.filter((o) => o.status === 200).length;
const errs = legacy.outcomes.filter((o) => typeof o.status === "number" && o.status !== 200).length;
console.log(
  `FUZZ-DASH PASSED: ${plan.script.length} actions (${ok200} successes, ${errs} error envelopes), exceptions ${JSON.stringify(exceptionHits)} (seed ${seed})`,
);
