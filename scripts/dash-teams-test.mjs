// Dashboard teams / plans / org-visibility e2e against this server alone:
// the behaviour the seeded differential layer (scripts/differential/
// fuzz-dash.mjs) pinned against legacy, kept as fixed regressions so a plain
// CI run catches a regression without the legacy stack.
//
//   - an app / org with a subscription row: member-gated routes answer
//     (instant_subscriptions.subscription_type_id is a smallint, which the
//     role check once decoded as int4 and 500ed on)
//   - GET /dash: `pro` from the app's subscription, org `paid`, orgs reached
//     only through an app membership (`app-member`), pending app AND org
//     invites in legacy's {type, id, invitee_role, foreign_key, title,
//     inviter_email} shape, expired invites left out
//   - GET /dash/orgs/:id for an app-only member: no role assertion, apps it
//     reaches, no members / invites; org-gated routes refuse `app-member`
//   - free-plan members are refused with insufficient-plan
//   - POST /dash/apps with a personal access token
//
// Usage: node scripts/dash-teams-test.mjs
// Env: SERVER_URL (default http://localhost:8888), DATABASE_URL (psql seeds
//      users, apps, orgs and subscriptions)

import { execFileSync } from "node:child_process";
import { randomUUID } from "node:crypto";

const base = process.env.SERVER_URL || "http://localhost:8888";
const dbUrl = process.env.DATABASE_URL || "postgres://instant:instant@localhost:5432/instant";

let failures = 0;
const check = (name, ok, detail) => {
  console.log(`${ok ? "ok  " : "FAIL"} ${name}${ok ? "" : ` ${JSON.stringify(detail)?.slice(0, 800)}`}`);
  if (!ok) failures++;
};
const psql = (sql) => execFileSync("psql", [dbUrl, "-q", "-At", "-v", "ON_ERROR_STOP=1", "-c", sql], { encoding: "utf8" }).trim();

async function call(method, p, { token, body } = {}) {
  const res = await fetch(base + p, {
    method,
    headers: { ...(token ? { Authorization: `Bearer ${token}` } : {}), "content-type": "application/json" },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  const text = await res.text();
  let json;
  try { json = JSON.parse(text); } catch { json = text; }
  return { status: res.status, body: json };
}

const run = randomUUID().slice(0, 8);
const users = {};
for (const u of ["owner", "member", "orgMember", "appOnly", "invitee"]) {
  users[u] = { id: randomUUID(), token: randomUUID(), email: `teams-${u.toLowerCase()}-${run}@example.com` };
  psql(`INSERT INTO instant_users (id, email) VALUES ('${users[u].id}', '${users[u].email}');
        INSERT INTO instant_user_refresh_tokens (id, user_id) VALUES ('${users[u].token}', '${users[u].id}');`);
}
const pro = randomUUID();
const free = randomUUID();
const org = randomUUID();
const orgApp = randomUUID();
const proSub = randomUUID();
const orgSub = randomUUID();
psql(`INSERT INTO apps (id, creator_id, title) VALUES ('${pro}', '${users.owner.id}', 'teams pro'), ('${free}', '${users.owner.id}', 'teams free');
      INSERT INTO orgs (id, title) VALUES ('${org}', 'teams org');
      INSERT INTO org_members (id, org_id, user_id, role) VALUES ('${randomUUID()}', '${org}', '${users.owner.id}', 'owner');
      INSERT INTO apps (id, org_id, title) VALUES ('${orgApp}', '${org}', 'teams org app');
      INSERT INTO app_admin_tokens (app_id, token) VALUES ('${pro}', '${randomUUID()}'), ('${free}', '${randomUUID()}'), ('${orgApp}', '${randomUUID()}');
      INSERT INTO instant_subscriptions (id, user_id, app_id, subscription_type_id, source) VALUES ('${proSub}', '${users.owner.id}', '${pro}', 2, 'self-hosted');
      UPDATE apps SET subscription_id = '${proSub}' WHERE id = '${pro}';
      INSERT INTO instant_subscriptions (id, user_id, org_id, subscription_type_id, source) VALUES ('${orgSub}', '${users.owner.id}', '${org}', 3, 'self-hosted');
      UPDATE orgs SET subscription_id = '${orgSub}' WHERE id = '${org}';`);

const invite = async (path, who, role) => {
  const r = await call("POST", `${path}/invite/send`, { token: users.owner.token, body: { "invitee-email": users[who].email, role } });
  check(`invite ${who} to ${path} as ${role}`, r.status === 200, r);
};
const inviteId = (table, fkCol, fk, who) =>
  psql(`SELECT id FROM ${table} WHERE ${fkCol} = '${fk}' AND invitee_email = '${users[who].email}'`);
const accept = async (who, id) => {
  const r = await call("POST", "/dash/invites/accept", { token: users[who].token, body: { "invite-id": id } });
  check(`${who} accepts ${id}`, r.status === 200, r);
};

// a member of a Pro app and of a free app
await invite(`/dash/apps/${pro}`, "member", "collaborator");
await accept("member", inviteId("app_member_invites", "app_id", pro, "member"));
await invite(`/dash/apps/${free}`, "member", "admin");
await accept("member", inviteId("app_member_invites", "app_id", free, "member"));
let r = await call("GET", `/dash/apps/${pro}`, { token: users.member.token });
check("a Pro app's member reads it (smallint plan row, no 500)", r.status === 200 && r.body?.app?.id === pro, r);
r = await call("GET", `/dash/apps/${pro}/schema/pull`, { token: users.member.token });
check("a Pro app's member pulls its schema", r.status === 200, r);
r = await call("GET", `/dash/apps/${free}`, { token: users.member.token });
check(
  "a free app's member is refused with insufficient-plan",
  r.status === 400 && r.body?.type === "permission-denied" && /does not support multiple members/.test(r.body?.message ?? ""),
  r,
);
r = await call("GET", "/dash", { token: users.member.token });
const listed = (r.body?.apps ?? []).map((a) => a.id);
check("GET /dash lists the Pro app (pro: true) and hides the free one", listed.includes(pro) && !listed.includes(free) && r.body.apps.find((a) => a.id === pro)?.pro === true, r.body?.apps);
r = await call("GET", "/dash", { token: users.owner.token });
const ownerApps = Object.fromEntries((r.body?.apps ?? []).map((a) => [a.id, a]));
check("the owner's listing carries pro per app", ownerApps[pro]?.pro === true && ownerApps[free]?.pro === false, r.body?.apps);
check("app rows carry webhooks and the email template", Array.isArray(ownerApps[pro]?.webhooks) && "magic_code_email_template" in (ownerApps[pro] ?? {}), ownerApps[pro]);

// a member of a Startup org reaches its apps
await invite(`/dash/orgs/${org}`, "orgMember", "collaborator");
await accept("orgMember", inviteId("org_member_invites", "org_id", org, "orgMember"));
r = await call("GET", `/dash/apps/${orgApp}`, { token: users.orgMember.token });
check("a Startup org's member reads its app", r.status === 200, r);
r = await call("GET", "/dash", { token: users.orgMember.token });
check("GET /dash marks the Startup org paid", r.body?.orgs?.find((o) => o.id === org)?.paid === true, r.body?.orgs);
r = await call("GET", `/dash/orgs/${org}`, { token: users.owner.token });
check("org-get carries paid and the invites' expired flag", r.body?.org?.paid === true && (r.body?.invites ?? []).every((i) => typeof i.expired === "boolean") && r.body?.invites?.length > 0, r.body);
check("org apps carry their members / invites", Array.isArray(r.body?.apps?.[0]?.members) && Array.isArray(r.body?.apps?.[0]?.invites), r.body?.apps);

// an app-only member of the org's app
const appInvite = await call("POST", `/dash/apps/${orgApp}/invite/send`, { token: users.owner.token, body: { "invitee-email": users.appOnly.email, role: "collaborator" } });
check("invite an app-only member to the org app", appInvite.status === 200, appInvite);
await accept("appOnly", inviteId("app_member_invites", "app_id", orgApp, "appOnly"));
r = await call("GET", "/dash", { token: users.appOnly.token });
check("GET /dash lists the org as app-member", r.body?.orgs?.find((o) => o.id === org)?.role === "app-member", r.body?.orgs);
r = await call("GET", `/dash/orgs/${org}`, { token: users.appOnly.token });
check(
  "an app-only member reads the org without its members or invites",
  r.status === 200 && r.body?.org?.role === "app-member" && r.body?.members?.length === 0 && r.body?.invites?.length === 0 && r.body?.apps?.map((a) => a.id).includes(orgApp),
  r,
);
r = await call("POST", `/dash/orgs/${org}/rename`, { token: users.appOnly.token, body: { title: "nope" } });
check(
  "org-gated routes refuse the app-member role as invalid",
  r.status === 400 && r.body?.type === "validation-failed" && r.body?.message === "Validation failed for user-role: This is not a valid role" && r.body?.hint?.input === "app-member",
  r,
);

// pending invites: app and org, expired ones left out
await invite(`/dash/apps/${pro}`, "invitee", "admin");
await invite(`/dash/orgs/${org}`, "invitee", "collaborator");
r = await call("GET", "/dash", { token: users.invitee.token });
const pending = r.body?.invites ?? [];
const byType = Object.fromEntries(pending.map((i) => [i.type, i]));
check(
  "GET /dash lists pending app and org invites in legacy's shape",
  pending.length === 2 &&
    byType.app?.foreign_key === pro && byType.app?.title === "teams pro" && byType.app?.invitee_role === "admin" &&
    byType.org?.foreign_key === org && byType.org?.title === "teams org" && byType.org?.inviter_email === users.owner.email &&
    Object.keys(byType.org).sort().join(",") === "foreign_key,id,invitee_role,inviter_email,title,type",
  pending,
);
psql(`UPDATE org_member_invites SET sent_at = sent_at - interval '4 days' WHERE org_id = '${org}' AND invitee_email = '${users.invitee.email}'`);
r = await call("GET", "/dash", { token: users.invitee.token });
check("an expired invite leaves the pending list", (r.body?.invites ?? []).map((i) => i.type).join() === "app", r.body?.invites);

// POST /dash/apps with a personal access token (instant-cli init / platform)
const pat = await call("POST", "/dash/personal_access_tokens", { token: users.owner.token, body: { name: "teams" } });
const created = await call("POST", "/dash/apps", { token: pat.body?.data?.token, body: { id: randomUUID(), title: "made with a PAT", admin_token: randomUUID() } });
check("POST /dash/apps accepts a personal access token", created.status === 200 && created.body?.app?.creator_id === users.owner.id, created);

// an org admin who is also an app collaborator is refused an owner-only
// route with the app path's role (`(or app-role org-role)`), not the higher
const om = await call("GET", `/dash/orgs/${org}`, { token: users.owner.token });
const omId = (om.body?.members ?? []).find((m) => m.email === users.orgMember.email)?.id;
r = await call("POST", `/dash/orgs/${org}/members/update`, { token: users.owner.token, body: { id: omId, role: "admin" } });
check("promote the org member to org admin", r.status === 200, r);
r = await call("POST", `/dash/apps/${orgApp}/invite/send`, { token: users.owner.token, body: { "invitee-email": users.orgMember.email, role: "collaborator" } });
await accept("orgMember", inviteId("app_member_invites", "app_id", orgApp, "orgMember"));
r = await call("POST", `/dash/apps/${orgApp}/rename`, { token: users.orgMember.token, body: { title: "nope" } });
check("an owner-only route reports the app path's role", r.status === 400 && r.body?.type === "permission-denied" && r.body?.hint?.input === "collaborator", r);

// malformed JSON is refused before routing, like ring-json's wrap-json-body
const bad = await fetch(base + "/dash/apps", { method: "POST", headers: { Authorization: `Bearer ${users.owner.token}`, "content-type": "application/json" }, body: "{" });
const badText = await bad.text();
check("a malformed JSON body is a 400 text/plain", bad.status === 400 && badText === "Malformed JSON in request body." && /text\/plain/.test(bad.headers.get("content-type") ?? ""), { status: bad.status, badText });
const badUnknownApp = await fetch(base + `/dash/apps/${randomUUID()}/invite/send`, { method: "POST", headers: { Authorization: `Bearer ${users.owner.token}`, "content-type": "application/json" }, body: '{"a":' });
check("before the app is even looked up", badUnknownApp.status === 400 && (await badUnknownApp.text()) === "Malformed JSON in request body.", badUnknownApp.status);

// an app's own admin token still reaches it once marked for deletion
const doomedToken = randomUUID();
const doomed = await call("POST", "/dash/apps", { token: users.owner.token, body: { id: randomUUID(), title: "doomed", admin_token: doomedToken } });
const doomedId = doomed.body?.app?.id;
r = await call("DELETE", `/dash/apps/${doomedId}`, { token: users.owner.token });
check("delete the app", r.status === 200, r);
r = await call("GET", `/dash/apps/${doomedId}`, { token: doomedToken });
check("its admin token reads it with deletion_marked_at set", r.status === 200 && r.body?.app?.deletion_marked_at != null, r);
r = await call("GET", `/dash/apps/${doomedId}`, { token: users.owner.token });
check("its creator's refresh token no longer does", r.status === 400 && r.body?.type === "record-not-found", r);

if (failures) {
  console.error(`DASH TEAMS TEST FAILED: ${failures} checks`);
  process.exit(1);
}
console.log("DASH TEAMS TEST PASSED");
