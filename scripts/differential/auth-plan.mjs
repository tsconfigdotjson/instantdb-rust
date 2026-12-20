// Plan generator of fuzz-auth.mjs: the fixed prefix and the seeded random tail
// of auth actions, plus the model of the servers' auth state that the tail
// picks its users and tokens from. No server access, so the self-test
// (auth-plan.test.mjs) can build any seed's plan.
import { uuid } from "./lib.mjs";

const coerceEmail = (email) => email.trim().toLowerCase(); // both servers' email/coerce

// The auth state both servers must hold after the actions so far.
//
// A plan label (`rndU3`, `rndM4`) is not a user: the random tail reuses fresh
// emails, so two labels can name one server-side user. Everything below is
// therefore keyed on the user, and labels and tokens only point at one.
// Authfuzz seed 105790 (run 50194974977) had `rndU3` and `rndM4` on one email;
// deleting it through `rndU3`'s token left `rndM4`'s tokens "active" in the
// plan, a later verify upgraded with one, both servers had to reject it, and
// the token it should have minted was missing for the rest of the run.
export function makeAuthModel() {
  const users = []; // { id, email, guest, deleted, linkedTo }
  const labels = {}; // label -> { user, email }: email as the runner has seen it
  const tokens = {}; // label -> { user, active }
  const codes = {}; // label -> { email, spent }
  const testUsers = {}; // email -> static code (dashboard test users)

  const byEmail = (email) => users.find((u) => !u.deleted && u.email === email);
  const create = ({ id = null, email = null, guest = false }) => {
    const user = { id, email, guest, deleted: false, linkedTo: null };
    users.push(user);
    return user;
  };
  const signIn = (user, assignUser, assignToken) => {
    if (assignUser) labels[assignUser] = { user, email: user.email ?? labels[assignUser]?.email ?? null };
    if (assignToken) tokens[assignToken] = { user, active: true };
    return true;
  };
  const dropTokens = (user) => {
    for (const t of Object.values(tokens)) if (t.user === user) t.active = false;
  };
  // $users.linkedPrimaryUser is on-delete cascade
  const remove = (user) => {
    user.deleted = true;
    dropTokens(user);
    for (const u of users) if (!u.deleted && u.linkedTo === user) remove(u);
  };
  // the live user an admin route finds for these parameters
  const find = ({ by, user, token }) => {
    if (by === "refresh_token") return tokens[token]?.active ? tokens[token].user : undefined;
    const label = labels[user];
    if (!label) return undefined;
    if (by === "email") return label.email ? byEmail(label.email) : undefined;
    return by === "id" && !label.user.deleted ? label.user : undefined;
  };

  return {
    allTokens: () => Object.keys(tokens),
    activeTokens: () => Object.keys(tokens).filter((label) => tokens[label].active),
    activeUsers: () => Object.keys(labels).filter((label) => !labels[label].user.deleted),
    emailOf: (label) => labels[label].email,
    retireToken: (label) => {
      tokens[label].active = false;
    },
    code: (label, email) => {
      codes[label] = { email, spent: false };
    },
    expireCode: (label) => {
      codes[label].spent = true;
    },
    adminRefresh: ({ email, id, idLabel, assignUser, assignToken }) => {
      const existing = email
        ? byEmail(email)
        : idLabel
          ? find({ by: "id", user: idLabel })
          : users.find((u) => !u.deleted && u.id === id);
      return signIn(existing ?? create({ id, email }), assignUser, assignToken);
    },
    guest: ({ assignUser, assignToken }) => signIn(create({ guest: true }), assignUser, assignToken),
    // `code` is the static code itself, or the label of a sent one it equals
    addTestUser: (email, code) => {
      testUsers[coerceEmail(email)] = code;
    },
    removeTestUser: (email) => {
      delete testUsers[coerceEmail(email)];
    },
    // false = rejected: the guest token is resolved first, then the code. A
    // sent code works once, a test user's static code every time.
    verify: ({ email: rawEmail, codeLabel, staticCode, guestToken, assignUser, assignToken }) => {
      const email = coerceEmail(rawEmail);
      if (guestToken && !tokens[guestToken]?.active) return false;
      const code = codes[codeLabel];
      const sent = code && !code.spent && code.email === email;
      const submitted = staticCode?.trim() ?? codeLabel;
      if (!sent && (submitted === undefined || testUsers[email] !== submitted)) return false;
      if (sent) code.spent = true;
      const upgrading = guestToken && tokens[guestToken].user.guest ? tokens[guestToken].user : null;
      let user = byEmail(email);
      if (user) {
        if (upgrading) upgrading.linkedTo = user;
      } else if (upgrading) {
        // a fresh email upgrades the guest in place: same id, same tokens
        user = Object.assign(upgrading, { email, guest: false });
      } else {
        user = create({ email });
      }
      return signIn(user, assignUser, assignToken);
    },
    signOut: ({ by, user, token }) => {
      if (by === "refresh_token") {
        if (tokens[token]) tokens[token].active = false;
        return;
      }
      const found = find({ by, user });
      if (found) dropTokens(found);
    },
    deleteUser: ({ by, user, token }) => {
      const found = find({ by, user, token });
      if (found) remove(found);
    },
  };
}

// The sign-in actions where a server did not do what the plan's model said.
// The random tail is only as good as that model, so fuzz-auth fails the seed
// on any drift against legacy (the oracle) and names the action; a drift that
// only rust shows is an ordinary divergence of that action.
export function planDrift(script, outcomes) {
  const drift = [];
  script.forEach((action, i) => {
    if (action.mints === undefined) return;
    const o = outcomes[i];
    const minted = o?.status === 200 && Boolean(o.body?.user?.refresh_token);
    if (minted !== action.mints) drift.push({ name: action.name, expected: action.mints, outcome: o });
  });
  return drift;
}

// The state an action needs that no earlier action of this run produced, or
// null. (admin_code / admin_send_code name the code they are about to create.)
export function missingState(action, state) {
  for (const label of [action.tokenLabel, action.guestToken, action.token]) {
    if (label && !state.tokens[label]) return `token ${label}`;
  }
  for (const label of [action.idLabel, action.user]) {
    if (label && !state.users[label]) return `user ${label}`;
  }
  if (["verify_code", "admin_verify_code", "expire_code", "test_user_create"].includes(action.kind)) {
    if (action.codeLabel && !state.codes[action.codeLabel]) return `code ${action.codeLabel}`;
  }
  if (action.kind === "test_user_delete" && !state.testUsers[action.testUser]) return `test user ${action.testUser}`;
  return null;
}

function prng(a) {
  return () => {
    a |= 0; a = (a + 0x6d2b79f5) | 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

const addBlob = (id, label, extra = {}) => [
  "add-attr",
  {
    id,
    "forward-identity": [id, "$users", label],
    "value-type": "blob",
    cardinality: "one",
    "unique?": false,
    "index?": false,
    isUnsynced: true,
    ...extra,
  },
];

export function buildAuthPlan({ seed, rounds, mk }) {
  const rand = prng(seed * 104729 + 991);
  const pick = (arr) => arr[Math.floor(rand() * arr.length)];
  const chance = (p) => rand() < p;
  const attrIds = { username: mk(), displayName: mk(), tier: mk() };
  const fixedIds = { U1: mk(), U2: mk(), U3: mk(), U4: mk(), U5: mk() };
  const emailFor = (name) => `authfuzz-${seed}-${name}@fuzz.example`;
  const emails = {
    U1: emailFor("u1"),
    U2: emailFor("u2"),
    U3: emailFor("u3"),
    U4: emailFor("u4"),
    U5: emailFor("u5"),
    M1: emailFor("m1"),
    M2: emailFor("m2"),
    M3: emailFor("m3"),
    M4: emailFor("m4"),
    M5: emailFor("m5"),
    blocked: `authfuzz-${seed}-blocked@denied.example`,
    malformed: "not an email",
  };

  // Generated $users schema: signup extra-fields must name one of these attrs.
  const schema = [
    addBlob(attrIds.username, "username"),
    addBlob(attrIds.displayName, "displayName"),
    addBlob(attrIds.tier, "tier"),
  ];

  // Both rules are generated from the seed. Every create rule lets guests
  // (no email) and @fuzz.example signups through, so the fuzz always has real
  // tokens to exercise; @denied.example only passes when the open rule wins.
  const createRule = pick([
    "data.email == null || data.email.endsWith('@fuzz.example')",
    "newData.email == null || newData.email.endsWith('@fuzz.example')",
    "true",
    "data.username != null || data.email == null || data.email.endsWith('@fuzz.example')",
    "data.email == null || auth.email != null && auth.email.endsWith('@fuzz.example')",
  ]);
  const viewRule = pick([
    "auth.id == data.id || (data.linkedPrimaryUser != null && auth.id == data.linkedPrimaryUser)",
    "auth.id == data.id",
    "true",
    "data.email != null",
    "auth.email != null",
    "auth.id == data.id || data.email == auth.email",
    "data.username != null || auth.id == data.id",
    "false",
  ]);
  const rules = { $users: { allow: { create: createRule, view: viewRule } } };

  const script = [];
  const model = makeAuthModel();
  let seq = 0;
  let dyn = 0;

  const push = (action) => {
    script.push({ name: `${action.kind}-${seq++}`, ...action });
  };
  const { activeTokens, activeUsers } = model;
  const nextToken = () => `t${dyn++}`;
  const freshEmail = () => emailFor(`r${dyn}`);
  const validExtra = () =>
    pick([
      { username: `u${Math.floor(rand() * 1000)}` },
      { displayName: `Display ${Math.floor(rand() * 1000)}` },
      { tier: Math.floor(rand() * 5) },
      {
        username: `u${Math.floor(rand() * 1000)}`,
        displayName: `Display ${Math.floor(rand() * 1000)}`,
        tier: Math.floor(rand() * 5),
      },
    ]);

  // `mints` is the model's claim about the action: true = it signs a user in,
  // false = it is rejected, absent = no claim (malformed and denied probes,
  // which assign nothing). Checked against legacy's answers (planDrift).
  const pushSignIn = (action, mints) => push({ ...action, ...(mints === undefined ? {} : { mints }) });

  const adminRefresh = ({ email, id, idLabel, extraFields, assignUser, assignToken }) =>
    pushSignIn(
      { kind: "admin_refresh", email, id, idLabel, extraFields, assignUser, assignToken },
      assignUser ? model.adminRefresh({ email, id, idLabel, assignUser, assignToken }) : undefined,
    );
  const guest = ({ admin = false, extraFields, assignUser, assignToken }) =>
    pushSignIn(
      { kind: admin ? "admin_guest" : "guest", extraFields, assignUser, assignToken },
      assignUser ? model.guest({ assignUser, assignToken }) : undefined,
    );
  const adminCode = (email, codeLabel) => {
    push({ kind: "admin_code", email, codeLabel });
    model.code(codeLabel, email);
  };
  const adminSendCode = (email, codeLabel) => {
    push({ kind: "admin_send_code", email, codeLabel });
    model.code(codeLabel, email);
  };
  const expireCode = (codeLabel, email) => {
    push({ kind: "expire_code", codeLabel, email });
    model.expireCode(codeLabel);
  };
  // the dashboard's test-user routes; `codeLabel` makes a sent code's value the
  // static code, instead of a literal `code`
  const testUserCreate = ({ testUser, email, code, codeLabel }) => {
    push({ kind: "test_user_create", testUser, email, code, codeLabel });
    model.addTestUser(email, code ?? codeLabel);
  };
  const testUserDelete = ({ testUser, email }) => {
    push({ kind: "test_user_delete", testUser });
    model.removeTestUser(email);
  };
  const testUsersList = () => push({ kind: "test_users_list" });
  // consumes: false = a wrong code, or a signup only some create rules allow.
  // staticCode is a literalCode the model checks against the test users.
  const verify = ({
    admin = false,
    email,
    codeLabel,
    staticCode,
    literalCode = staticCode,
    guestToken,
    extraFields,
    assignUser,
    assignToken,
    consumes = true,
    name,
  }) =>
    pushSignIn(
      {
        kind: admin ? "admin_verify_code" : "verify_code",
        email,
        codeLabel,
        literalCode,
        guestToken,
        extraFields,
        assignUser,
        assignToken,
        ...(name ? { name } : {}),
      },
      (codeLabel || staticCode) && consumes
        ? model.verify({ email, codeLabel, staticCode, guestToken, assignUser, assignToken })
        : undefined,
    );
  const setCreateRule = (create) => push({ kind: "set_rules", rules: { $users: { allow: { create, view: viewRule } } } });
  const runtimeSendCode = ({ email, missingEmail = false }) => push({ kind: "runtime_send_code", email, missingEmail });
  const verifyRefresh = ({ tokenLabel, literalToken, missing = false }) =>
    push({ kind: "verify_refresh", tokenLabel, literalToken, missing });
  const runtimeSignout = ({ tokenLabel, literalToken, missingApp = false, missingToken = false }) => {
    push({ kind: "runtime_signout", tokenLabel, literalToken, missingApp, missingToken });
    if (tokenLabel && !missingApp) model.signOut({ by: "refresh_token", token: tokenLabel });
  };
  const adminSignout = ({ by, user, token, literal }) => {
    push({ kind: "admin_signout", by, user, token, literal });
    model.signOut({ by, user, token });
  };
  const usersGet = ({ by, user, token, rawQuery, none = false }) => push({ kind: "users_get", by, user, token, rawQuery, none });
  const usersDelete = ({ by, user, token, rawQuery, none = false }) => {
    push({ kind: "users_delete", by, user, token, rawQuery, none });
    model.deleteUser({ by, user, token });
  };
  // `versions` replaces the default init versions map; `noVersions` sends none
  const init = ({ tokenLabel, literalToken, admin = false, query = false, anonymous = false, name, versions, noVersions = false }) =>
    push({
      kind: "init",
      tokenLabel,
      literalToken,
      admin,
      query,
      anonymous,
      ...(name ? { name } : {}),
      ...(versions !== undefined ? { versions } : {}),
      ...(noVersions ? { noVersions } : {}),
    });

  // ---- fixed prefix: every surface, security sequence and malformed shape
  adminRefresh({
    email: emails.U1,
    id: fixedIds.U1,
    extraFields: { username: "u1", displayName: "User One", tier: 1 },
    assignUser: "U1",
    assignToken: "tU1",
  });
  verifyRefresh({ tokenLabel: "tU1" });
  usersGet({ by: "email", user: "U1" });
  usersGet({ by: "id", user: "U1" });
  usersGet({ by: "refresh_token", token: "tU1" });
  init({ tokenLabel: "tU1", query: true });

  guest({ extraFields: { username: "guest1" }, assignUser: "G1", assignToken: "tG1" });
  verifyRefresh({ tokenLabel: "tG1" });
  usersGet({ by: "refresh_token", token: "tG1" });
  init({ tokenLabel: "tG1", query: true });

  // guest upgrade with a fresh email keeps the guest id and writes new extra-fields
  adminCode(emails.M1, "cM1");
  verify({
    email: emails.M1,
    codeLabel: "cM1",
    guestToken: "tG1",
    extraFields: { username: "m1", tier: 2 },
    assignUser: "M1",
    assignToken: "tM1",
  });
  verifyRefresh({ tokenLabel: "tM1" });
  init({ tokenLabel: "tM1", query: true });

  // runtime send + an admin-read code for an existing user: a returning signup
  // ignores invalid extra-fields instead of failing
  runtimeSendCode({ email: emails.M1 });
  adminCode(emails.M1, "cM1b");
  verify({
    email: emails.M1,
    codeLabel: "cM1b",
    extraFields: { unknown: "ignored" },
    assignUser: "M1",
    assignToken: "tM1b",
  });

  // wrong then correct then reused
  adminCode(emails.M2, "cM2");
  verify({ email: emails.M2, literalCode: "000000", consumes: false });
  verify({
    email: emails.M2,
    codeLabel: "cM2",
    extraFields: { username: "m2" },
    assignUser: "M2",
    assignToken: "tM2",
  });
  verify({ email: emails.M2, codeLabel: "cM2" });

  // expired-shaped code
  adminCode(emails.M3, "cM3");
  expireCode("cM3", emails.M3);
  verify({ email: emails.M3, codeLabel: "cM3" });

  // admin send / admin verify (the admin SDK's magic-code routes)
  adminSendCode(emails.M4, "cM4");
  verify({
    admin: true,
    email: emails.M4,
    codeLabel: "cM4",
    extraFields: { username: "admin-m4" },
    assignUser: "M4",
    assignToken: "tM4",
  });
  verifyRefresh({ tokenLabel: "tM4" });
  init({ tokenLabel: "tM4", query: true });
  verify({ admin: true, email: emails.U1 });
  verify({ admin: true, email: emails.malformed, literalCode: "000000" });

  // denied-domain signup (open rule seeds allow it; gated seeds compare denial)
  adminCode(emails.blocked, "cBlocked");
  verify({ email: emails.blocked, codeLabel: "cBlocked", consumes: false });

  // existing admin user: create=false and extra-fields are ignored
  adminRefresh({ email: emails.U1, extraFields: { username: "ignored" }, assignUser: "U1", assignToken: "tU1b" });
  // new user by id only
  adminRefresh({ id: fixedIds.U2, extraFields: { username: "u2" }, assignUser: "U2", assignToken: "tU2" });
  // admin guest, then link it to an existing primary by upgrading with its email
  guest({ admin: true, assignUser: "G2", assignToken: "tG2" });
  adminCode(emails.U1, "cU1");
  verify({ email: emails.U1, codeLabel: "cU1", guestToken: "tG2", assignUser: "U1", assignToken: "tU1c" });

  // sign out by email invalidates every token for that user
  adminSignout({ by: "email", user: "U1" });
  verifyRefresh({ tokenLabel: "tU1" });
  init({ tokenLabel: "tU1" });

  // delete by refresh token deletes the user and all of its tokens
  adminRefresh({ email: emails.U3, id: fixedIds.U3, assignUser: "U3", assignToken: "tU3" });
  adminRefresh({ email: emails.U3, assignUser: "U3", assignToken: "tU3b" });
  usersDelete({ by: "refresh_token", token: "tU3b" });
  verifyRefresh({ tokenLabel: "tU3" });
  usersGet({ by: "id", user: "U3" });

  // runtime signout, then again (idempotent), and the token stays rejected
  runtimeSignout({ tokenLabel: "tU2" });
  verifyRefresh({ tokenLabel: "tU2" });
  runtimeSignout({ tokenLabel: "tU2" });

  // admin signout by id and by refresh token
  adminSignout({ by: "id", user: "M1" });
  verifyRefresh({ tokenLabel: "tM1" });
  verifyRefresh({ tokenLabel: "tM1b" });
  adminSignout({ by: "refresh_token", token: "tM2" });
  verifyRefresh({ tokenLabel: "tM2" });

  // missing / malformed parameters across the auth surface
  verifyRefresh({ literalToken: "nope" });
  verifyRefresh({ missing: true });
  usersGet({ none: true });
  usersDelete({ none: true });
  usersGet({ rawQuery: "?id=not-a-uuid" });
  usersDelete({ rawQuery: "?email=not%20an%20email" });
  usersGet({ rawQuery: "?refresh_token=nope" });
  usersGet({ rawQuery: "?foo=bar" });
  adminSignout({ by: "none" });
  adminSignout({ by: "id", literal: "nope" });
  adminSignout({ by: "email", literal: emails.malformed });
  adminSignout({ by: "refresh_token", literal: "nope" });
  adminRefresh({});
  adminRefresh({ email: emails.malformed });
  adminRefresh({ id: "not-a-uuid" });
  runtimeSignout({ tokenLabel: "tG2", missingApp: true });
  model.retireToken("tG2"); // still live on the servers, kept out of the random tail
  runtimeSignout({ missingToken: true });
  runtimeSignout({ literalToken: "nope" });
  runtimeSendCode({ email: emails.malformed });
  runtimeSendCode({ missingEmail: true });
  verify({ email: emails.U1 });
  verify({ email: emails.U1, literalCode: "nope", consumes: false });
  verify({ email: emails.malformed, literalCode: "000000", consumes: false });
  adminCode(emails.malformed, "cBadEmail");
  guest({ extraFields: { unknown: "x" } });
  guest({ admin: true, extraFields: { email: "evil@fuzz.example" } });
  adminRefresh({ email: freshEmail(), extraFields: { unknown: "x" } });
  init({ literalToken: "nope", name: "init-malformed-token" });
  init({ literalToken: uuid(), name: "init-unknown-token" });
  // init `versions` shapes: legacy's get-supported-features ignores a missing
  // map and an unparseable string (no features), but runs a non-string core
  // version through re-matches and fails the init with an untyped 500
  // (allowed-divergences.json `init-versions-non-string`)
  init({ noVersions: true, query: true, name: "init-no-versions" });
  init({ versions: { "@instantdb/core": "v1.0.66-beta.0" }, query: true, name: "init-versions-prerelease" });
  init({ versions: "v1.0.66", name: "init-versions-not-a-map" });
  init({ versions: { "@instantdb/core": 21 }, name: "init-versions-non-string" });

  // a fresh socket session still sees the generated view rule
  adminRefresh({ email: emails.U4, id: fixedIds.U4, assignUser: "U4", assignToken: "tU4" });
  init({ tokenLabel: "tU4", query: true });
  usersGet({ by: "email", user: "U4" });
  usersDelete({ by: "email", user: "U4" });
  verifyRefresh({ tokenLabel: "tU4" });
  init({ tokenLabel: "tU4" });

  // deleting a user also deletes the guests linked to it ($users
  // .linkedPrimaryUser is on-delete cascade), and legacy's `deleted` body
  // folds the cascaded guest's triples into the user's (exception
  // deletedFoldsLinkedGuests; nightly seed 104831 users_delete-154). Both
  // users carry a displayName, so the folded body can take either value.
  adminRefresh({ email: emails.U5, id: fixedIds.U5, extraFields: { displayName: "User Five" }, assignUser: "U5", assignToken: "tU5" });
  guest({ extraFields: { displayName: "Guest Five" }, assignUser: "G5", assignToken: "tG5" });
  adminCode(emails.U5, "cU5");
  verify({ email: emails.U5, codeLabel: "cU5", guestToken: "tG5", assignUser: "U5", assignToken: "tU5b" });
  usersDelete({ by: "id", user: "U5" });
  // the cascade itself is compared strictly: the guest's token is gone on both
  verifyRefresh({ tokenLabel: "tG5" });

  // a guest-upgrade token that resolves to nobody fails the verify on both
  // routes before the code is looked at: a deleted user's, a signed-out one
  // and one of a guest deleted by the cascade. The code survives all three.
  adminCode(emails.M5, "cM5");
  verify({ email: emails.M5, codeLabel: "cM5", guestToken: "tU3" });
  verify({ admin: true, email: emails.M5, codeLabel: "cM5", guestToken: "tU1" });
  verify({ email: emails.M5, codeLabel: "cM5", guestToken: "tG5" });
  verify({ email: emails.M5, codeLabel: "cM5", extraFields: { username: "m5" } });

  // ---- random tail: mixtures and repeat visits
  for (let i = 0; i < rounds; i++) {
    const r = rand();
    if (r < 0.17) {
      const label = `rndU${dyn}`;
      const token = nextToken();
      adminRefresh({ email: freshEmail(), extraFields: chance(0.65) ? validExtra() : undefined, assignUser: label, assignToken: token });
    } else if (r < 0.31) {
      const label = pick(activeUsers());
      if (!label) continue;
      const email = model.emailOf(label);
      const token = nextToken();
      adminRefresh({
        ...(email ? { email } : { idLabel: label }),
        extraFields: chance(0.5) ? validExtra() : undefined,
        assignUser: label,
        assignToken: token,
      });
    } else if (r < 0.45) {
      const label = `rndG${dyn}`;
      guest({ admin: chance(0.3), extraFields: chance(0.6) ? validExtra() : undefined, assignUser: label, assignToken: nextToken() });
    } else if (r < 0.61) {
      const label = `rndM${dyn}`;
      const email = freshEmail();
      const code = `c${dyn}`;
      const guests = activeTokens();
      const guestToken = chance(0.35) && guests.length ? pick(guests) : undefined;
      adminCode(email, code);
      verify({
        email,
        codeLabel: code,
        guestToken,
        extraFields: chance(0.65) ? validExtra() : undefined,
        assignUser: label,
        assignToken: nextToken(),
      });
    } else if (r < 0.68) {
      const email = freshEmail();
      runtimeSendCode({ email });
      if (chance(0.5)) {
        const code = `s${dyn}`;
        adminCode(email, code);
        verify({ email, codeLabel: code, extraFields: chance(0.5) ? validExtra() : undefined });
      }
    } else if (r < 0.76) {
      if (chance(0.35)) {
        const email = freshEmail();
        const code = `w${dyn}`;
        adminCode(email, code);
        verify({ email, literalCode: "000000", consumes: false });
        if (chance(0.5)) verify({ email, codeLabel: code, extraFields: chance(0.5) ? validExtra() : undefined });
      } else if (chance(0.5)) {
        const email = freshEmail();
        const code = `r${dyn}`;
        adminCode(email, code);
        verify({ email, codeLabel: code, extraFields: chance(0.5) ? validExtra() : undefined });
        verify({ email, codeLabel: code });
      } else {
        const email = freshEmail();
        const code = `e${dyn}`;
        adminCode(email, code);
        expireCode(code, email);
        verify({ email, codeLabel: code });
      }
    } else if (r < 0.84) {
      const all = model.allTokens();
      const token = all.length ? pick(all) : null;
      if (token) verifyRefresh({ tokenLabel: token });
    } else if (r < 0.88) {
      const tokens = activeTokens();
      if (tokens.length) runtimeSignout({ tokenLabel: pick(tokens) });
    } else if (r < 0.92) {
      const tokens = activeTokens();
      const by = pick(["email", "id", "refresh_token"]);
      if (by === "refresh_token") {
        if (tokens.length) adminSignout({ by, token: pick(tokens) });
      } else {
        const users = activeUsers();
        if (users.length) adminSignout({ by, user: pick(users) });
      }
    } else if (r < 0.96) {
      const by = pick(["email", "id", "refresh_token", "malformed", "missing", "unknown"]);
      if (by === "malformed") {
        (chance(0.5) ? usersGet : usersDelete)({ rawQuery: pick(["?id=nope", "?email=nope", "?refresh_token=nope"]) });
      } else if (by === "missing") {
        (chance(0.5) ? usersGet : usersDelete)({ none: true });
      } else if (by === "unknown") {
        (chance(0.5) ? usersGet : usersDelete)({ rawQuery: "?foo=bar" });
      } else if (by === "refresh_token") {
        const tokens = activeTokens();
        if (tokens.length) {
          const token = pick(tokens);
          const del = chance(0.5);
          if (del) usersDelete({ by, token });
          else usersGet({ by, token });
        }
      } else {
        const users = activeUsers();
        if (users.length) {
          const user = pick(users);
          const del = chance(0.5);
          if (del) usersDelete({ by, user });
          else usersGet({ by, user });
        }
      }
    } else {
      const tokens = activeTokens();
      if (tokens.length) init({ tokenLabel: pick(tokens), query: chance(0.5) });
    }
  }

  // ---- fixed suffix: the signup check against the code lookup. It sets its
  // own create rules, so every seed gets the same denials, and comes last so
  // the tail above still runs under the seed's rule.
  // WRONG is never a real code: both servers only use the digits 0-8.
  const WRONG = "999999";
  const closed = { new: emailFor("closed-new"), old: emailFor("closed-old"), late: emailFor("closed-late") };
  adminRefresh({ email: closed.old, assignUser: "CO", assignToken: "tCO" });
  adminCode(closed.new, "cClosedNew");
  adminCode(closed.old, "cClosedOld");
  adminCode(closed.late, "cClosedLate");
  expireCode("cClosedLate", closed.late);

  setCreateRule("false");
  // Legacy's client route checks a new email's signup before it looks the
  // code up, so these answers tell new emails from registered ones; this
  // server answers record-not-found like it does for closed.old
  // (allowed-divergences.json `signup-check-before-code-*`)
  verify({ email: closed.new, literalCode: WRONG, name: "signup-check-before-code-denied" });
  verify({ email: emailFor("closed-nocode"), literalCode: WRONG, name: "signup-check-before-code-denied-nocode" });
  verify({
    email: closed.new,
    literalCode: WRONG,
    extraFields: { unknown: "x" },
    name: "signup-check-before-code-unknown-field",
  });
  // an existing user never reaches the check, with or without extra-fields
  verify({ email: closed.old, literalCode: WRONG, name: "closed-existing-wrong-code" });
  verify({ email: closed.old, literalCode: WRONG, extraFields: { unknown: "x" }, name: "closed-existing-unknown-field" });
  // the admin route skips the rule but validates a new user's extra-fields,
  // before the code on both servers
  verify({ admin: true, email: closed.new, literalCode: WRONG, name: "closed-admin-wrong-code" });
  verify({ admin: true, email: closed.new, literalCode: WRONG, extraFields: { unknown: "x" }, name: "closed-admin-unknown-field" });
  verify({ admin: true, email: closed.new, literalCode: WRONG, extraFields: { email: "x" }, name: "closed-admin-system-field" });
  verify({ admin: true, email: closed.old, literalCode: WRONG, extraFields: { unknown: "x" }, name: "closed-admin-existing-unknown-field" });
  // the right code gets the rule's answer, an expired one too
  verify({ email: closed.new, codeLabel: "cClosedNew", consumes: false, name: "closed-valid-code" });
  verify({ email: closed.late, codeLabel: "cClosedLate", name: "closed-expired-code" });
  verify({ email: closed.old, codeLabel: "cClosedOld", assignUser: "CO", assignToken: "tCOb", name: "closed-existing-valid-code" });

  setCreateRule("data.email != null && data.email.endsWith('@fuzz.example')");
  verify({ email: closed.new, literalCode: WRONG, name: "open-wrong-code" });
  // the denied check did not burn the code
  verify({ email: closed.new, codeLabel: "cClosedNew", assignUser: "CN", assignToken: "tCN", name: "open-valid-code" });
  // legacy rolls back the delete of an expired code: still expired, not gone
  verify({ email: closed.late, codeLabel: "cClosedLate", name: "open-expired-code" });
  verify({ email: closed.late, codeLabel: "cClosedLate", name: "open-expired-code-again" });

  // ---- fixed suffix, part two: dashboard test users, whose static code signs
  // them in on both routes whenever no sent code does (legacy
  // matches-test-user?). A leading 9 keeps the static codes apart from every
  // sent one, and the modulus apart from WRONG.
  const test = { new: emailFor("test-new"), guest: emailFor("test-guest"), closed: emailFor("test-closed"), late: emailFor("test-late") };
  const codeNew = String(900000 + ((seed * 7919) % 49999));
  const codeGuest = String(950000 + ((seed * 7919) % 49998));
  verify({ email: test.new, staticCode: codeNew, name: "testuser-not-created" });
  // stored coerced, so the plain spelling below finds it
  testUserCreate({ testUser: "TN", email: ` ${test.new.toUpperCase()} `, code: codeNew });
  testUserCreate({ testUser: "TG", email: test.guest, code: codeGuest });
  testUsersList();
  // wrong codes: another one, another test user's, and one that isn't 6 long
  verify({ email: test.new, staticCode: WRONG, name: "testuser-wrong-code" });
  verify({ admin: true, email: test.new, staticCode: WRONG, name: "testuser-admin-wrong-code" });
  verify({ email: test.new, staticCode: codeGuest, name: "testuser-other-static-code" });
  verify({ email: test.new, staticCode: codeNew.slice(0, 5), name: "testuser-short-code" });
  verify({ email: closed.old, staticCode: codeNew, name: "testuser-code-for-plain-user" });
  // a send succeeds and leaves the static code alone
  runtimeSendCode({ email: test.new });
  verify({
    email: test.new,
    staticCode: codeNew,
    extraFields: { username: "tester" },
    assignUser: "TN",
    assignToken: "tTN",
    name: "testuser-signup",
  });
  init({ tokenLabel: "tTN", query: true, name: "testuser-init" });
  verify({
    email: ` ${test.new.toUpperCase()} `,
    staticCode: ` ${codeNew} `,
    assignUser: "TN",
    assignToken: "tTNb",
    name: "testuser-reuse",
  });
  verify({ admin: true, email: test.new, staticCode: codeNew, assignUser: "TN", assignToken: "tTNc", name: "testuser-admin-reuse" });
  // sent codes still work once, and still expire
  adminSendCode(test.new, "cTN");
  verify({ email: test.new, codeLabel: "cTN", assignUser: "TN", assignToken: "tTNd", name: "testuser-sent-code" });
  verify({ email: test.new, codeLabel: "cTN", name: "testuser-sent-code-again" });
  adminCode(test.new, "cTNlate");
  expireCode("cTNlate", test.new);
  verify({ email: test.new, codeLabel: "cTNlate", name: "testuser-expired-code" });
  // an expired sent code that equals the static one doesn't shadow it
  adminCode(test.late, "cTL");
  testUserCreate({ testUser: "TL", email: test.late, codeLabel: "cTL" });
  expireCode("cTL", test.late);
  verify({ email: test.late, codeLabel: "cTL", assignUser: "TL", assignToken: "tTL", name: "testuser-expired-equal-code" });
  // guests: a dead token is refused, a fresh email upgrades, a taken one links
  guest({ admin: true, assignUser: "TG1", assignToken: "tTG1" });
  guest({ admin: true, assignUser: "TG2", assignToken: "tTG2" });
  verify({ email: test.guest, staticCode: codeGuest, guestToken: "tU3", name: "testuser-dead-guest-token" });
  verify({ email: test.guest, staticCode: codeGuest, guestToken: "tTG1", assignUser: "TG", assignToken: "tTG", name: "testuser-guest-upgrade" });
  verify({
    admin: true,
    email: test.guest,
    staticCode: codeGuest,
    guestToken: "tTG2",
    assignUser: "TG",
    assignToken: "tTGb",
    name: "testuser-admin-guest-link",
  });
  // the static code proves the email, it doesn't open closed signups
  setCreateRule("false");
  testUserCreate({ testUser: "TC", email: test.closed, code: codeNew });
  verify({ email: test.closed, staticCode: codeNew, consumes: false, name: "testuser-closed-signup" });
  verify({ email: test.new, staticCode: codeNew, assignUser: "TN", assignToken: "tTNe", name: "testuser-closed-existing" });
  verify({
    admin: true,
    email: test.closed,
    staticCode: codeNew,
    extraFields: { unknown: "x" },
    consumes: false,
    name: "testuser-closed-admin-unknown-field",
  });
  verify({ admin: true, email: test.closed, staticCode: codeNew, assignUser: "TC", assignToken: "tTC", name: "testuser-closed-admin" });
  // deleting the test user retires the code, not the sessions
  testUserDelete({ testUser: "TN", email: test.new });
  testUsersList();
  verify({ email: test.new, staticCode: codeNew, name: "testuser-deleted" });
  verify({ admin: true, email: test.new, staticCode: codeNew, name: "testuser-admin-deleted" });
  verifyRefresh({ tokenLabel: "tTNe" });

  return { schema, rules, script };
}
