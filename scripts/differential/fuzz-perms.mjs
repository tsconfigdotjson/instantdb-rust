// Permissions + concurrency fuzz layer (issue #45): the seeded tx / query
// grammar of fuzz.mjs, run under generated permission rules by several
// sessions at once — a guest, two signed-in users and an admin — with
// long-lived subscriptions. Compared across servers:
//   - every transact outcome (ok, or the error type) and every one-shot
//     query result / error type, per session;
//   - at checkpoints (after the stream settles), each session's folded
//     subscription state, i.e. what the client computes from its
//     add-query-ok / refresh-ok frames, plus the refresh errors it got;
//   - bursts: transacts from several sessions (disjoint entities, so the
//     outcome can't depend on their order) and transact / add-query /
//     transact on one session sent without waiting, which exercises the
//     per-session scheduler (#44); compared by outcome and settled state;
//   - the admin SDK's impersonated HTTP path: /admin/query and
//     /admin/transact with as-guest / as-email / as-token, compared by
//     status, error type + message, object-tree result (nested links
//     included) and transact outcome, under the same rules and data;
//   - page walks under the view / field rules: each page's real pageInfo
//     cursor fed into the next request, every page's rows and page-info
//     compared on the socket, over impersonated /admin/query and (separate
//     walks) /admin/subscribe-query, plus subscriptions to a cursor's page
//     compared settled at the checkpoints.
//
// Rules are generated from the seed (view / create / update / delete per
// namespace, binds, field rules, ruleParams, and auth / data.ref / auth.ref /
// request.* expressions) and written to both databases before the script
// runs.
//
// Usage: node fuzz-perms.mjs <app-id-legacy> <app-id-rust> <admin-token> [seed] [rounds]
// Env: LEGACY_URL, RUST_URL, LEGACY_DATABASE_URL, RUST_DATABASE_URL

import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  canon,
  connect,
  connectSse,
  describeAllowVerdict,
  DIVERGENCE_PREFIXES,
  excuseCheckpointSubs,
  legacyCancelledRefresh,
  loadAllowlist,
  maskStringOrderFlags,
  maskStringOrderResult,
  makeIdFactory,
  normalize,
  pagedDisjunctOnly,
  projectAnyResult,
  projectTree,
  psql,
  reaskStrayQuery,
  settle,
  stripDivertedSubs,
  uuid,
} from "./lib.mjs";
import { hollowTriples, withoutFields } from "./fuzz-exceptions.mjs";

const here = path.dirname(fileURLToPath(import.meta.url));

const appIdLegacy = process.argv[2];
const appIdRust = process.argv[3];
const adminToken = process.argv[4];
const seed = Number(process.argv[5] ?? 7);
const rounds = Number(process.argv[6] ?? 120);
if (!appIdLegacy || !appIdRust || !adminToken)
  throw new Error("usage: node fuzz-perms.mjs <app-id-legacy> <app-id-rust> <admin-token> [seed] [rounds]");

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

// legacy evicts its rule cache off the WAL feed
const RULES_SETTLE_MS = 1500;
// a checkpoint waits for the frame stream to go quiet this long. Legacy's
// invalidator and this server's refresh worker both do real work after the
// last ack, and four seeds share one server in CI; a shorter window records
// a subscription before its pending refresh lands.
const CHECKPOINT_QUIET_MS = 3000;
// how long a legacy probe that disagreed with everything waits to ask again
const LEGACY_RESETTLE_MS = 2000;
// a checkpoint whose fresh probes already see newer data than the session
// waits once more and snapshots again, so a refresh that lands during the
// probes is folded into the compared state instead of failing the run
const CHECKPOINT_RESETTLE_MS = 3000;
const SESSIONS = ["G", "U1", "U2", "ADM"];
const IMPERSONATIONS = ["G", "U1", "U2"];
const EMAILS = { U1: "u1@fuzz.example", U2: "u2@fuzz.example" };
// request.* bindings on both transports: the same two headers ride on the ws
// upgrade and every impersonated /admin request, as a browser / proxy would
// send them. Legacy reads request.ip from the second-to-last x-forwarded-for
// hop (util/http.clj:95-105), so the value is the first here.
const REQUEST_HEADERS = { origin: "https://fuzz.example", "x-forwarded-for": "10.0.0.1, 10.0.0.2" };

function prng(a) {
  return () => {
    a |= 0; a = (a + 0x6d2b79f5) | 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

const blob = (id, ns, label, extra = {}) => [
  "add-attr",
  { id, "forward-identity": [id, ns, label], "value-type": "blob", cardinality: "one", "unique?": false, "index?": false, isUnsynced: true, ...extra },
];

function buildScript() {
  const rand = prng(seed * 7919 + 13);
  const pick = (arr) => arr[Math.floor(rand() * arr.length)];
  const chance = (p) => rand() < p;
  // The field-rule / pagination shapes draw from a second stream, so every
  // seed's original rules, transacts and queries (and the regression slots
  // pinned on them, e.g. seed 17 op 336 / seed 9 op 73) keep their
  // trajectory; the new ops are read-only or only add subscriptions.
  const rand2 = prng(seed * 104729 + 71);
  const pick2 = (arr) => arr[Math.floor(rand2() * arr.length)];
  const chance2 = (p) => rand2() < p;
  // mixed ids: sequential ones make legacy's datalog cache confuse two
  // queries whose id sets hash alike (lib.mjs makeIdFactory, seed 108500)
  const mk = makeIdFactory(appIdLegacy, { mixed: true });
  const NS = "pz";
  const OWNER = "pzowner";
  const attrs = {
    id: mk(),
    p1: mk(), p2: mk(), p3: mk(),
    tnum: mk(), tstr: mk(),
    owner: mk(), ownerRev: mk(),
    ownerId: mk(), ownerName: mk(),
    creator: mk(), creatorRev: mk(),
  };
  const entities = Array.from({ length: 10 }, () => mk());
  const owners = Array.from({ length: 3 }, () => mk());
  // never touched by the script: a visible owner/linked entity for a nested
  // link whose child rows are guaranteed, and a visible entity with no owner
  // for the empty-nested-link probe.
  const visibleOwner = mk();
  const visibleEntity = mk();
  // an owner with no items, for the empty reverse link (the shape legacy's
  // permission filter drops; rule-wheres.mjs pins the same bug)
  const emptyOwner = mk();
  // written by the hollow-link probe alone, the script's last op
  const linkOnlyEntity = mk();
  const names = ["ann", "bob", "cy"];
  const values = ["a", "b", "c", 1, true, null, EMAILS.U1, EMAILS.U2, "x"];
  const nums = [0, 1, 7, 49, 51, -3];
  const strs = ["alpha", "beta", "gamma", "Zed"];

  // ---- rules
  const bind = [
    "isMine", "auth.email != null && data.p2 == auth.email",
    "isOwned", "size(auth.ref('$user.pzOwned.id')) > 0",
  ];
  // The visibleOwner / visibleEntity / emptyOwner disjuncts keep the two
  // nested-link probes meaningful whatever the generated view rule says.
  const rules = {
    [NS]: {
      bind,
      allow: {
        view: `${pick([
          "true",
          "auth.id != null",
          "data.p1 != 'b'",
          "data.tnum == null || data.tnum < 50",
          "isMine || data.tstr == 'alpha'",
          "data.p2 == auth.email",
          "ruleParams.k == 1 || auth.id != null",
          "isMine || data.owner != null",
          "isOwned || data.p1 == 'a'",
          "'ann' in data.ref('owner.name')",
          "size(data.ref('owner.id')) > 0",
          "size(auth.ref('$user.pzOwned.id')) > 0",
          "request.origin == 'https://fuzz.example'",
          "request.ip == '10.0.0.1' && auth.id != null",
          "request.time > timestamp('2000-01-01T00:00:00Z')",
        ])} || data.id == '${visibleEntity}'`,
        create: pick(["true", "auth.id != null", "newData.p1 != 'c'", "false", "newData.p2 == auth.email", "request.origin == 'https://fuzz.example'"]),
        update: pick([
          "true",
          "auth.id != null",
          "isMine",
          "newData.p1 != 'c'",
          "false",
          "data.tnum == null || newData.tnum == null || newData.tnum >= data.tnum",
          "'ann' in data.ref('owner.name')",
          "request.origin == 'https://fuzz.example' || auth.id != null",
          "request.ip == '10.0.0.1'",
        ]),
        delete: pick(["true", "auth.id != null", "isMine", "false", "data.tstr != 'Zed'", "size(data.ref('owner.id')) == 0", "request.origin == 'https://fuzz.example'"]),
      },
    },
    [OWNER]: {
      allow: {
        view: `${pick(["true", "data.name != 'cy'", "auth.id != null", "false", "request.origin == 'https://fuzz.example'"])} || data.id == '${visibleOwner}' || data.id == '${emptyOwner}'`,
        create: "true",
        update: "true",
        delete: "true",
      },
    },
  };
  const fields = {};
  if (chance(0.5)) fields.p3 = pick(["auth.id != null", "false", "data.p1 == 'a'", "'ann' in data.ref('owner.name')"]);
  if (chance(0.4)) fields.tstr = pick(["data.tnum == null || data.tnum > 0", "isMine", "request.origin == 'https://fuzz.example'"]);
  // Field rules on more labels, from the second stream (rand2, below): the
  // link label (hides the link triple, so nested owner rows and `owner.name`
  // where rows go with it), the linked namespace's `name` (hidden under a
  // nested form and inside an `owner.name` where row), and p3 programs that
  // read ruleParams / auth.ref. A seed always gets at least one field rule.
  // (the visibleEntity disjunct keeps its owner link, so the nested-link
  // admin probe below always has a child row, as for the view rules)
  if (chance2(0.3)) fields.owner = `${pick2(["auth.id != null", "data.p1 != 'c'", "isMine", "ruleParams.k == 1"])} || data.id == '${visibleEntity}'`;
  if (!fields.p3 && chance2(0.3)) fields.p3 = pick2(["ruleParams.k == 1", "size(auth.ref('$user.pzOwned.id')) > 0", "data.tnum == null || data.tnum != 7"]);
  const ownerFields = {};
  // (the pinned owners keep their name, so the nested-link and empty-nested
  // probes' pinned results stay whole)
  if (chance2(0.35)) {
    ownerFields.name = `${pick2(["auth.id != null", "data.name != 'bob'", "data.name != 'ann' || auth.email == 'u1@fuzz.example'"])} || data.id == '${visibleOwner}' || data.id == '${emptyOwner}'`;
  }
  if (!Object.keys(fields).length && !ownerFields.name) {
    if (chance2(0.5)) fields.tstr = pick2(["data.tnum == null || data.tnum > 0", "isMine"]);
    else fields.p3 = pick2(["auth.id != null", "'ann' in data.ref('owner.name')"]);
  }
  if (Object.keys(fields).length) rules[NS].fields = fields;
  if (ownerFields.name) rules[OWNER].fields = ownerFields;

  const schema = [
    blob(attrs.id, NS, "id", { "unique?": true, "index?": true }),
    blob(attrs.p1, NS, "p1"),
    blob(attrs.p2, NS, "p2"),
    blob(attrs.p3, NS, "p3"),
    blob(attrs.tnum, NS, "tnum", { "index?": true, "checked-data-type": "number" }),
    blob(attrs.tstr, NS, "tstr", { "index?": true, "checked-data-type": "string" }),
    blob(attrs.ownerId, OWNER, "id", { "unique?": true, "index?": true }),
    blob(attrs.ownerName, OWNER, "name", { "index?": true, "checked-data-type": "string" }),
    [
      "add-attr",
      {
        id: attrs.owner,
        "forward-identity": [attrs.owner, NS, "owner"],
        "reverse-identity": [attrs.ownerRev, OWNER, "items"],
        "value-type": "ref",
        cardinality: "one",
        "unique?": false,
        "index?": false,
        isUnsynced: true,
      },
    ],
    [
      "add-attr",
      {
        id: attrs.creator,
        "forward-identity": [attrs.creator, NS, "creator"],
        "reverse-identity": [attrs.creatorRev, "$users", "pzOwned"],
        "value-type": "ref",
        cardinality: "one",
        "unique?": false,
        "index?": false,
        isUnsynced: true,
      },
    ],
  ];
  const seedData = [
    ...owners.flatMap((o, i) => [
      ["add-triple", o, attrs.ownerId, o],
      ["add-triple", o, attrs.ownerName, names[i]],
    ]),
    ...entities.slice(0, 6).flatMap((e) => [
      ["add-triple", e, attrs.id, e],
      ["add-triple", e, attrs.p1, pick(["a", "b", "c"])],
      ["add-triple", e, attrs.p2, pick([EMAILS.U1, EMAILS.U2, "x"])],
      ["add-triple", e, attrs.tnum, pick(nums)],
      ["add-triple", e, attrs.tstr, pick(strs)],
      ...(chance(0.6) ? [["add-triple", e, attrs.owner, pick(owners)]] : []),
    ]),
    ["add-triple", visibleOwner, attrs.ownerId, visibleOwner],
    ["add-triple", visibleOwner, attrs.ownerName, "vee"],
    ["add-triple", visibleEntity, attrs.id, visibleEntity],
    ["add-triple", visibleEntity, attrs.p1, "a"],
    ["add-triple", visibleEntity, attrs.owner, visibleOwner],
    ["add-triple", emptyOwner, attrs.ownerId, emptyOwner],
    ["add-triple", emptyOwner, attrs.ownerName, "empty"],
  ];

  const txSteps = (e) => {
    const n = 1 + Math.floor(rand() * 3);
    const steps = [];
    for (let j = 0; j < n; j++) {
      const k = rand();
      if (k < 0.35) {
        steps.push(["add-triple", e, attrs.id, e]);
        steps.push(["add-triple", e, pick([attrs.p1, attrs.p2, attrs.p3]), pick(values)]);
      } else if (k < 0.55) {
        steps.push(["add-triple", e, attrs.id, e]);
        steps.push(["add-triple", e, attrs.tnum, pick(nums)]);
        if (chance(0.5)) steps.push(["add-triple", e, attrs.tstr, pick(strs)]);
      } else if (k < 0.65) {
        steps.push(["add-triple", e, attrs.id, e]);
        steps.push(["deep-merge-triple", e, attrs.p3, { [`k${Math.floor(rand() * 2)}`]: pick(values) }]);
      } else if (k < 0.75) {
        steps.push(chance(0.7) ? ["add-triple", e, attrs.owner, pick(owners)] : ["retract-triple", e, attrs.owner, pick(owners)]);
      } else if (k < 0.82) {
        steps.push(["add-triple", e, attrs.id, e, { mode: pick(["create", "update"]) }]);
        steps.push(["add-triple", e, attrs.p1, pick(values)]);
      } else if (k < 0.9) {
        steps.push(["retract-triple", e, pick([attrs.p1, attrs.p2, attrs.p3]), pick(values)]);
      } else {
        steps.push(["delete-entity", e, NS]);
      }
    }
    if (chance(0.08)) steps.push(["rule-params", e, NS, { k: Math.floor(rand() * 2) }]);
    return steps;
  };

  const randomQuery = (admin = false) => {
    const opts = {};
    const q = rand();
    if (q < 0.15) opts.where = { p1: pick(["a", "b", "c"]) };
    else if (q < 0.27) opts.where = { tnum: { [pick(["$gt", "$lt", "$gte"])]: pick(nums) } };
    else if (q < 0.35) opts.where = { tstr: { $in: [pick(strs), pick(strs)] } };
    else if (q < 0.43) opts.where = { "owner.name": pick(names) };
    else if (q < 0.5) opts.where = { or: [{ tnum: { $gt: pick(nums) } }, { "owner.name": pick(names) }] };
    else if (q < 0.55) opts.where = { p2: { $not: EMAILS.U1 } };
    else if (q < 0.6) opts.where = { owner: { $isNull: pick([true, false]) } };
    // where clauses on fields a field rule may hide (p3, the linked name
    // through a possibly hidden `owner` link): their where rows are dropped
    // whole, and a form left without where rows loses every entity
    // (instaql.clj permissioned-node)
    if (chance2(0.12)) {
      opts.where = pick2([
        { p3: pick2(["a", 1, true]) },
        { p3: { $isNull: pick2([true, false]) } },
        { "owner.name": pick2(names), p3: { $isNull: false } },
        { tstr: pick2(strs) },
      ]);
    }
    if (chance(0.3)) opts.fields = pick([["p1"], ["tnum", "tstr"], ["p3", "owner"], ["p2"]]);
    if (chance(0.25)) {
      // no serverCreatedAt: a burst creates entities in concurrent
      // transacts, whose creation order is arbitrary on either server
      // (fuzz.mjs covers serverCreatedAt pages, one session at a time)
      // admin queries order by the unique id, so no tie can pick a different
      // page on the two servers
      opts.order = { [admin ? "id" : pick(["tnum", "tstr"])]: pick(["asc", "desc"]) };
      opts.limit = 1 + Math.floor(rand() * 4);
    }
    // legacy's top-level `or` keeps one where row per entity, and its admin
    // object tree exposes only that branch's triples (the same artifact
    // `project` drops for paginated socket queries). The admin comparison
    // can't recover the other branch's triples, so use one branch for admin
    // queries; the socket grammar still fuzzes top-level `or`.
    if (admin && opts.where?.or) opts.where = pick(opts.where.or);
    const form = Object.keys(opts).length ? { $: opts } : {};
    if (!admin && chance(0.3)) form.owner = chance(0.5) ? {} : { $: { fields: ["name"] } };
    // a nested where on the linked name (hidden by a pzowner field rule)
    if (!admin && form.owner && chance2(0.25)) form.owner = { $: { where: { name: pick2(names) } } };
    const root = !admin && chance(0.15)
      ? { [OWNER]: { items: chance(0.5) ? {} : { $: { where: { tnum: { $gt: 0 } } } } } }
      : { [NS]: form };
    // the reverse link's child rows under p3 / tstr field rules
    if (root[OWNER] && chance2(0.4)) {
      root[OWNER].items = pick2([{ $: { where: { p3: { $isNull: false } } } }, { $: { fields: ["p3", "tstr"] } }, { $: { where: { tstr: pick2(strs) } } }]);
    }
    if (chance(0.1)) root.$$ruleParams = { k: 1 };
    return root;
  };

  // Admin steps are the SDK's /admin/transact grammar (create / update /
  // merge / link / unlink / delete / ruleParams), not the socket tx-steps.
  const adminTxSteps = (e) => {
    const k = rand();
    let steps;
    if (k < 0.26) {
      steps = [["update", NS, e, { p1: pick(values), ...(chance(0.5) ? { tnum: pick(nums) } : {}) }]];
    } else if (k < 0.4) {
      steps = [["create", NS, e, { p1: pick(values), p2: pick([EMAILS.U1, EMAILS.U2, "x"]) }]];
    } else if (k < 0.5) {
      steps = [["merge", NS, e, { p3: { [`k${Math.floor(rand() * 2)}`]: pick(values) } }]];
    } else if (k < 0.62) {
      steps = [["link", NS, e, { owner: pick(owners) }]];
    } else if (k < 0.72) {
      steps = [["unlink", NS, e, { owner: pick(owners) }]];
    } else if (k < 0.82) {
      steps = [["delete", NS, e]];
    } else if (k < 0.92) {
      steps = [["update", OWNER, pick(owners), { name: pick(names) }]];
    } else {
      steps = [["create", NS, e, { p1: pick(values) }]];
    }
    if (chance(0.12)) steps.push(["ruleParams", NS, e, { k: pick([0, 1]) }]);
    return steps;
  };

  // A nested link with a child row that the generated view rules cannot hide
  // (visibleOwner / visibleEntity are pinned in the rules above), plus the
  // deliberately empty nested link run separately at the end.
  const adminQuery = () =>
    chance(0.5)
      ? chance(0.5)
        ? { [NS]: { $: { where: { "owner.id": visibleOwner } }, owner: {} } }
        : { [OWNER]: { $: { where: { id: visibleOwner } }, items: {} } }
      : randomQuery(true);

  // Page walks under the generated view / field rules. Legacy pages in SQL
  // and filters afterwards (permissioned-node): a page can come back with
  // fewer rows than asked (or none), its start / end cursors are the first /
  // last rows whose cursor triple (the order attr's) is viewable, and
  // has-next / has-previous stay as the unfiltered page computed them. Every
  // page's rows and whole page-info are compared, and each page's real
  // cursor is fed into the next request. The first walks rotate through the
  // order keys (number with ties, string, the unique id) and modifiers;
  // later walks randomize. No serverCreatedAt: bursts create entities in
  // concurrent transacts (see randomQuery).
  let walkNo = 0;
  const pageWhere = () =>
    pick2([
      null,
      null,
      { tnum: { [pick2(["$gt", "$lt", "$gte"])]: pick2(nums) } },
      { p1: pick2(["a", "b", "c"]) },
      { "owner.name": pick2(names) },
      { p3: { $isNull: false } },
      { tstr: { $in: [pick2(strs), pick2(strs)] } },
      { p2: { $not: EMAILS.U1 } },
    ]);
  const pageSpec = () => {
    const n = walkNo++;
    const key = n < 3 ? ["tnum", "id", "tstr"][n] : pick2(["tnum", "tnum", "tstr", "id"]);
    const modifier = n < 3 ? ["limit", "last", "first"][n] : pick2(["limit", "first", "last"]);
    const backwards = modifier === "last";
    return {
      ns: NS,
      key,
      dir: n < 2 ? ["asc", "desc"][n] : pick2(["asc", "desc"]),
      size: 1 + Math.floor(rand2() * 3),
      modifier,
      backwards,
      // offset only on the first page of a limit walk, like fuzz.mjs
      offset: modifier === "limit" && chance2(0.35) ? 1 + Math.floor(rand2() * 2) : 0,
      where: pageWhere(),
      fields: chance2(0.3) ? pick2([["p1"], ["tnum", "tstr"], ["p3", "owner"]]) : null,
      // socket pages only: admin pages leave the nested link out (an empty
      // nested link is legacy's documented admin key-drop, probed apart)
      nested: chance2(0.4) ? pick2([{}, { $: { fields: ["name"] } }]) : null,
      inclusive: chance2(0.3),
      ruleParams: chance2(0.15) ? { k: pick2([0, 1]) } : null,
    };
  };
  const pageSubs = Object.fromEntries(SESSIONS.map((s) => [s, 0]));

  const script = [];
  const subs = Object.fromEntries(SESSIONS.map((s) => [s, []]));
  const userSession = () => pick(["G", "U1", "U2", "G", "U1", "U2", "ADM"]);
  for (let i = 0; i < rounds; i++) {
    const r = rand();
    if (r < 0.42) {
      script.push({ kind: "tx", session: userSession(), steps: txSteps(pick(entities)) });
    } else if (r < 0.64) {
      script.push({ kind: "query", session: userSession(), q: randomQuery() });
    } else if (r < 0.76) {
      const s = userSession();
      if (subs[s].length < 4) {
        const q = randomQuery();
        if (!subs[s].some((x) => canon(x) === canon(q))) {
          subs[s].push(q);
          script.push({ kind: "subscribe", session: s, q });
        }
      }
    } else if (r < 0.8) {
      const s = pick(SESSIONS);
      if (subs[s].length) {
        const q = subs[s].splice(Math.floor(rand() * subs[s].length), 1)[0];
        script.push({ kind: "unsubscribe", session: s, q });
      }
    } else if (r < 0.9) {
      // several sessions transact at once, on disjoint entities
      const pool = [...entities];
      const ops = ["G", "U1", "U2"].filter(() => chance(0.8)).map((s) => {
        const e = pool.splice(Math.floor(rand() * pool.length), 1)[0];
        return { session: s, steps: txSteps(e) };
      });
      if (ops.length) script.push({ kind: "burst", ops });
    } else if (r < 0.95) {
      // transact / add-query / transact on one session, unawaited
      const s = pick(["U1", "U2"]);
      const [e1, e2] = [pick(entities.slice(0, 5)), pick(entities.slice(5))];
      const q = randomQuery();
      const subscribe = subs[s].length < 4 && !subs[s].some((x) => canon(x) === canon(q));
      if (subscribe) subs[s].push(q);
      script.push({ kind: "session-burst", session: s, first: txSteps(e1), q, subscribe, second: txSteps(e2) });
    } else {
      script.push({ kind: "checkpoint" });
    }
    // the pagination ops, from the second stream: a page walk on a socket
    // session (each page also asked over impersonated /admin/query), a walk
    // over impersonated /admin/subscribe-query (the only admin surface with
    // page-info), and a subscription to the page a real cursor points at,
    // compared settled at every later checkpoint as writes move entities in
    // and out of view
    const w = rand2();
    if (w < 0.06) {
      script.push({ kind: "page-walk", session: pick2(["G", "U1", "U2", "G", "U1", "U2", "ADM"]), walk: pageSpec() });
    } else if (w < 0.09) {
      script.push({ kind: "admin-sse-walk", session: pick2(IMPERSONATIONS), walk: pageSpec() });
    } else if (w < 0.12) {
      const s = pick2(["G", "U1", "U2", "G", "U1", "U2", "ADM"]);
      const walk = pageSpec();
      if (pageSubs[s] < 2) {
        pageSubs[s]++;
        script.push({ kind: "page-subscribe", session: s, walk });
      }
    }
    if (i % 6 === 5) script.push({ kind: "checkpoint" });
    // one impersonated admin HTTP query + transact per few rounds, rotating
    // through as-guest / as-email / as-token
    if (i % 5 === 4) {
      script.push({ kind: "admin-query", session: pick(IMPERSONATIONS), q: adminQuery() });
      script.push({ kind: "admin-transact", session: pick(IMPERSONATIONS), steps: adminTxSteps(pick(entities)) });
    }
  }
  script.push({ kind: "checkpoint" });
  for (const s of SESSIONS) script.push({ kind: "query", session: s, q: { [NS]: { owner: {} } } });
  // The documented legacy bug: a nested link with no viewable rows loses its
  // key, while the same admin query answers `[]`. Run it for every
  // impersonation and pin both sides in allowed-divergences.json.
  for (const s of IMPERSONATIONS) {
    script.push({ kind: "empty-nested", session: s, q: { [OWNER]: { $: { where: { id: emptyOwner } }, items: {} } } });
  }
  // The other documented legacy bug, on every seed (seed 111460 op 148 met it
  // by chance): an entity a link step alone made loses its nested links under
  // a `fields` projection (fuzz-exceptions.mjs hollowTriples). Last, because
  // it gives emptyOwner an item. Only this entity matches the where.
  script.push({
    kind: "hollow-link",
    session: "ADM",
    steps: [["add-triple", linkOnlyEntity, attrs.owner, emptyOwner]],
    q: { [NS]: { $: { where: { "owner.name": "empty" }, fields: ["tnum", "tstr"] }, owner: { $: { fields: ["name"] } } } },
  });
  // what hollowTriples needs to know of the schema
  const { id, p1, p2, p3, tnum, tstr, owner } = attrs;
  const hollowSchema = { links: { [NS]: { owner } }, fields: { [NS]: { id, p1, p2, p3, tnum, tstr, owner } } };
  // the attrs a where path reads, by path (see project below)
  const pathAttrs = {
    p1: [attrs.p1], p2: [attrs.p2], p3: [attrs.p3], tnum: [attrs.tnum], tstr: [attrs.tstr],
    owner: [attrs.owner], "owner.name": [attrs.owner, attrs.ownerName],
  };
  // where paths whose final attr is indexed (see the schema above): legacy's
  // `$not` coercion adds no `$isNull` branch for the full path there
  const indexedPaths = ["id", "tnum", "tstr", "owner.id", "owner.name"];
  const linkUsers = (users) => [
    ["add-triple", entities[2], attrs.creator, users.U1.id],
    ["add-triple", entities[3], attrs.creator, users.U2.id],
  ];
  return { rules, schema, seedData, script, pathAttrs, indexedPaths, hollowSchema, linkUsers };
}

async function mintUser(url, appId, email) {
  const resp = await fetch(`${url}/admin/refresh_tokens`, {
    method: "POST",
    headers: { "content-type": "application/json", "app-id": appId, authorization: `Bearer ${adminToken}` },
    body: JSON.stringify({ email }),
  });
  const body = await resp.json();
  const user = body?.user;
  if (!user?.refresh_token || !user?.id) throw new Error(`no user for ${email}: ${JSON.stringify(body).slice(0, 300)}`);
  return { token: user.refresh_token, id: user.id };
}

// A paginated form keeps one where row per entity, and for an entity that
// matches several disjuncts (an explicit `or`, or the `or` legacy coerces a
// `$not` into) which row survives is up to legacy's query plan: the triples
// only such a row carries are compared on neither server (lib.mjs
// pagedDisjunctOnly; fuzz-perms seed 108282 op 473).
function project(plan, q, result) {
  const projected = projectAnyResult(result);
  if (!Array.isArray(projected?.triples)) return projected;
  const keep = pagedDisjunctOnly(q?.pz, plan.pathAttrs, plan.indexedPaths, "owner");
  return keep ? { ...projected, triples: projected.triples.filter(keep) } : projected;
}

// One page request of a generated walk: the order, page size, the first
// page's offset, the cursor this server returned for the previous page (sent
// back raw: its fourth slot is the server-local triple timestamp, compared
// normalized), the inclusive flag of the boundary probe, and the walk's where
// / fields / ruleParams. `nested` is left out of admin pages.
function pageForm(w, cursor, first, { inclusive = false, nested = true } = {}) {
  const $ = { order: { [w.key]: w.dir } };
  $[w.modifier] = w.size;
  if (first && w.offset > 0) $.offset = w.offset;
  if (cursor) $[w.backwards ? "before" : "after"] = cursor;
  if (inclusive) $[w.backwards ? "beforeInclusive" : "afterInclusive"] = true;
  if (w.where) $.where = w.where;
  if (w.fields) $.fields = w.fields;
  const q = { [w.ns]: { $, ...(nested && w.nested ? { owner: w.nested } : {}) } };
  if (w.ruleParams) q.$$ruleParams = w.ruleParams;
  return q;
}
// the cursor a page hands to the next one, and whether there is a next one.
// A string-order walk follows the cursor alone: legacy's has-next /
// has-previous flags there can contradict the page (stringOrderFlagBranches in lib.mjs), and
// a walk that stopped on them would diverge in length; it ends on a page
// with no (viewable) rows, i.e. no cursor, or at MAX_WALK_PAGES.
function nextPage(w, info) {
  const more = w.backwards ? info?.["has-previous-page?"] : info?.["has-next-page?"];
  const next = w.backwards ? info?.["start-cursor"] : info?.["end-cursor"];
  if (w.key === "tstr") return next ?? null;
  return more && next ? next : null;
}
const MAX_WALK_PAGES = 6;
const ADMIN_VERSIONS = { "@instantdb/admin": "v0.22.0", "@instantdb/core": "v0.22.0" };
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
// An admin object tree whose top-level order is the page's: top-level arrays
// keep their order, nested arrays are sorted (projectTree).
const pageTree = (body) =>
  Object.fromEntries(Object.entries(body ?? {}).map(([k, v]) => [k, Array.isArray(v) ? v.map((x) => projectTree(x, false)) : projectTree(v, false)]));

const errView = (m) => ({ type: m.type, status: m.status });
// the message of each folded refresh error, kept beside the compared
// {type, status} entry: only legacyCancelledRefresh reads it, to tell legacy's
// cancelled-shared-computation 500s from any other refresh error
const refreshErrorMessage = new WeakMap();

// witnessAsk: for rust, the (op -> [[session, key]]) set legacy asked an
// uncached witness for at its checkpoints; null on the legacy run
async function runOn(serverName, plan, witnessAsk = null) {
  const { url, db, appId } = SERVERS[serverName];
  psql(db, `INSERT INTO rules (app_id, code) VALUES ('${appId}', $rules$${JSON.stringify(plan.rules)}$rules$::jsonb) ON CONFLICT (app_id) DO UPDATE SET code = EXCLUDED.code`);
  await new Promise((r) => setTimeout(r, RULES_SETTLE_MS));

  // one user per impersonated email, minted once and reused by the socket
  // sessions, the fresh probes and the admin HTTP as-email / as-token calls
  const users = {};
  for (const s of ["U1", "U2"]) users[s] = await mintUser(url, appId, EMAILS[s]);
  const impersonationHeaders = {
    G: { "as-guest": "true" },
    U1: { "as-email": EMAILS.U1 },
    U2: { "as-token": users.U2.token },
  };

  const conns = {};
  // at every one-shot query and checkpoint the same question is also asked
  // on a brand-new connection with the session's auth, so a result the
  // session was served can be told apart from what the server holds at that
  // moment (legacy caches datalog results per session, so the probe can't
  // be a long-lived connection either)
  const open = async (s, tag) => {
    const c = connect(url, appId, `${serverName}:pz:${s}${tag}`, REQUEST_HEADERS);
    await c.open;
    const init = { "client-event-id": uuid(), op: "init", "app-id": appId, versions: { "@instantdb/core": "v0.21.0" } };
    if (s === "ADM") init["__admin-token"] = adminToken;
    if (users[s]) init["refresh-token"] = users[s].token;
    c.send(init);
    const ok = await c.waitFor((m) => m.op === "init-ok" || m.op === "error");
    if (ok.op !== "init-ok") throw new Error(`[${serverName}] init ${s}${tag} failed: ${JSON.stringify(ok).slice(0, 400)}`);
    return c;
  };
  for (const s of SESSIONS) {
    conns[s] = await open(s, "");
  }
  const all = Object.values(conns);
  // legacy shares datalog results across sessions (reactive/query.clj
  // datalog-query-reactive!), so a new connection asking the same query can
  // still be handed a cached result; the probe asks an equivalent one that
  // compiles to a different datalog query: every top-level form also
  // requires `id` to be present, which every entity with an id triple
  // satisfies (the forms without a where scan the id attr anyway). The id
  // must also differ from a fresh random uuid: a variant asked at an earlier
  // checkpoint is itself in legacy's shared cache, and a stale entry there
  // would be served to the probe too.
  const variant = (q) =>
    Object.fromEntries(
      Object.entries(q).map(([k, form]) => {
        if (k.startsWith("$$")) return [k, form];
        const opts = { ...(form.$ ?? {}) };
        const idCond = { and: [{ id: { $isNull: false } }, { id: { $ne: uuid() } }] };
        opts.where = opts.where ? { and: [opts.where, idCond] } : idCond;
        return [k, { ...form, $: opts }];
      }),
    );
  // the answer to `q` on a new connection, projected as q0's
  const askFresh = async (s, q0, q) => {
    const c = await open(s, ":probe");
    try {
      const ceid = c.send({ "client-event-id": uuid(), op: "add-query", q });
      const r = await c.waitFor((m) => ["add-query-ok", "error"].includes(m.op) && m["client-event-id"] === ceid, 20000);
      return r.op === "add-query-ok" ? project(plan, q0, r.result) : errView(r);
    } finally {
      c.close();
    }
  };
  const probe = (s, q0) => askFresh(s, q0, variant(q0));
  // `op|subscription key` -> legacy's own answer to an admin session's query
  // without its `fields`: read by the admin-fields-hide-links exception only.
  // Not the probe's variant, which asks for an `id` and so leaves out the
  // very entities the exception is about.
  const unprojected = new Map();
  const askUnprojected = async (i, s, q, key = "") => {
    const full = serverName === "legacy" && s === "ADM" ? withoutFields(q) : null;
    if (full) unprojected.set(`${i}|${key}`, await askFresh(s, q, full));
  };
  // op index -> the probe's answers (not part of the compared outcomes)
  const fresh = {};
  const send = (s, m) => conns[s].send({ "client-event-id": uuid(), ...m });
  const txReply = (s, ceid) =>
    conns[s].waitFor((m) => ["transact-ok", "error"].includes(m.op) && m["client-event-id"] === ceid, 20000);
  // replies are matched by client-event-id: waitFor also sees frames that
  // arrived before the request, and a query asked twice would otherwise take
  // the first answer
  const queryReply = (s, ceid, _q) =>
    conns[s].waitFor(
      (m) => ["add-query-ok", "add-query-exists", "error"].includes(m.op) && m["client-event-id"] === ceid,
      20000,
    );
  const removeQuery = async (s, q) => {
    const ceid = send(s, { op: "remove-query", q });
    await conns[s].waitFor((m) => m.op === "remove-query-ok" && m["client-event-id"] === ceid);
  };
  const txOutcome = (r) => (r.op === "transact-ok" ? { ok: true } : errView(r));

  // impersonated /admin calls: the SDK sends app-id + (when configured) the
  // admin bearer; as-email needs it, as-token / as-guest accept it too. The
  // origin / forwarded-for headers are the same ones on the socket upgrades,
  // so request.* rules see the same facts on both transports.
  const adminCall = async (s, route, body) => {
    const res = await fetch(`${url}${route}?app_id=${appId}`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        "app-id": appId,
        authorization: `Bearer ${adminToken}`,
        ...REQUEST_HEADERS,
        ...impersonationHeaders[s],
      },
      body: JSON.stringify(body),
    });
    const text = await res.text();
    let parsed;
    try {
      parsed = JSON.parse(text);
    } catch {
      parsed = undefined;
    }
    return { status: res.status, body: parsed, raw: parsed === undefined ? text.slice(0, 200) : null };
  };
  const errorView = (r) => ({ status: r.status, type: r.body?.type ?? null, message: r.body?.message ?? null, ...(r.body === undefined ? { raw: r.raw } : {}) });
  // The object tree is the SDK's result. Sort every array (top-level order is
  // not part of the comparison, and entities seeded in one tx share their
  // created-at); the explicit nested-link probes still pin their shape.
  const adminQueryView = (r) => (r.status === 200 ? { status: 200, result: projectTree(r.body, false) } : errorView(r));
  const adminTransactView = (r) => (r.status === 200 ? { status: 200, ok: true } : errorView(r));
  // a page of a walk keeps its top-level order
  const adminPageView = (r) => (r.status === 200 ? { status: 200, result: pageTree(r.body) } : errorView(r));

  // One socket page: asked on the session (one-shot) and on a fresh probe.
  // Legacy's view rules read entity maps from its shared datalog cache, so
  // when its session and probe disagree it is mid-invalidation: legacy (only)
  // asks both again once after LEGACY_RESETTLE_MS, as the checkpoints do.
  // Rust is compared on its first answer.
  const pageAsk = async (s, q) => {
    const ask = async () => {
      const r = await addQuery(s, q);
      if (r.op === "add-query-ok") await removeQuery(s, q);
      const pr = r.op === "add-query-ok" ? await probe(s, q) : undefined;
      return { r, pr };
    };
    let a = await ask();
    if (serverName === "legacy" && a.r.op === "add-query-ok" && canon(a.pr) !== canon(project(plan, q, a.r.result))) {
      await sleep(LEGACY_RESETTLE_MS);
      a = await ask();
    }
    return a;
  };
  const pageOutcome = (i, p, s, q, r, extra = {}) => ({
    i,
    fk: `${i}.${p}`,
    kind: "query",
    page: p,
    session: s,
    q: normalize(q),
    ...extra,
    ...(r.op === "add-query-ok" ? { result: project(plan, q, r.result) } : r.op === "error" ? errView(r) : { op: r.op }),
  });
  const pageInfoFrom = (r, ns) => (r.op === "add-query-ok" ? r.result?.[0]?.data?.["page-info"]?.[ns] : null);

  // A walk over /admin/subscribe-query (the admin SDK's subscribeQuery) as
  // the impersonated user: one SSE session per page, its first frame's
  // object tree and result-meta compared, each page's real
  // result-meta.page-info cursor fed into the next session. Beside each page
  // the same form goes over /admin/query (no shared reactive cache): only
  // read when the comparison has to tell a stale legacy SSE answer apart.
  const sseWalk = async (s, w) => {
    const pages = [];
    const refs = [];
    let cursor = null;
    for (let p = 0; p < MAX_WALK_PAGES; p++) {
      const q = pageForm(w, cursor, p === 0, { nested: false });
      const conn = connectSse(url, appId, `${serverName}:pz-sse:${s}:${p}`, {
        path: `/admin/subscribe-query?local_connection_id=${uuid()}`,
        headers: {
          "app-id": appId,
          authorization: `Bearer ${adminToken}`,
          "Instant-Admin-Version": ADMIN_VERSIONS["@instantdb/admin"],
          ...REQUEST_HEADERS,
          ...impersonationHeaders[s],
        },
        body: { query: q, "inference?": false, versions: ADMIN_VERSIONS },
      });
      let frame;
      let openError = null;
      try {
        await conn.open;
        frame = await conn.waitFor((m) => m.op === "add-query-ok" || m.op === "error", 20000);
      } catch (e) {
        openError = { status: conn.httpStatus ?? null };
      } finally {
        conn.close();
      }
      refs.push(adminPageView(await adminCall(s, "/admin/query", { query: q, "inference?": false })));
      if (openError) {
        pages.push({ q: normalize(q), openError });
        break;
      }
      if (frame.op === "error") {
        pages.push({ q: normalize(q), error: { status: frame.status ?? null, type: frame.type ?? null, message: frame.message ?? null } });
        break;
      }
      const rawInfo = frame["result-meta"]?.["page-info"]?.[w.ns] ?? null;
      pages.push({ q: normalize(q), result: pageTree(frame.result), "result-meta": normalize(frame["result-meta"] ?? null) });
      cursor = nextPage(w, rawInfo);
      if (!cursor) break;
    }
    return { pages, refs };
  };
  // op index -> the /admin/query references of an SSE walk's pages
  const sseRefs = {};
  // op index -> the /admin/query reference of a page-subscribe's first page
  const pageSubRefs = {};
  // op index -> session -> subscription key -> the /admin/query witness
  const witness = {};

  for (const steps of [plan.schema, plan.seedData]) {
    const ceid = send("ADM", { op: "transact", "tx-steps": steps });
    const r = await txReply("ADM", ceid);
    if (r.op !== "transact-ok") throw new Error(`[${serverName}] setup tx failed: ${JSON.stringify(r).slice(0, 500)}`);
  }
  // auth.ref rules read this reverse link from $users; the targets are not
  // touched by the generated script.
  const linkUsers = plan.linkUsers(users);
  {
    const ceid = send("ADM", { op: "transact", "tx-steps": linkUsers });
    const r = await txReply("ADM", ceid);
    if (r.op !== "transact-ok") throw new Error(`[${serverName}] user-link setup tx failed: ${JSON.stringify(r).slice(0, 500)}`);
  }
  await settle(all, CHECKPOINT_QUIET_MS);

  // folded client state per session: subscriptions (by canonical q) and the
  // refresh errors seen since the last checkpoint. Frames are consumed in
  // arrival order at every checkpoint.
  const subs = Object.fromEntries(SESSIONS.map((s) => [s, new Map()]));
  // canonical key -> the query as sent, per session (for the probe)
  const subQ = Object.fromEntries(SESSIONS.map((s) => [s, new Map()]));
  const refreshErrors = Object.fromEntries(SESSIONS.map((s) => [s, []]));
  const cursors = Object.fromEntries(SESSIONS.map((s) => [s, conns[s].frames.length]));
  const fold = () => {
    for (const s of SESSIONS) {
      const frames = conns[s].frames.slice(cursors[s]);
      cursors[s] = conns[s].frames.length;
      for (const m of frames) {
        if (m.op === "add-query-ok") {
          const k = canon(normalize(m.q));
          if (subs[s].has(k)) subs[s].set(k, project(plan, m.q, m.result));
        } else if (m.op === "refresh-ok") {
          for (const c of m.computations ?? []) {
            const k = canon(normalize(c["instaql-query"]));
            if (subs[s].has(k)) subs[s].set(k, project(plan, c["instaql-query"], c["instaql-result"]));
          }
        } else if (m.op === "error" && m["original-event"]?.op === "refresh") {
          const e = errView(m);
          refreshErrorMessage.set(e, m.message ?? null);
          refreshErrors[s].push(e);
        }
      }
    }
  };
  const snapshot = () => {
    fold();
    const out = {};
    for (const s of SESSIONS) {
      out[s] = {
        subs: Object.fromEntries([...subs[s].entries()].sort(([a], [b]) => (a < b ? -1 : 1))),
        refreshErrors: refreshErrors[s].splice(0),
      };
    }
    return out;
  };

  // queries each session holds as far as the script knows; legacy's refresh
  // can re-register a query removed while it recomputes it (query.clj
  // instaql-query-reactive! -> bump-instaql-version!), and a later
  // add-query of it then answers add-query-exists. That is a legacy race,
  // not an outcome: remove the stray query and ask again (lib.mjs
  // reaskStrayQuery). Only a query this session asked before and no longer
  // holds can be a stray: an add-query-exists from this server, for a held
  // subscription or for a query the session never asked is still compared.
  const held = Object.fromEntries(SESSIONS.map((s) => [s, new Set()]));
  const asked = Object.fromEntries(SESSIONS.map((s) => [s, new Set()]));
  let reregistered = 0;
  // sends the add-query; the returned function awaits its answer
  const startAddQuery = (s, q) => {
    const key = canon(normalize(q));
    const stray = serverName === "legacy" && asked[s].has(key) && !held[s].has(key);
    asked[s].add(key);
    const ask = () => queryReply(s, send(s, { op: "add-query", q }), q);
    const first = ask();
    return async () => {
      const { reply, strays } = await reaskStrayQuery(await first, { stray, remove: () => removeQuery(s, q), ask });
      reregistered += strays;
      return reply;
    };
  };
  const addQuery = (s, q) => startAddQuery(s, q)();
  const outcomes = [];
  for (const [i, op] of plan.script.entries()) {
    // debugging: stop after op STOP_AT, leaving the data as it was then
    if (process.env.STOP_AT && i > Number(process.env.STOP_AT)) break;
    if (op.kind === "tx") {
      const r = await txReply(op.session, send(op.session, { op: "transact", "tx-steps": op.steps }));
      outcomes.push({ i, kind: op.kind, session: op.session, ...txOutcome(r) });
    } else if (op.kind === "query") {
      const r = await addQuery(op.session, op.q);
      if (r.op === "add-query-ok") {
        await removeQuery(op.session, op.q);
      }
      outcomes.push({ i, kind: op.kind, session: op.session, q: op.q, ...(r.op === "add-query-ok" ? { result: project(plan, op.q, r.result) } : r.op === "error" ? errView(r) : { op: r.op }) });
      if (r.op === "add-query-ok") {
        fresh[i] = await probe(op.session, op.q);
        await askUnprojected(i, op.session, op.q);
      }
    } else if (op.kind === "hollow-link") {
      const tx = txOutcome(await txReply(op.session, send(op.session, { op: "transact", "tx-steps": op.steps })));
      const r = await addQuery(op.session, op.q);
      outcomes.push({ i, kind: op.kind, session: op.session, q: op.q, tx, ...(r.op === "add-query-ok" ? { result: project(plan, op.q, r.result) } : r.op === "error" ? errView(r) : { op: r.op }) });
      await askUnprojected(i, op.session, op.q);
    } else if (op.kind === "admin-query") {
      const view = adminQueryView(await adminCall(op.session, "/admin/query", { query: op.q }));
      outcomes.push({ i, kind: op.kind, session: op.session, q: op.q, ...view });
    } else if (op.kind === "admin-transact") {
      const view = adminTransactView(await adminCall(op.session, "/admin/transact", { steps: op.steps }));
      outcomes.push({ i, kind: op.kind, session: op.session, steps: op.steps, ...view });
    } else if (op.kind === "empty-nested") {
      const view = adminQueryView(await adminCall(op.session, "/admin/query", { query: op.q }));
      outcomes.push({ i, kind: op.kind, session: op.session, q: op.q, ...view });
    } else if (op.kind === "page-walk") {
      // every page on the socket (with its probe) and over impersonated
      // /admin/query, following this server's own socket cursors
      const w = op.walk;
      let cursor = null;
      let boundary = null;
      for (let p = 0; p < MAX_WALK_PAGES; p++) {
        const q = pageForm(w, cursor, p === 0);
        const { r, pr } = await pageAsk(op.session, q);
        outcomes.push(pageOutcome(i, p, op.session, q, r));
        if (pr !== undefined) fresh[`${i}.${p}`] = pr;
        const aq = pageForm(w, cursor, p === 0, { nested: false });
        outcomes.push({ i, kind: "admin-page", page: p, session: op.session, q: normalize(aq), ...adminPageView(await adminCall(op.session, "/admin/query", { query: aq })) });
        const info = pageInfoFrom(r, w.ns);
        if (p === 0) boundary = info?.[w.backwards ? "start-cursor" : "end-cursor"] ?? null;
        cursor = nextPage(w, info);
        if (!cursor) break;
      }
      // the first page's boundary row again, inclusively
      if (w.inclusive && boundary) {
        const p = "incl";
        const q = pageForm(w, boundary, false, { inclusive: true });
        const { r, pr } = await pageAsk(op.session, q);
        outcomes.push(pageOutcome(i, p, op.session, q, r));
        if (pr !== undefined) fresh[`${i}.${p}`] = pr;
      }
    } else if (op.kind === "admin-sse-walk") {
      const { pages, refs } = await sseWalk(op.session, op.walk);
      sseRefs[i] = refs;
      outcomes.push({ i, kind: op.kind, session: op.session, pages });
    } else if (op.kind === "page-subscribe") {
      // the first page one-shot, then a subscription to the page its real
      // cursor points at (the first page itself when it hands no cursor)
      const s = op.session;
      const w = op.walk;
      const q0 = pageForm(w, null, true);
      const { r, pr } = await pageAsk(s, q0);
      outcomes.push(pageOutcome(i, 0, s, q0, r));
      if (pr !== undefined) fresh[`${i}.0`] = pr;
      // the same first page over impersonated /admin/query, outside legacy's
      // shared reactive cache: only read when legacy's socket page 0 was
      // excused as stale (legacyStalePageSubscribe)
      pageSubRefs[i] = adminPageView(await adminCall(s, "/admin/query", { query: pageForm(w, null, true, { nested: false }) }));
      const cursor = nextPage(w, pageInfoFrom(r, w.ns));
      const q = cursor ? pageForm(w, cursor, false) : q0;
      const key = canon(normalize(q));
      if (subs[s].has(key)) {
        outcomes.push({ i, kind: "page-subscribe", session: s, q: normalize(q), dup: true });
      } else {
        fold();
        subs[s].set(key, null);
        subQ[s].set(key, q);
        const rs = await addQuery(s, q);
        if (rs.op !== "add-query-ok") subs[s].delete(key);
        else held[s].add(key);
        outcomes.push({ i, kind: "page-subscribe", session: s, q: normalize(q), ...(rs.op === "error" ? errView(rs) : { ok: rs.op }) });
      }
    } else if (op.kind === "subscribe") {
      fold();
      subs[op.session].set(canon(normalize(op.q)), null);
      subQ[op.session].set(canon(normalize(op.q)), op.q);
      const r = await addQuery(op.session, op.q);
      if (r.op !== "add-query-ok") subs[op.session].delete(canon(normalize(op.q)));
      else held[op.session].add(canon(normalize(op.q)));
      outcomes.push({ i, kind: op.kind, session: op.session, ...(r.op === "error" ? errView(r) : { ok: r.op }) });
    } else if (op.kind === "unsubscribe") {
      fold();
      subs[op.session].delete(canon(normalize(op.q)));
      held[op.session].delete(canon(normalize(op.q)));
      await removeQuery(op.session, op.q);
      outcomes.push({ i, kind: op.kind, session: op.session });
    } else if (op.kind === "burst") {
      const pending = op.ops.map((o) => txReply(o.session, send(o.session, { op: "transact", "tx-steps": o.steps })));
      const replies = await Promise.all(pending);
      outcomes.push({ i, kind: op.kind, replies: replies.map(txOutcome) });
    } else if (op.kind === "session-burst") {
      const s = op.session;
      if (op.subscribe) {
        fold();
        subs[s].set(canon(normalize(op.q)), null);
        subQ[s].set(canon(normalize(op.q)), op.q);
      }
      const c1 = send(s, { op: "transact", "tx-steps": op.first });
      const queryAnswer = startAddQuery(s, op.q);
      const c2 = send(s, { op: "transact", "tx-steps": op.second });
      const [r1, rq, r2] = await Promise.all([txReply(s, c1), queryAnswer(), txReply(s, c2)]);
      if (!op.subscribe && rq.op === "add-query-ok") {
        // let the second transact's refresh land first: legacy's refresh
        // re-registers a query removed while it recomputes it
        // (query.clj instaql-query-reactive! -> bump-instaql-version!), so
        // the query would stay subscribed and a later add-query of it
        // answers add-query-exists
        await settle([conns[s]], 400);
        await removeQuery(s, op.q);
      }
      if (op.subscribe && rq.op !== "add-query-ok") subs[s].delete(canon(normalize(op.q)));
      if (op.subscribe && rq.op === "add-query-ok") held[s].add(canon(normalize(op.q)));
      // the query's own result depends on where it lands between the two
      // transacts; only its success is compared (the subscription state is
      // compared once settled)
      outcomes.push({ i, kind: op.kind, session: s, first: txOutcome(r1), query: rq.op === "error" ? errView(rq) : { ok: true }, second: txOutcome(r2) });
    } else if (op.kind === "checkpoint") {
      await settle(all, CHECKPOINT_QUIET_MS);
      const state = snapshot();
      outcomes.push({ i, kind: "checkpoint", state });
      fresh[i] = {};
      let sessionMoved = false;
      for (const s of SESSIONS) {
        fresh[i][s] = {};
        for (const key of Object.keys(state[s].subs)) {
          const q = subQ[s].get(key);
          if (!q) continue;
          let answer = await probe(s, q);
          // legacy runs view rules on entity maps from its shared datalog
          // cache, so right after a write even a new connection can be
          // answered from stale data. When the probe disagrees with the
          // session too, legacy is mid-invalidation: ask again once it
          // settles.
          if (serverName === "legacy" && canon(answer) !== canon(state[s].subs[key])) {
            await new Promise((r) => setTimeout(r, LEGACY_RESETTLE_MS));
            answer = await probe(s, q);
          }
          if (canon(answer) !== canon(state[s].subs[key])) sessionMoved = true;
          fresh[i][s][key] = answer;
        }
      }
      if (sessionMoved) {
        await settle(all, CHECKPOINT_RESETTLE_MS);
        outcomes[outcomes.length - 1].state = snapshot();
      }
      // An uncached witness for the subscriptions legacy's own socket paths
      // disagree on: where a legacy session still differs from its fresh
      // probe once settled, the same query is asked over impersonated
      // /admin/query, which legacy answers with a plain d/query outside its
      // shared reactive cache (what the database holds under the rules at
      // that moment). Rust asks the same (op, session, query) set, so the two
      // admin answers compare like for like; only the per-subscription
      // excuse `uncached legacy agreed` reads them.
      const final = outcomes[outcomes.length - 1].state;
      for (const key of Object.keys(final.ADM.subs)) {
        const q = subQ.ADM.get(key);
        if (q) await askUnprojected(i, "ADM", q, key);
      }
      const ask = witnessAsk
        ? witnessAsk[i] ?? []
        : SESSIONS.flatMap((s) =>
            Object.keys(final[s].subs)
              .filter((key) => key in fresh[i][s] && canon(fresh[i][s][key]) !== canon(final[s].subs[key]))
              .map((key) => [s, key]),
          );
      for (const [s, key] of ask) {
        const q = subQ[s].get(key);
        if (!q) continue;
        ((witness[i] ??= {})[s] ??= {})[key] = adminQueryView(await adminCall(s, "/admin/query", { query: q }));
      }
    }
  }
  for (const c of all) c.close();
  if (reregistered) console.log(`[${serverName}] re-registered a removed query ${reregistered} times (asked again)`);
  return { outcomes, fresh, sseRefs, pageSubRefs, witness, unprojected };
}

const plan = buildScript();
console.log(`fuzz-perms: seed=${seed} rounds=${rounds} ops=${plan.script.length}`);
console.log(`rules: ${JSON.stringify(plan.rules)}`);
console.log("running against legacy…");
const { outcomes: legacy, fresh: legacyFresh, sseRefs: legacySseRefs, pageSubRefs: legacyPageSubRefs, witness: legacyWitness, unprojected: legacyUnprojected } = await runOn("legacy", plan);
const witnessAsk = Object.fromEntries(
  Object.entries(legacyWitness).map(([i, bySession]) => [i, Object.entries(bySession).flatMap(([s, byKey]) => Object.keys(byKey).map((key) => [s, key]))]),
);
console.log("running against rust…");
const { outcomes: rust, fresh: rustFresh, sseRefs: rustSseRefs, pageSubRefs: rustPageSubRefs, witness: rustWitness } = await runOn("rust", plan, witnessAsk);
// the fresh-probe key of an outcome: its op index, or op.page for a page of
// a walk
const fk = (o) => o.fk ?? o.i;

// A mismatch is legacy serving a stale result when, at that moment, a fresh
// legacy session with the same auth answered exactly what rust served, and
// rust's own fresh answer agreed. Legacy caches query results per session
// and misses some invalidations; the server's data still matched.
const same = (a, b) => a !== undefined && b !== undefined && canon(a) === canon(b);
function legacyStale(l, r) {
  if (!l || !r || l.i !== r.i) return false;
  const lf = legacyFresh[fk(l)], rf = rustFresh[fk(r)];
  if (l.kind === "query") {
    if (canon({ ...l, result: undefined }) !== canon({ ...r, result: undefined })) return false;
    return same(lf, r.result) && same(rf, r.result);
  }
  if (l.kind !== "checkpoint") return false;
  for (const s of SESSIONS) {
    const ls = l.state?.[s], rs = r.state?.[s];
    if (canon(ls?.refreshErrors) !== canon(rs?.refreshErrors)) return false;
    for (const key of new Set([...Object.keys(ls?.subs ?? {}), ...Object.keys(rs?.subs ?? {})])) {
      const lv = ls?.subs?.[key], rv = rs?.subs?.[key];
      if (canon(lv) === canon(rv)) continue;
      if (!(same(lf?.[s]?.[key], rv) && same(rf?.[s]?.[key], rv))) return false;
    }
  }
  return true;
}
let staleLegacy = 0;

// Legacy's shared datalog cache can miss the invalidation of a link a view
// rule reads (`size(data.ref('owner.id')) > 0`): the session, and even a
// fresh probe sharing the cache, keeps omitting the linked row until another
// write to that entity. This is a legacy cache bug, not a wire difference;
// the row is in legacy's database and a later session sees it. Only accept
// the shape where legacy is a strict subset of rust (legacy has no extra or
// different triples) and rust's own session equals its fresh probe, so a
// stale rust session or any other difference still fails.
function legacyOmitsOnlyRustRows(l, r) {
  const subset = (lv, rv) => {
    const lt = lv?.triples ?? lv?.result?.triples;
    const rt = rv?.triples ?? rv?.result?.triples;
    if (!Array.isArray(lt) || !Array.isArray(rt)) return false;
    const keys = new Set(rt.map((t) => canon(t.slice(0, 3))));
    return lt.every((t) => keys.has(canon(t.slice(0, 3))));
  };
  if (!l || !r || l.i !== r.i) return false;
  if (l.kind === "query") {
    if (canon({ ...l, result: undefined }) !== canon({ ...r, result: undefined })) return false;
    if (!same(rustFresh[fk(r)], r.result)) return false;
    // a walk page only under a rule that reads a link through `.ref(`, the
    // documented cache defect; a page short of rows under any other rules
    // is a pagination difference
    if (l.page !== undefined && !rulesReadRef(l.q)) return false;
    return subset(l.result, r.result);
  }
  if (l.kind !== "checkpoint") return false;
  for (const s of SESSIONS) {
    const ls = l.state?.[s], rs = r.state?.[s];
    if (canon(ls?.refreshErrors) !== canon(rs?.refreshErrors)) return false;
    for (const key of new Set([...Object.keys(ls?.subs ?? {}), ...Object.keys(rs?.subs ?? {})])) {
      const lv = ls?.subs?.[key], rv = rs?.subs?.[key];
      if (canon(lv) === canon(rv)) continue;
      if (!same(rustFresh[r.i]?.[s]?.[key], rv)) return false;
      if (!subset(lv, rv)) return false;
    }
  }
  return true;
}

// The same legacy cache defect also leaves a paginated subscription holding a
// stale page slot: after a link write makes a row pageable, its session can
// still show the previous row while its own fresh probe has not seen any of
// the linked rows, so the session and probe disagree with each other as well
// as with rust. (Fuzz-perms seed 17 op 336: tnum -3 should sort before the
// tnum 0 tie, and rust's page matched the database; legacy's session kept an
// older slot, and legacy's probe kept only the row visible through the rule's
// id disjunct.) Accept only a page of the same size and start / has-next
// shape where the legacy probe is a strict subset of both the legacy session
// and rust, rust's session equals its own probe, and both legacy sides agree
// on at least one row the probe hides. The form's view rule must read a
// `data.ref` link, so a page difference unrelated to that cache bug still
// fails; so does a different row count, page boundary, or stale rust session.
const triplesOf = (v) => v?.triples ?? v?.result?.triples;
const pageInfoOf = (v) => v?.["page-info"] ?? v?.result?.["page-info"];
const subsetOf = (lv, rv) => {
  const lt = triplesOf(lv), rt = triplesOf(rv);
  if (!Array.isArray(lt) || !Array.isArray(rt)) return false;
  const keys = new Set(rt.map((t) => canon(t.slice(0, 3))));
  return lt.every((t) => keys.has(canon(t.slice(0, 3))));
};
const entityIds = (v) => new Set((triplesOf(v) ?? []).map((t) => canon(t[0])));
const viewRuleReadsRef = (q) => {
  if (!q || typeof q !== "object") return false;
  return Object.entries(q).some(([k]) => {
    if (k.startsWith("$$")) return false;
    const view = plan.rules?.[k]?.allow?.view;
    return typeof view === "string" && view.includes(".ref(");
  });
};
// the view rule or any field rule of a queried namespace reads `.ref(`
const rulesReadRef = (q) =>
  viewRuleReadsRef(q) ||
  Object.keys(q ?? {}).some((k) => !k.startsWith("$$") && Object.values(plan.rules?.[k]?.fields ?? {}).some((c) => c.includes(".ref(")));
const samePageStart = (lv, rv) => {
  const lp = pageInfoOf(lv), rp = pageInfoOf(rv);
  if (!lp || !rp) return false;
  const keys = new Set([...Object.keys(lp), ...Object.keys(rp)]);
  if (!keys.size) return false;
  for (const k of keys) {
    if (!lp[k] || !rp[k]) return false;
    if (canon(lp[k]["start-cursor"]) !== canon(rp[k]["start-cursor"])) return false;
    if (lp[k]["has-next-page?"] !== rp[k]["has-next-page?"]) return false;
  }
  return true;
};
const stalePageSwap = (lv, rv, lf, rf, q) => {
  if (!viewRuleReadsRef(q) || !samePageStart(lv, rv)) return false;
  if (!same(rf, rv) || !lf || canon(lf) === canon(lv)) return false;
  if (!subsetOf(lf, lv) || !subsetOf(lf, rv)) return false;
  const fi = entityIds(lf), li = entityIds(lv), ri = entityIds(rv);
  if (!fi.size || fi.size >= li.size || fi.size >= ri.size || li.size !== ri.size) return false;
  let shared = 0;
  for (const id of li) if (ri.has(id) && !fi.has(id)) shared++;
  return shared > 0;
};
function legacyViewCacheStalePage(l, r) {
  if (!l || !r || l.i !== r.i) return false;
  const lf = legacyFresh[fk(l)], rf = rustFresh[fk(r)];
  if (l.kind === "query") {
    if (canon({ ...l, result: undefined }) !== canon({ ...r, result: undefined })) return false;
    return stalePageSwap(l.result, r.result, lf, rf, l.q);
  }
  if (l.kind !== "checkpoint") return false;
  for (const s of SESSIONS) {
    const ls = l.state?.[s], rs = r.state?.[s];
    if (canon(ls?.refreshErrors) !== canon(rs?.refreshErrors)) return false;
    for (const key of new Set([...Object.keys(ls?.subs ?? {}), ...Object.keys(rs?.subs ?? {})])) {
      const lv = ls?.subs?.[key], rv = rs?.subs?.[key];
      if (canon(lv) === canon(rv)) continue;
      let q;
      try { q = JSON.parse(key); } catch { return false; }
      if (!stalePageSwap(lv, rv, lf?.[s]?.[key], rf?.[s]?.[key], q)) return false;
    }
  }
  return true;
}

// Named exception `admin-fields-hide-links` (fuzz.mjs has it for the
// /admin/query tree): legacy loses the nested links of an entity without an
// `id` or a projected triple under `fields`. Admin sockets only: without an
// admin token both servers drop such an entity.
const HIDES_LINKS = "admin-fields-hide-links";
const fieldsHideLinks = (i, s, q, lv, rv, key = "") =>
  s === "ADM" && hollowTriples(q, lv, rv, legacyUnprojected.get(`${i}|${key}`), plan.hollowSchema.links, plan.hollowSchema.fields);
let hiddenLinks = 0;
let hollowProbeHit = false;

// The checkpoint excuses above, one subscription at a time (lib.mjs
// excuseCheckpointSubs): legacy's shared cache goes stale per query, so one
// checkpoint can mix a subscription a fresh legacy session already agrees on
// with one whose probe still misses the link. Each kind keeps the conditions
// of its whole-checkpoint form. `uncached legacy agreed` is the one new kind:
// legacy's session and its fresh probe disagreed with each other (so neither
// is trustworthy: in seeds 108432 op 77 and 108455 op 453 the session held a
// row rust did not and the probe was empty), the namespace's rules read a
// link through `.ref(` (the documented cache defect), legacy's impersonated
// /admin/query of the same query at that moment (a plain d/query, outside
// the shared cache) equals rust's, and rust's session equals its own fresh
// probe. Anything else still fails.
let mixedStaleSubs = 0;
const subExcuses = (i) => ({
  [HIDES_LINKS]: (s, key, lv, rv) => {
    let q;
    try { q = JSON.parse(key); } catch { return false; }
    return fieldsHideLinks(i, s, q, lv, rv, key);
  },
  "fresh legacy agreed": (s, key, lv, rv) => same(legacyFresh[i]?.[s]?.[key], rv) && same(rustFresh[i]?.[s]?.[key], rv),
  "legacy omitted rows": (s, key, lv, rv) => same(rustFresh[i]?.[s]?.[key], rv) && subsetOf(lv, rv),
  "stale page slot": (s, key, lv, rv) => {
    let q;
    try { q = JSON.parse(key); } catch { return false; }
    return stalePageSwap(lv, rv, legacyFresh[i]?.[s]?.[key], rustFresh[i]?.[s]?.[key], q);
  },
  "uncached legacy agreed": (s, key, lv, rv) => {
    let q;
    try { q = JSON.parse(key); } catch { return false; }
    if (!rulesReadRef(q)) return false;
    const lw = legacyWitness[i]?.[s]?.[key], rw = rustWitness[i]?.[s]?.[key];
    return lw?.status === 200 && same(lw, rw) && same(rustFresh[i]?.[s]?.[key], rv);
  },
});

// strict entries (lib.mjs loadAllowlist): this layer owns fuzzperms: paths.
// Only the explicit empty-nested-link probe has an entry; every other admin
// query / transact difference must match or be fixed.
const allowlist = loadAllowlist(path.join(here, "allowed-divergences.json"), { prefixes: DIVERGENCE_PREFIXES.fuzzperms });
const adminPath = (op) => {
  if (!op) return null;
  if (op.kind === "empty-nested") return `fuzzperms:empty-nested/${op.session}`;
  if (op.kind === "admin-query" || op.kind === "admin-transact") return `fuzzperms:${op.kind}/${op.i}/${op.session}`;
  return null;
};
let allowedAdmin = 0;

// A walk's later pages follow the cursor of the page before. When legacy
// served a page of a walk stale (one of the excuses above, each checked
// against both servers' fresh probes), its cursor can point elsewhere, so
// the pages after it on that walk (socket and admin) are not compared.
const cutWalk = new Map();
const pageOrd = (p) => (p === "incl" ? Infinity : p);
let cutPages = 0;
const cutAfterExcuse = (o) => {
  if (o?.page !== undefined && (o.kind === "query" || o.kind === "admin-page")) {
    const prev = cutWalk.get(o.i);
    if (prev === undefined || pageOrd(o.page) < prev) cutWalk.set(o.i, pageOrd(o.page));
  }
};
// An /admin/subscribe-query walk page that legacy's reactive session served
// stale: legacy's own /admin/query of the same form (asked right after it,
// outside the shared reactive cache) disagrees with its SSE answer and
// equals rust's SSE answer, which in turn equals rust's own /admin/query.
// The walk is compared up to that page; its later pages followed a stale
// cursor. Any other SSE difference (an error, page-info on a page whose tree
// matched, a rust SSE page its own admin query disagrees with) fails.
function legacySseStale(l, r) {
  if (l?.kind !== "admin-sse-walk" || r?.kind !== "admin-sse-walk" || l.i !== r.i || l.session !== r.session) return false;
  const k = l.pages.findIndex((lp, ix) => canon(lp) !== canon(r.pages[ix]));
  if (k < 0) return false;
  const lp = l.pages[k], rp = r.pages[k];
  const lRef = legacySseRefs[l.i]?.[k], rRef = rustSseRefs[r.i]?.[k];
  if (!lp?.result || !rp?.result || lRef?.status !== 200 || rRef?.status !== 200) return false;
  if (canon(lp.q) !== canon(rp.q)) return false;
  return same(rRef.result, rp.result) && same(lRef.result, rp.result) && !same(lRef.result, lp.result);
}

// A page-subscribe whose first page was excused as a stale legacy page (the
// walk is cut at page 0, see cutAfterExcuse): each server subscribed to the
// page its own first page's cursor pointed at, so the two `q`s differ. It is
// accepted only when both answered the subscription alike (ok / dup / error)
// and legacy's /admin/query of that first page, asked right after it outside
// legacy's shared reactive cache, equals rust's: legacy's database agreed
// with rust and only its socket page was stale. The two subscriptions are
// then left out of later checkpoints (lib.mjs stripDivertedSubs; rust's must
// still equal its own fresh probe). Fuzz-perms seed 108291 op 94.
const diverted = [];
let divertedSkips = 0;
function legacyStalePageSubscribe(l, r) {
  if (l?.kind !== "page-subscribe" || r?.kind !== "page-subscribe" || l.i !== r.i || l.session !== r.session) return false;
  if (cutWalk.get(l.i) !== 0) return false;
  if (canon({ ...l, q: undefined }) !== canon({ ...r, q: undefined })) return false;
  const lRef = legacyPageSubRefs[l.i], rRef = rustPageSubRefs[r.i];
  if (lRef?.status !== 200 || !same(lRef, rRef)) return false;
  const key = (o) => (o.ok === "add-query-ok" && !o.dup ? canon(o.q) : null);
  diverted.push({ i: l.i, session: l.session, legacyKey: key(l), rustKey: key(r) });
  return true;
}

// Result exception `string-order-page-info-flags` (shared with fuzz.mjs, see
// lib.mjs stringOrderFlagBranches): in a form ordered by the string attr, only the
// boolean has-next / has-previous flags of the branches legacy computes
// against the literal "cursor-row.sym" are left out; every row, cursor,
// other flag and every other form is still compared. Applies to walk pages,
// one-shot queries, /admin/subscribe-query result-meta and checkpointed
// subscriptions.
const maskStringFlags = (o) => maskStringOrderFlags(o, "pz", "tstr");
let stringFlagHits = 0;
// the fresh probes the excuses read, masked the same way (a probe answers
// the outcome's own query: `q` for a one-shot / walk page, the subscription
// key at a checkpoint)
for (const [outs, fr] of [[legacy, legacyFresh], [rust, rustFresh]]) {
  for (const o of outs) {
    if (o.kind === "query" && fr[fk(o)] !== undefined) fr[fk(o)] = maskStringOrderResult(fr[fk(o)], o.q, "pz", "tstr");
    if (o.kind === "checkpoint" && fr[o.i]) {
      for (const bySub of Object.values(fr[o.i])) {
        for (const key of Object.keys(bySub)) {
          let q = null;
          try { q = JSON.parse(key); } catch { /* keep as is */ }
          if (q) bySub[key] = maskStringOrderResult(bySub[key], q, "pz", "tstr");
        }
      }
    }
  }
}

let mismatches = 0;
// what differs between two projected results, small enough for a CI log:
// the triples only one side has, and the page-info of each side
function resultDiff(lv, rv, indent, [ln, rn] = ["legacy", "rust"]) {
  const lt = lv?.triples ?? lv?.result?.triples, rt = rv?.triples ?? rv?.result?.triples;
  if (!Array.isArray(lt) || !Array.isArray(rt)) return;
  const key = (t) => canon(t.slice(0, 3));
  const ls = new Set(lt.map(key)), rs = new Set(rt.map(key));
  console.error(`${indent}only ${ln}: ${JSON.stringify(lt.filter((t) => !rs.has(key(t))).map((t) => t.slice(0, 3)))}`);
  console.error(`${indent}only ${rn}: ${JSON.stringify(rt.filter((t) => !ls.has(key(t))).map((t) => t.slice(0, 3)))}`);
  const lp = lv?.["page-info"] ?? lv?.result?.["page-info"], rp = rv?.["page-info"] ?? rv?.result?.["page-info"];
  if (canon(lp) !== canon(rp)) console.error(`${indent}page-info ${ln} ${JSON.stringify(lp)} ${rn} ${JSON.stringify(rp)}`);
}

// Outcomes pair up by (op, kind, page): a page walk's length is the
// servers' own (it follows their cursors), so a walk one page longer on one
// side must not shift every later outcome.
const outcomeKey = (o) => `${o.i}|${o.kind}|${o.page ?? ""}`;
const rustByKey = new Map(rust.map((o) => [outcomeKey(o), o]));
const legacyKeys = new Set(legacy.map(outcomeKey));
const pairs = [
  ...legacy.map((o) => [o, rustByKey.get(outcomeKey(o))]),
  ...rust.filter((o) => !legacyKeys.has(outcomeKey(o))).map((o) => [undefined, o]),
];
for (let [l, r] of pairs) {
  if (canon(l) === canon(r)) continue;
  const o = l ?? r;
  if (o.page !== undefined && cutWalk.has(o.i) && pageOrd(o.page) > cutWalk.get(o.i)) {
    cutPages++;
    continue;
  }
  if (l && r && canon(maskStringFlags(l)) === canon(maskStringFlags(r))) {
    stringFlagHits++;
    console.log(`[EXCEPTION string-order-page-info-flags] op ${l.i} (${l.kind}${l.page !== undefined ? ` page ${l.page}` : ""}): only legacy's string-order has-next / has-previous flags differ`);
    continue;
  }
  // the excuses below see the masked outcomes, so a checkpoint whose other
  // difference is a stale legacy subscription isn't failed by a string-order
  // flag on another one (their fresh probes stay unmasked: a masked
  // subscription that still differs is not excused through its probe)
  if (l && r) [l, r] = [maskStringFlags(l), maskStringFlags(r)];
  // subscriptions that followed a stale legacy first page (see
  // legacyStalePageSubscribe) are not compared with each other
  {
    const d = stripDivertedSubs(l, r, diverted, rustFresh[r?.i]);
    if (d.stripped) {
      [l, r] = [d.l, d.r];
      divertedSkips += d.stripped;
      if (canon(l) === canon(r)) continue;
    }
  }
  const op = plan.script[l?.i ?? r?.i];
  const p = adminPath(op);
  if (p) {
    const verdict = allowlist.check(p, l, r);
    if (verdict.entry) {
      allowedAdmin++;
      console.log(`[ALLOWED] ${p}: ${verdict.differed.join(", ") || "(whole value)"} (legacy empty nested link)`);
      continue;
    }
    if (verdict.rejected.length) {
      for (const line of describeAllowVerdict(verdict)) console.error(line);
    }
  }
  if (
    ((l?.kind === "query" && l.page === undefined) || l?.kind === "hollow-link") &&
    canon({ ...l, result: null }) === canon({ ...r, result: null }) &&
    fieldsHideLinks(l.i, l.session, l.q, l.result, r.result)
  ) {
    hiddenLinks++;
    if (l.kind === "hollow-link") hollowProbeHit = true;
    console.log(`[EXCEPTION ${HIDES_LINKS}] op ${l.i} (${l.kind}): legacy lost the nested link of an entity with no projected triple; its answer without \`fields\` has it`);
    continue;
  }
  if (legacyStalePageSubscribe(l, r)) {
    staleLegacy++;
    console.log(`legacy's first page at op ${l.i} (page-subscribe on ${l.session}) was stale, so the servers subscribed to different pages (legacy ${l.q ? JSON.stringify(l.q).slice(0, 300) : "-"}, rust ${r.q ? JSON.stringify(r.q).slice(0, 300) : "-"}); legacy's /admin/query of that page agreed with rust`);
    continue;
  }
  if (legacySseStale(l, r)) {
    staleLegacy++;
    console.log(`legacy's /admin/subscribe-query served a stale page at op ${l.i} on ${l.session}; its /admin/query of the same page agreed with rust`);
    continue;
  }
  if (legacyStale(l, r)) {
    cutAfterExcuse(l);
    staleLegacy++;
    console.log(`legacy served a stale result at op ${l.i} (${l.kind}); a fresh legacy session agreed with rust`);
    continue;
  }
  // a legacy refresh 500 caused by another session's cancelled shared
  // datalog computation (lib.mjs legacyCancelledRefresh, nightly seed 9 op
  // 73); rust's errors still have to match and its sessions its fresh probes
  if (legacyCancelledRefresh(l, r, legacyFresh[l?.i], rustFresh[r?.i], (e) => refreshErrorMessage.get(e), SESSIONS)) {
    staleLegacy++;
    const who = SESSIONS.filter((s) => canon(l.state[s].refreshErrors) !== canon(r.state[s].refreshErrors));
    console.log(`legacy failed a refresh at op ${l.i} (checkpoint) on ${who.join(", ")} when another session's shared datalog computation was cancelled; rust's sessions matched their fresh probes`);
    continue;
  }
  if (legacyOmitsOnlyRustRows(l, r)) {
    cutAfterExcuse(l);
    if (l.page !== undefined) {
      console.log(`  page ${l.page} of the walk at op ${l.i}:`);
      resultDiff(l.result, r.result, "    ");
    }
    staleLegacy++;
    console.log(`legacy omitted rows rust has at op ${l.i} (${l.kind}); legacy's view-rule cache missed the link`);
    continue;
  }
  if (legacyViewCacheStalePage(l, r)) {
    cutAfterExcuse(l);
    staleLegacy++;
    console.log(`legacy served a stale page at op ${l.i} (${l.kind}); its view-rule cache kept an old slot and its fresh probe stayed behind rust`);
    continue;
  }
  {
    const subs = excuseCheckpointSubs(l, r, SESSIONS, subExcuses(l?.i));
    if (subs) {
      const hides = subs.filter((x) => x.kind === HIDES_LINKS).length;
      hiddenLinks += hides;
      if (hides < subs.length) {
        staleLegacy++;
        mixedStaleSubs++;
      }
      console.log(`legacy's subscriptions differ at op ${l.i} (checkpoint), each excused on its own:`);
      for (const x of subs) console.log(`  ${x.session} ${x.key.slice(0, 200)}: ${x.kind}`);
      continue;
    }
  }
  mismatches++;
  if (mismatches > 12) continue;
  console.error(`mismatch at op ${l?.i ?? r?.i} (${op?.kind}${op?.session ? ` on ${op.session}` : ""}):`);
  if (op && op.kind !== "checkpoint") console.error(`  op:     ${JSON.stringify(op).slice(0, 1500)}`);
  if (op?.kind === "checkpoint") {
    // name the differing session / subscription
    for (const s of SESSIONS) {
      for (const key of new Set([...Object.keys(l?.state?.[s]?.subs ?? {}), ...Object.keys(r?.state?.[s]?.subs ?? {})])) {
        const lv = l?.state?.[s]?.subs?.[key], rv = r?.state?.[s]?.subs?.[key];
        if (canon(lv) !== canon(rv)) {
          console.error(`  ${s} subscription ${key}:`);
          console.error(`    legacy: ${JSON.stringify(lv)?.slice(0, 2500)}`);
          console.error(`    rust:   ${JSON.stringify(rv)?.slice(0, 2500)}`);
          resultDiff(lv, rv, "    ");
          // what each server answered afresh at that moment, against what
          // its own session was holding (a non-empty diff: the session was
          // served a stale result)
          const lf = legacyFresh[l?.i]?.[s]?.[key], rf = rustFresh[r?.i]?.[s]?.[key];
          if (canon(lf) !== canon(lv)) {
            console.error(`    legacy fresh vs legacy session:`);
            resultDiff(lf, lv, "      ", ["fresh", "session"]);
          }
          if (canon(rf) !== canon(rv)) {
            console.error(`    rust fresh vs rust session:`);
            resultDiff(rf, rv, "      ", ["fresh", "session"]);
          }
        }
      }
      const le = l?.state?.[s]?.refreshErrors, re = r?.state?.[s]?.refreshErrors;
      if (canon(le) !== canon(re)) {
        console.error(`  ${s} refresh errors: legacy ${JSON.stringify(le)} rust ${JSON.stringify(re)}`);
        const msgs = (es) => JSON.stringify((es ?? []).map((e) => refreshErrorMessage.get(e) ?? null));
        console.error(`    messages: legacy ${msgs(le)} rust ${msgs(re)}`);
      }
    }
  } else {
    console.error(`  legacy: ${JSON.stringify(l)?.slice(0, 2500)}`);
    console.error(`  rust:   ${JSON.stringify(r)?.slice(0, 2500)}`);
    resultDiff(l, r, "  ");
  }
}
// The probe pins both sides: when the servers agree on it, legacy no longer
// has the defect (drop the exception) or this server picked it up.
if (!hollowProbeHit && legacy.some((o) => o.kind === "hollow-link")) {
  mismatches++;
  const at = (outs) => JSON.stringify(outs.find((o) => o.kind === "hollow-link"))?.slice(0, 1500);
  console.error(`the hollow-link probe did not show exception ${HIDES_LINKS}:\n  legacy: ${at(legacy)}\n  rust:   ${at(rust)}`);
}
const txTotal = legacy.filter((o) => o.kind === "tx").length;
const txOkLegacy = legacy.filter((o) => o.kind === "tx" && o.ok).length;
const viewedLegacy = legacy.filter((o) => o.kind === "query" && o.result?.triples?.length).length;
console.log(`legacy: ${txOkLegacy}/${txTotal} user transacts committed, ${viewedLegacy} one-shot queries returned data`);
// a script whose rules deny everything compares nothing but errors; that is
// still a valid comparison (rules must deny alike), but say so
if (!txOkLegacy && !viewedLegacy) console.log("note: the generated rules denied every user transact and hid every result");
// pagination coverage of this seed (informational): socket pages, pages
// that followed a real cursor, admin pages, SSE walk pages, cursor
// subscriptions, and the field rules the seed generated
const walkPages = legacy.filter((o) => o.kind === "query" && o.page !== undefined);
const cursorPages = walkPages.filter((o) => o.page !== 0).length;
const ssePages = legacy.filter((o) => o.kind === "admin-sse-walk").reduce((n, o) => n + o.pages.length, 0);
const pageSubsOk = legacy.filter((o) => o.kind === "page-subscribe" && o.ok === "add-query-ok").length;
const fieldRules = [...Object.keys(plan.rules.pz.fields ?? {}).map((f) => `pz.${f}`), ...Object.keys(plan.rules.pzowner.fields ?? {}).map((f) => `pzowner.${f}`)];
if (hiddenLinks) console.log(`${HIDES_LINKS}: ${hiddenLinks} admin results where legacy lost the nested links of an entity with no projected triple`);
if (stringFlagHits) console.log(`string-order-page-info-flags: ${stringFlagHits} outcomes differed only in legacy's string-order flags`);
console.log(`pagination: ${walkPages.length} socket pages (${cursorPages} after a real cursor), ${legacy.filter((o) => o.kind === "admin-page").length} impersonated /admin/query pages, ${ssePages} /admin/subscribe-query pages, ${pageSubsOk} cursor-page subscriptions; field rules: ${fieldRules.join(", ") || "none"}; ${cutPages} pages after a stale legacy page not compared, ${divertedSkips} checkpointed subscriptions after a stale legacy first page not compared; ${Object.values(witnessAsk).reduce((n, a) => n + a.length, 0)} uncached /admin/query witnesses of stale legacy subscriptions, ${mixedStaleSubs} checkpoints excused per subscription`);
const adminQueries = legacy.filter((o) => o.kind === "admin-query").length;
const adminTx = legacy.filter((o) => o.kind === "admin-transact").length;
const staleAllows = allowlist.reportStale();
if (mismatches || staleAllows) {
  console.error(`FUZZ-PERMS FAILED: ${mismatches} mismatches, ${staleAllows} stale allowlist entries (seed ${seed})`);
  process.exit(1);
}
console.log(`FUZZ-PERMS PASSED: ${plan.script.length} ops, ${legacy.filter((o) => o.kind === "checkpoint").length} checkpoints identical, ${adminQueries} impersonated admin queries, ${adminTx} impersonated admin transacts, ${allowedAdmin} allowed empty-nested links, ${staleLegacy} stale legacy results (seed ${seed})`);
