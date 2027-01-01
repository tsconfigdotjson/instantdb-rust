// Property/fuzz layer of the differential harness: seeded random tx-steps and
// queries over the whole client grammar run against both servers; asserts
// client-visible invariants on each server and cross-server equality of every
// query result and every error type.
//
// Grammar covered (surface.json tx:* / iq:*): add-triple (with `mode`),
// retract-triple, deep-merge-triple, delete-entity, add-attr, update-attr,
// delete-attr, restore-attr, rule-params, lookup refs ([attr-id, value] on a
// unique attr) as a step's entity and as a link's value, matching or not,
// malformed steps; checked-data-type number / string / date / boolean attrs
// (dates as epoch ms and ISO-8601 strings, checked-type violations); links
// of cardinality one (fuzz.owner), many (fuzz.tags) and one-to-one
// (fuzz.profile, a unique ref), linked and unlinked, queried nested in both
// directions; where ops = / $in / in / $ne / $not / $isNull / $gt / $gte /
// $lt / $lte / $like / $ilike / $entityIdStartsWith, or / and, dotted link
// paths of one to three hops, limit / offset / first / last / order / after /
// before (generated page walks feed each page's real pageInfo cursor into the
// next request, compare every page's full result plus page-info, and cover
// serverCreatedAt and typed orders, ties, nulls and missing order values,
// where clauses and nested links), fields, nested links, $$ruleParams, and
// admin-only options that must be rejected alike.
//
// The admin SDK's HTTP path runs beside the socket grammar with the plain app
// admin token (no impersonation): generated queries (and every page of a
// generated page walk) are also asked over POST /admin/query, so their object
// tree and error envelope (status, type, message, hint, key set) are compared
// with `inference?` both true and false. The first two page walks also run
// over POST /admin/subscribe-query, feeding each page's real
// result-meta.page-info cursor into the next session, because legacy's
// one-shot /admin/query response has no page-info. Right after the seed data
// (before the random churn) a seeded admin phase compares /admin/transact in
// the SDK's op grammar
// (create / update / merge / link / unlink / delete / ruleParams; strings,
// [attr, value] pairs and single-key objects as lookups; link values of every
// cardinality; typed dates / booleans / checked-type violations;
// throw-on-missing-attrs? true and false; malformed steps and raw client
// tx-steps, which legacy refuses on this route) and a set of admin queries
// covering the where grammar, hops, fields, orders, offsets and empty
// inferred links. Only server-chosen ids and tx ids are normalized.
//
// Usage: node fuzz.mjs <app-id-legacy> <app-id-rust> <admin-token> [seed] [rounds]
// Env: LEGACY_URL, RUST_URL (defaults as in replay.mjs)

import {
  canon,
  connect,
  connectSse,
  dateInstant,
  isFixedId,
  makeIdFactory,
  normalize,
  settle,
  uuid,
} from "./lib.mjs";
import { buildValueEdges, compareValueEdges, runValueEdges } from "./value-edges.mjs";
import { cutRolledBack, cutRolledBackCursors, hollowProjection, mixedLookupShape, namedByTx, pinLeaves, rolledBackClaims, stepEntity, withoutFields } from "./fuzz-exceptions.mjs";

const appIdLegacy = process.argv[2];
const appIdRust = process.argv[3];
const adminToken = process.argv[4];
const seed = Number(process.argv[5] ?? 42);
const rounds = Number(process.argv[6] ?? 40);
if (!appIdLegacy || !appIdRust || !adminToken)
  throw new Error("usage: node fuzz.mjs <app-id-legacy> <app-id-rust> <admin-token> [seed] [rounds]");

const SERVERS = {
  legacy: { url: process.env.LEGACY_URL || "http://localhost:8891", appId: appIdLegacy },
  rust: { url: process.env.RUST_URL || "http://localhost:8888", appId: appIdRust },
};

// mulberry32 PRNG — identical op sequence for both servers
function prng(a) {
  return () => {
    a |= 0; a = (a + 0x6d2b79f5) | 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

// ---------------------------------------------------------------------------
// Admin SDK HTTP transport: POST /admin/query and /admin/transact with the
// plain app admin token (no impersonation), as @instantdb/admin sends them.

const ADMIN_VERSIONS = { "@instantdb/admin": "v0.22.0", "@instantdb/core": "v0.22.0" };

async function adminHttp(serverName, route, body) {
  const { url, appId } = SERVERS[serverName];
  const res = await fetch(`${url}${route}?app_id=${appId}`, {
    method: "POST",
    headers: {
      "content-type": "application/json",
      "app-id": appId,
      authorization: `Bearer ${adminToken}`,
      "Instant-Admin-Version": ADMIN_VERSIONS["@instantdb/admin"],
      "Instant-Core-Version": ADMIN_VERSIONS["@instantdb/core"],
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
}

// Numbers in an admin object tree are client-written values (a date can be
// epoch ms); only strings may carry a server-chosen uuid, so unlike
// lib.mjs normalize this must not turn a large number into "<ts>".
const ADMIN_VOLATILE_KEYS = {
  "tx-id": "<tx>",
  "trace-id": "<trace>",
  "processed-tx-id": "<tx>",
  "duration-ms": "<ms>",
};
const adminNormalize = (value) => {
  if (typeof value === "string") return normalize(value);
  if (Array.isArray(value)) return value.map(adminNormalize);
  if (value !== null && typeof value === "object") {
    const out = {};
    for (const [k, v] of Object.entries(value)) {
      out[k] = k in ADMIN_VOLATILE_KEYS ? ADMIN_VOLATILE_KEYS[k] : adminNormalize(v);
    }
    return out;
  }
  return value;
};

// Object tree projection: a nested link array is ordered by server-created-at
// / id (both servers' tie-break) and is sorted here so an id-less target or a
// server-chosen id cannot make equal objects reorder; top-level arrays keep
// their order when the query asks for one (see adminQueryView).
const adminTreeWalk = (v) => {
  if (Array.isArray(v)) {
    const items = v.map(adminTreeWalk);
    items.sort((a, b) => (canon(a) < canon(b) ? -1 : 1));
    return items;
  }
  if (v !== null && typeof v === "object") {
    const out = {};
    for (const [k, x] of Object.entries(v)) out[k] = adminTreeWalk(x);
    return out;
  }
  return typeof v === "string" ? normalize(v) : v;
};
const adminResultTree = (body, sortTop) => {
  const out = {};
  for (const [k, v] of Object.entries(body ?? {})) {
    out[k] = Array.isArray(v) && !sortTop ? v.map(adminTreeWalk) : adminTreeWalk(v);
  }
  return out;
};

// What InstantAPIError keeps from an HTTP error body (core/src/utils/fetch.ts:
// message, hint and the type the admin SDK surfaces) plus the body key set.
const adminErrorView = (r) => ({
  status: r.status,
  type: r.body?.type ?? null,
  message: r.body?.message ?? null,
  hint: adminNormalize(r.body?.hint ?? null),
  keys: r.body && typeof r.body === "object" ? Object.keys(r.body).sort() : null,
  ...(r.body === undefined ? { raw: r.raw } : {}),
});

const queryHasOrder = (v) => {
  if (Array.isArray(v)) return v.some(queryHasOrder);
  if (v && typeof v === "object") {
    return Object.entries(v).some(
      ([k, x]) => (k === "$" && x && typeof x === "object" && x.order != null) || queryHasOrder(x),
    );
  }
  return false;
};

// Legacy's top-level where `or` keeps one where row per entity and its admin
// object tree exposes only the surviving branch's triples, which the socket
// comparison recovers from join-rows but an object tree cannot. The core
// grammar still fuzzes `or` over the socket; the generated admin mirrors skip
// only this known query-plan artifact (the fixed admin queries below still
// compare `$isNull` / `and` / link paths). An aggregate form likewise loses
// its count in legacy's object tree, so generated aggregate queries stay on
// the socket route.
const adminMirrorUnsafe = (v) => {
  if (Array.isArray(v)) return v.some(adminMirrorUnsafe);
  if (v && typeof v === "object") {
    for (const [k, x] of Object.entries(v)) {
      if (k === "aggregate" || k === "$$ruleParams") return true;
      if (k === "$" && x && typeof x === "object") {
        if (x.aggregate != null) return true;
        if (x.where && typeof x.where === "object" && !Array.isArray(x.where) && "or" in x.where) return true;
      }
      if (k !== "$$ruleParams" && adminMirrorUnsafe(x)) return true;
    }
  }
  return false;
};

// The socket fuzz has a named exception for a boolean bound on a date attr
// (legacy's coercion crashes into a typeless 500); the admin route returns
// the same legacy 500, which is already documented, so keep that op shape on
// the socket side rather than turning it into an admin mismatch.
// A where path through a link (`fuzzes.owner.name`) whose first segment is
// also a nested form is another legacy object-tree artifact: the nested form
// comes back empty on legacy even though the socket join-rows compare equal.
// The fixed admin queries cover dotted where paths and nested links
// separately; the generated mirror skips only the combined shape.
const adminNestedWherePathUnsafe = (form) => {
  if (!form || typeof form !== "object" || Array.isArray(form)) return false;
  const $ = form.$;
  const where = $ && typeof $ === "object" ? $.where : null;
  if (where && typeof where === "object") {
    const firstSegs = [];
    const walk = (w) => {
      if (Array.isArray(w)) return w.forEach(walk);
      if (!w || typeof w !== "object") return;
      for (const [k, x] of Object.entries(w)) {
        if (k === "or" || k === "and") walk(x);
        else if (k.includes(".")) firstSegs.push(k.split(".")[0]);
      }
    };
    walk(where);
    for (const k of Object.keys(form)) {
      if (k === "$" || k === "$$ruleParams") continue;
      if (firstSegs.includes(k)) return true;
    }
  }
  for (const [k, x] of Object.entries(form)) {
    if (k === "$" || k === "$$ruleParams") continue;
    if (adminNestedWherePathUnsafe(x)) return true;
  }
  return false;
};

const adminDateBooleanUnsafe = (v) => {
  if (Array.isArray(v)) return v.some(adminDateBooleanUnsafe);
  if (v && typeof v === "object") {
    for (const [k, x] of Object.entries(v)) {
      if (
        (k === "tdate" || k.endsWith(".tdate")) &&
        x &&
        typeof x === "object" &&
        ["$gt", "$gte", "$lt", "$lte"].some((op) => typeof x[op] === "boolean")
      ) {
        return true;
      }
      if (adminDateBooleanUnsafe(x)) return true;
    }
  }
  return false;
};

// A nested form that walks a link back to an ancestor namespace
// (`fuzz.profile.fuzz`, `owner.items`) is a legacy object-tree artifact: the
// reverse form comes back empty on legacy while this server returns the
// ancestor row. The socket grammar still fuzzes the same nested shapes; the
// admin mirror keeps one-level reverse links (owner.items, tag.fuzzes,
// profile.fuzz) in the fixed phase.
const adminNestedCycle = (q, schema) => {
  const walk = (form, ns, seen) => {
    if (!form || typeof form !== "object" || Array.isArray(form)) return false;
    for (const [k, x] of Object.entries(form)) {
      if (k === "$" || k === "$$ruleParams") continue;
      const entry = schema[ns]?.[k];
      if (!entry || !entry[1]) continue;
      const next = entry[1];
      const nextSeen = new Set(seen);
      if (nextSeen.has(next)) return true;
      nextSeen.add(next);
      if (walk(x, next, nextSeen)) return true;
    }
    return false;
  };
  for (const [k, v] of Object.entries(q ?? {})) {
    if (k === "$$ruleParams") continue;
    if (walk(v, k, new Set([k]))) return true;
  }
  return false;
};

// The admin one-shot query response is the object tree only: legacy query-post
// returns `(instaql-nodes->object-tree ...)` and the SDK hands it through
// verbatim (admin/src/index.ts:1191-1227). Nested link arrays are sorted like
// one query's entities (both servers order them by createdAt and break ties by
// id); without an explicit `order` the top-level array's order is not part of
// the query contract, and server-chosen ids can make its default tie-break
// differ, so it is sorted too. A query that asks for an order keeps it raw.
const adminQueryView = (r, q) => {
  if (r.status !== 200) return adminErrorView(r);
  return { status: 200, result: adminResultTree(r.body, !queryHasOrder(q)) };
};

const adminTxView = (r) => {
  if (r.status !== 200) return adminErrorView(r);
  // the SDK reads only tx-id (admin/src/index.ts:1320-1340); it is
  // server-chosen, so normalize it while still comparing the body key set.
  return {
    status: 200,
    body: adminNormalize(r.body ?? null),
    keys: r.body && typeof r.body === "object" ? Object.keys(r.body).sort() : null,
  };
};

// `result-meta` of the admin SSE tree transport: page-info keyed by form.
const adminMetaView = (meta, orderKey) => {
  if (meta === null || meta === undefined) return null;
  if (typeof meta !== "object") return normalize(meta);
  return {
    "page-info": Object.fromEntries(
      Object.entries(meta["page-info"] ?? {}).map(([ns, info]) => [ns, normalizePageInfo(info, orderKey)]),
    ),
    aggregate: adminNormalize(meta.aggregate ?? {}),
  };
};

const adminSseErrorView = (m) => ({
  status: m.status ?? null,
  type: m.type ?? null,
  message: m.message ?? null,
  hint: adminNormalize(m.hint ?? null),
});

// A page walk over POST /admin/subscribe-query (the admin SDK's
// subscribeQuery): each page's real result-meta page-info cursor is fed into
// the next session's query, and the object tree plus the whole result-meta is
// compared. This is the only admin HTTP surface that returns page-info
// (legacy query-sse; the one-shot /admin/query has none).
async function adminSseWalk(serverName, op) {
  const { url, appId } = SERVERS[serverName];
  const { ns, key, dir, size, modifier, backwards, offset, where, nested } = op;
  const formFor = (cursor, first) => {
    const $ = { order: { [key]: dir } };
    if (modifier === "last") $.last = size;
    else if (modifier === "first") $.first = size;
    else $.limit = size;
    if (first && offset > 0) $.offset = offset;
    if (cursor) $[backwards ? "before" : "after"] = cursor;
    if (where) $.where = where;
    return { [ns]: { $, ...(nested ?? {}) } };
  };
  const pages = [];
  let cursor = null;
  for (let pageNo = 0; pageNo < 30; pageNo++) {
    const q = formFor(cursor, pageNo === 0);
    const conn = connectSse(url, appId, `${serverName}:admin-sse:${ns}:${key}:${pageNo}`, {
      path: `/admin/subscribe-query?local_connection_id=${uuid()}`,
      headers: {
        "app-id": appId,
        authorization: `Bearer ${adminToken}`,
        "Instant-Admin-Version": ADMIN_VERSIONS["@instantdb/admin"],
      },
      body: { query: q, "inference?": false, versions: ADMIN_VERSIONS },
    });
    let frame;
    let openError = null;
    try {
      await conn.open;
      frame = await conn.waitFor((m) => m.op === "add-query-ok" || m.op === "error", 20000);
    } catch (e) {
      openError = String(e?.message ?? e).slice(0, 300);
    } finally {
      conn.close();
    }
    if (openError) {
      pages.push({ q: normalize(q), openError });
      break;
    }
    if (frame.op === "error") {
      pages.push({ q: normalize(q), error: adminSseErrorView(frame) });
      break;
    }
    const rawInfo = frame["result-meta"]?.["page-info"]?.[ns] ?? null;
    pages.push({
      q: normalize(q),
      result: adminResultTree(frame.result, false),
      "result-meta": adminMetaView(frame["result-meta"], key),
      keys: Object.keys(frame).sort(),
    });
    if (isStringOrderPage(op)) break;
    const more = backwards ? rawInfo?.["has-previous-page?"] : rawInfo?.["has-next-page?"];
    const next = backwards ? rawInfo?.["start-cursor"] : rawInfo?.["end-cursor"];
    if (!more || !next) break;
    cursor = next;
  }
  return pages;
}

const blob = (id, ns, label, extra = {}) => [
  "add-attr",
  { id, "forward-identity": [id, ns, label], "value-type": "blob", cardinality: "one", "unique?": false, "index?": false, isUnsynced: true, ...extra },
];

const blobRef = (mk) => (id, ns, label, rns, rlabel, extra = {}) => [
  "add-attr",
  {
    id,
    "forward-identity": [id, ns, label],
    "reverse-identity": [mk(), rns, rlabel],
    "value-type": "ref",
    cardinality: "one",
    "unique?": false,
    "index?": false,
    isUnsynced: true,
    ...extra,
  },
];

// Build the deterministic op script once; replay it on each server.
function buildScript() {
  const rand = prng(seed);
  const pick = (arr) => arr[Math.floor(rand() * arr.length)];
  const chance = (p) => rand() < p;
  const mk = makeIdFactory(appIdLegacy);
  const ref = blobRef(mk);
  const NS = "fuzz";
  const OWNER = "owner";
  const TAG = "tag";
  const PROFILE = "profile";
  const attrs = {
    id: mk(),
    labels: Object.fromEntries(["p1", "p2", "p3", "num"].map((l) => [l, mk()])),
    // typed + indexed attrs: exercised by comparison/like/order query ops
    typedNum: mk(),
    typedStr: mk(),
    typedDate: mk(),
    typedBool: mk(),
    // pagination-only typed indexed attr: duplicate values, explicit nulls
    // and missing triples, so ordered pages exercise ties and null/missing
    // placement without the random tx churn touching it
    typedPage: mk(),
    // link fuzz.owner -> owner (reverse owner.items), cardinality one
    owner: mk(),
    ownerId: mk(),
    ownerName: mk(),
    // link fuzz.tags -> tag (reverse tag.fuzzes), cardinality many
    tags: mk(),
    tagId: mk(),
    tagLabel: mk(),
    // link fuzz.profile -> profile (reverse profile.fuzz), one-to-one: a
    // unique cardinality-one ref
    profile: mk(),
    profileId: mk(),
    profileHandle: mk(),
    profileBio: mk(),
  };
  const entities = Array.from({ length: 8 }, () => mk());
  const owners = Array.from({ length: 3 }, () => mk());
  const tags = Array.from({ length: 4 }, () => mk());
  // the 4th profile isn't seeded: links to it dangle until an id lookup
  // or a churn step creates it
  const profiles = Array.from({ length: 4 }, () => mk());
  const names = ["ann", "bob", "cy"];
  // unique values for lookups; "nope", "h3" and "h4" match nothing at first
  const tagLabels = ["red", "green", "blue", "gold", "nope"];
  const handles = ["h0", "h1", "h2", "h3", "h4"];
  const attrSteps = [
    blob(attrs.id, NS, "id", { "unique?": true, "index?": true }),
    ...Object.entries(attrs.labels).map(([l, id]) => blob(id, NS, l)),
    blob(attrs.typedNum, NS, "tnum", { "index?": true, "checked-data-type": "number" }),
    blob(attrs.typedStr, NS, "tstr", { "index?": true, "checked-data-type": "string" }),
    blob(attrs.typedDate, NS, "tdate", { "index?": true, "checked-data-type": "date" }),
    blob(attrs.typedBool, NS, "tbool", { "index?": true, "checked-data-type": "boolean" }),
    blob(attrs.typedPage, NS, "tpage", { "index?": true, "checked-data-type": "number" }),
    blob(attrs.ownerId, OWNER, "id", { "unique?": true, "index?": true }),
    blob(attrs.ownerName, OWNER, "name", { "index?": true, "checked-data-type": "string" }),
    blob(attrs.tagId, TAG, "id", { "unique?": true, "index?": true }),
    blob(attrs.tagLabel, TAG, "label", { "unique?": true, "index?": true, "checked-data-type": "string" }),
    blob(attrs.profileId, PROFILE, "id", { "unique?": true, "index?": true }),
    blob(attrs.profileHandle, PROFILE, "handle", { "unique?": true, "index?": true, "checked-data-type": "string" }),
    blob(attrs.profileBio, PROFILE, "bio"),
    ref(attrs.owner, NS, "owner", OWNER, "items"),
    ref(attrs.tags, NS, "tags", TAG, "fuzzes", { cardinality: "many" }),
    ref(attrs.profile, NS, "profile", PROFILE, "fuzz", { "unique?": true }),
  ];
  const script = [{ kind: "tx", steps: attrSteps }];
  script.push({
    kind: "tx",
    steps: [
      ...owners.flatMap((o, i) => [
        ["add-triple", o, attrs.ownerId, o],
        ["add-triple", o, attrs.ownerName, names[i]],
      ]),
      ...tags.flatMap((t, i) => [
        ["add-triple", t, attrs.tagId, t],
        ["add-triple", t, attrs.tagLabel, tagLabels[i]],
      ]),
      ...profiles.slice(0, 3).flatMap((p, i) => [
        ["add-triple", p, attrs.profileId, p],
        ["add-triple", p, attrs.profileHandle, handles[i]],
      ]),
    ],
  });
  const values = ["a", "b", "c", 1, 2, 3.5, true, false, null, { k: 1 }, [1, 2]];
  const nums = [0, 1, 2.5, 7, -3, 100];
  const strs = ["alpha", "beta", "gamma", "alphabet", "Zed"];
  // the dates clients write: epoch ms (Date.getTime(), some past 1e12),
  // ISO-8601 with a zone, an offset, no zone, a space instead of `T`,
  // date-only, and Date.toUTCString(); several name the same instant
  const dates = [
    0, -86400000, 946684800000, 1704067200000, 1718445600000,
    "2024-01-01T00:00:00Z", "2024-01-01T00:00:00.000Z", "2024-06-15T12:00:00+02:00",
    "2024-06-15T10:00:00.500Z", "2024-06-15T12:00:00", "2024-06-15 12:00:00", "2024-06-15",
    "2000-01-01T00:00:00Z", "Sat, 15 Jun 2024 10:00:00 GMT",
  ];
  // where values for a date: the same shapes plus Date.toLocaleString() and
  // the relative keyword comparisons accept (every date written is past)
  const dateQs = [
    0, 946684800000, 1704067200000, 1718445600000, "2024-01-01T00:00:00Z", "2024-06-15T10:00:00Z",
    "2024-06-15T12:00:00+02:00", "2024-06-15", "2024-06-15T12:00:00", "2000-01-01 00:00:00",
    "Sat, 15 Jun 2024 10:00:00 GMT", "6/15/2024, 10:00:00 AM", "now",
  ];
  // not a date on either server
  const badDateQs = ["not-a-date", "2024-13-45", "", true];
  const pickDateQ = () => pick(chance(0.85) ? dateQs : badDateQs);
  // the entities start out typed and linked through every link kind, so
  // where paths of several hops have something to match from the start
  script.push({
    kind: "tx",
    steps: entities.flatMap((e, i) => [
      ["add-triple", e, attrs.id, e],
      ["add-triple", e, attrs.typedNum, nums[i % nums.length]],
      ["add-triple", e, attrs.typedStr, strs[i % strs.length]],
      ["add-triple", e, attrs.typedDate, dates[(i * 3) % dates.length]],
      ["add-triple", e, attrs.typedBool, i % 2 === 0],
      // tpage: two rows with 1, two with 0, two explicit nulls, two with no
      // triple at all (i % 4 === 3)
      ...(i % 4 === 0 ? [["add-triple", e, attrs.typedPage, 1]] : []),
      ...(i % 4 === 1 ? [["add-triple", e, attrs.typedPage, null]] : []),
      ...(i % 4 === 2 ? [["add-triple", e, attrs.typedPage, 0]] : []),
      ["add-triple", e, attrs.owner, owners[i % owners.length]],
      ["add-triple", e, attrs.tags, tags[i % tags.length]],
      ["add-triple", e, attrs.tags, tags[(i + 1) % tags.length]],
      ...(i < 3 ? [["add-triple", e, attrs.profile, profiles[i]]] : []),
    ]),
  });
  // the admin HTTP phase runs here, after the fixed seed data and before the
  // random churn (so both servers compare it on the clean state, and the
  // admin-side page walks below still see the churn)
  script.push({ kind: "admin-phase" });
  const orderKeys = ["serverCreatedAt", "tnum", "tstr", "tdate", "tbool", "tpage"];
  // order keys for generated page walks: the first walks rotate through
  // serverCreatedAt and each typed kind (tpage carries ties, nulls and
  // missing rows), later walks randomize.
  const pageKeys = ["serverCreatedAt", "tpage", "tnum", "tstr", "tdate", "tbool"];
  const pageWhere = () =>
    pick([
      () => ({ tnum: { $gte: pick([-100, -3, 0, 1]) } }),
      () => ({ tstr: { $in: [pick(strs), pick(strs), ...strs.slice(0, 2)] } }),
      () => ({ tdate: { $gte: pick([0, -86400000, 946684800000, 1704067200000]) } }),
      () => ({ tbool: pick([true, false]) }),
      () => ({ "owner.name": pick(names) }),
      () => ({ tdate: { $lt: pick([946684800000, 1704067200000, 1718445600000]) } }),
    ])();
  // nested links on a paged form: the page's full result includes them.
  const pageNested = (ns) =>
    ns === TAG
      ? pick([{ fuzzes: {} }, { fuzzes: { $: { where: { tbool: pick([true, false]) } } } }])
      : pick([
          { owner: {} },
          { tags: {} },
          { profile: {} },
          { owner: {}, tags: {} },
          { owner: {}, tags: {}, profile: {} },
          { owner: { $: { fields: ["name"] } }, tags: {} },
        ]);
  // where paths through the links: one hop, and two or three hops through
  // every link kind in both directions
  const linkPaths = ["owner.name", "owner.id", "tags.label", "tags.id", "profile.handle", "profile.id"];
  const hopPaths = [
    "owner.items.tstr", "tags.fuzzes.tnum", "profile.fuzz.tbool", "owner.items.tags.label",
    "tags.fuzzes.owner.name", "profile.fuzz.owner.name", "tags.fuzzes.profile.handle",
  ];
  const pathValue = (path) => {
    const segs = path.split(".");
    switch (segs.at(-1)) {
      case "name": return pick(names);
      case "label": return pick(tagLabels);
      case "handle": return pick(handles);
      case "tstr": return pick(strs);
      case "tnum": return chance(0.3) ? { [pick(["$gt", "$lte"])]: pick(nums) } : pick(nums);
      case "tbool": return pick([true, false]);
      case "id": return pick({ owner: owners, tags: tags, profile: profiles }[segs.at(-2)]);
    }
    throw new Error(`no value for ${path}`);
  };
  const malformed = (e) =>
    pick([
      ["add-triple", "not-a-uuid", attrs.id, 1],
      ["add-triple", e],
      ["frobnicate", e],
      ["delete-entity", e, 42],
      ["add-triple", e, uuid(), 1],
      ["retract-triple", e, attrs.labels.p1],
      ["add-triple", e, attrs.id, e, { mode: "bogus" }],
      ["rule-params", e, NS, "not-a-map"],
      ["add-triple", e, attrs.owner, "not-a-uuid"],
      ["update-attr", { id: uuid(), "index?": true }],
      ["delete-attr", uuid()],
    ]);
  // lookup refs ([attr-id, value] on a unique attr) as the entity of a step.
  // One that matches nothing creates the entity, with a server-chosen id
  // unless the attr is `id`, so those creations stay in tag / profile,
  // which are never paged by creation time.
  const lookupStep = () =>
    pick([
      () => ["add-triple", [attrs.profileHandle, pick(handles)], attrs.profileBio, pick(values)],
      () => ["deep-merge-triple", [attrs.profileHandle, pick(handles)], attrs.profileBio, { [`k${Math.floor(rand() * 2)}`]: pick(values) }],
      () => ["retract-triple", [attrs.profileHandle, pick(handles)], attrs.profileBio, pick(values)],
      () => ["add-triple", [attrs.profileId, pick(profiles)], attrs.profileBio, pick(values)],
      () => ["add-triple", [attrs.id, pick(entities)], attrs.typedNum, pick(nums)],
      // a rename through the lookup (`tag[lookup('label', 'red')].update({label: ...})`)
      () => ["add-triple", [attrs.tagLabel, pick(tagLabels)], attrs.tagLabel, pick(tagLabels)],
      () => ["delete-entity", [attrs.profileHandle, pick(handles)], PROFILE],
      () => ["delete-entity", [attrs.tagLabel, pick(tagLabels)], TAG],
    ])();
  let p2Deleted = false;
  let pageWalk = 0;
  for (let i = 0; i < rounds; i++) {
    const r = rand();
    if (r < 0.6) {
      // random transaction: 1-4 steps
      const n = 1 + Math.floor(rand() * 4);
      const steps = [];
      // the new grammar a tx exercises (success floor)
      const features = new Set();
      if (chance(0.05)) steps.push(["rule-params", pick(entities), NS, { k: Math.floor(rand() * 3) }]);
      for (let j = 0; j < n; j++) {
        const e = pick(entities);
        const kind = rand();
        if (kind < 0.22) {
          steps.push(["add-triple", e, attrs.id, e]);
          steps.push(["add-triple", e, pick(Object.values(attrs.labels)), pick(values)]);
        } else if (kind < 0.32) {
          steps.push(["add-triple", e, attrs.id, e]);
          steps.push(["add-triple", e, attrs.typedNum, pick(nums)]);
          steps.push(["add-triple", e, attrs.typedStr, pick(strs)]);
        } else if (kind < 0.41) {
          steps.push(["add-triple", e, attrs.id, e]);
          if (chance(0.7)) {
            steps.push(["add-triple", e, attrs.typedDate, pick([...dates, null])]);
            features.add("date");
          }
          if (chance(0.6)) {
            steps.push(["add-triple", e, attrs.typedBool, pick([true, false, null])]);
            features.add("bool");
          }
        } else if (kind < 0.47) {
          steps.push(["add-triple", e, attrs.id, e]);
          steps.push(["deep-merge-triple", e, attrs.labels.p3, { [`k${Math.floor(rand() * 3)}`]: pick(values) }]);
        } else if (kind < 0.51) {
          // checked-type violation: both servers must reject alike
          steps.push(["add-triple", e, attrs.id, e]);
          const [a, bad] = pick([
            [attrs.typedNum, ["oops", true]],
            [attrs.typedDate, ["not-a-date", "2024-13-45", "", true, { d: 1 }]],
            [attrs.typedBool, ["true", 1, 0]],
          ]);
          steps.push(["add-triple", e, a, pick(bad)]);
        } else if (kind < 0.56) {
          // link / unlink, cardinality one
          if (chance(0.7)) steps.push(["add-triple", e, attrs.owner, pick(owners)]);
          else steps.push(["retract-triple", e, attrs.owner, pick(owners)]);
        } else if (kind < 0.62) {
          // has-many link / unlink, to an id or through a value lookup on
          // the unique label (one that matches nothing fails the tx)
          const t = chance(0.6) ? pick(tags) : [attrs.tagLabel, pick(tagLabels)];
          steps.push([chance(0.75) ? "add-triple" : "retract-triple", e, attrs.tags, t]);
          features.add("tags");
        } else if (kind < 0.66) {
          // one-to-one link / unlink: a profile already linked to another
          // entity is a unique violation
          const p = chance(0.6) ? pick(profiles) : [attrs.profileHandle, pick(handles)];
          steps.push([chance(0.75) ? "add-triple" : "retract-triple", e, attrs.profile, p]);
          features.add("profile");
        } else if (kind < 0.72) {
          steps.push(lookupStep());
          features.add("lookup");
        } else if (kind < 0.77) {
          // create / update mode: existence-dependent, must fail alike
          steps.push(["add-triple", e, attrs.id, e, { mode: pick(["create", "update"]) }]);
          steps.push(["add-triple", e, attrs.labels.p1, pick(values)]);
        } else if (kind < 0.81) {
          steps.push(malformed(e));
        } else if (kind < 0.9) {
          steps.push(["retract-triple", e, pick(Object.values(attrs.labels)), pick(values)]);
        } else if (kind < 0.95) {
          steps.push(["delete-entity", e, NS]);
        } else if (chance(0.5)) {
          // tag churn: delete one (its links go with it), or (re)create it
          // under a label that may be taken
          const t = pick(tags);
          if (chance(0.3)) steps.push(["delete-entity", t, TAG]);
          else steps.push(["add-triple", t, attrs.tagId, t], ["add-triple", t, attrs.tagLabel, pick(tagLabels)]);
        } else {
          const p = pick(profiles);
          if (chance(0.3)) steps.push(["delete-entity", p, PROFILE]);
          else steps.push(["add-triple", p, attrs.profileId, p], ["add-triple", p, attrs.profileHandle, pick(handles)]);
        }
      }
      // Not generated: a link whose value lookup names the entity an eid
      // lookup of the same tx creates. Legacy's post-create checks give the
      // link's view check the lookup as its eid (permissioned_transaction.clj
      // :500-503 runs create-lookups-map on the entity's "id", not on the
      // lookup), and run-checks! (:619-621) then refuses the tx with "Could
      // not find the entity for this lookup" though the entity exists. This
      // server links it; the legacy bug is listed in docs/PARITY.md.
      const created = new Set(
        steps.filter(([o, e]) => (o === "add-triple" || o === "deep-merge-triple") && Array.isArray(e)).map(([, e]) => JSON.stringify(e)),
      );
      const linksCreated = ([o, , a, v]) =>
        o === "add-triple" && (a === attrs.tags || a === attrs.profile) && Array.isArray(v) && created.has(JSON.stringify(v));
      script.push({ kind: "tx", steps: steps.filter((st) => !linksCreated(st)), features: [...features] });
    } else if (r < 0.64) {
      // schema churn: delete-attr then restore-attr (p2), or an update-attr
      if (chance(0.5)) {
        if (!p2Deleted) {
          script.push({ kind: "tx", steps: [["delete-attr", attrs.labels.p2]] });
          p2Deleted = true;
        } else {
          script.push({ kind: "tx", steps: [["restore-attr", attrs.labels.p2]] });
          p2Deleted = false;
        }
      } else {
        script.push({ kind: "tx", steps: [["update-attr", { id: attrs.labels.num, "index?": chance(0.5), "checked-data-type": "number" }]] });
      }
    } else if (r < 0.74) {
      // Page walk: ask for one page, feed its real pageInfo cursor into the
      // next request, and repeat while that page says there is another one.
      // The first walks rotate through serverCreatedAt / every typed order,
      // first / last / limit, both directions, offset, where, nested links
      // and the inclusive flag so the floor reaches all of them; later walks
      // randomize. A last walk pages backwards with before; first and limit
      // walks page forwards with after.
      const pageIx = pageWalk++;
      const fixedKeys = ["serverCreatedAt", "tpage", "tnum", "tstr", "tdate", "tbool", "serverCreatedAt", "tpage"];
      let ns = NS;
      let key = pageIx < fixedKeys.length ? fixedKeys[pageIx] : pick(pageKeys);
      if (pageIx >= fixedKeys.length && chance(0.15)) {
        ns = TAG;
        key = "label";
      }
      const modifier = ["first", "last", "limit"][pageIx % 3];
      const backwards = modifier === "last";
      const dir = pageIx % 2 === 0 ? "asc" : "desc";
      const size = 1 + Math.floor(rand() * 3);
      const offset = pageIx % 3 === 2 ? 1 + Math.floor(rand() * 2) : 0;
      const where = pageIx % 2 === 0 || chance(0.4) ? pageWhere() : null;
      const nested = pageIx % 3 !== 0 || chance(0.5) ? pageNested(ns) : null;
      const inclusive = pageIx % 4 === 3 || chance(0.25);
      // the first two walks also run over the admin SSE transport, where
      // result-meta.page-info is visible (legacy's one-shot /admin/query has
      // no page-info)
      script.push({ kind: "paginate", ns, key, dir, size, modifier, backwards, offset, where, nested, inclusive, adminSse: pageIx < 2 });
    } else {
      // random query over the where grammar, links, fields, pagination
      const opts = {};
      const q = rand();
      if (q < 0.08) opts.where = { [pick(["p1", "p2"])]: pick(["a", "b", "c"]) };
      else if (q < 0.15) opts.where = { tnum: { [pick(["$gt", "$gte", "$lt", "$lte"])]: pick(nums) } };
      else if (q < 0.2) opts.where = { tstr: { [pick(["$like", "$ilike"])]: pick(["%a%", "alph%", "%ed", "%ET%"]) } };
      else if (q < 0.26) opts.where = { tdate: { [pick(["$gt", "$gte", "$lt", "$lte"])]: pickDateQ() } };
      else if (q < 0.3) {
        // date equality is by instant; the relative keywords are refused here
        const d = () => pick(chance(0.9) ? dateQs : badDateQs);
        opts.where = { tdate: pick([d(), { $in: [d(), d()] }, { $in: [d(), null] }, { [pick(["$ne", "$not"])]: d() }]) };
      } else if (q < 0.34) {
        const b = () => pick([true, false]);
        // a string, or $like, on a boolean is refused alike
        opts.where = { tbool: pick([b(), { $in: [b(), b()] }, { $in: [true, null] }, { [pick(["$ne", "$not"])]: b() }, { [pick(["$gt", "$lte"])]: b() }, "true", { $like: "t%" }]) };
      } else if (q < 0.38) opts.where = { [pick(["tnum", "owner", "tdate", "tbool", "tags", "profile"])]: { $isNull: pick([true, false]) } };
      else if (q < 0.43) opts.where = { [pick(["tstr", "p1"])]: { [pick(["$in", "in"])]: [pick(strs), pick(strs), "a"] } };
      else if (q < 0.47) opts.where = { [pick(["tstr", "tnum"])]: { [pick(["$ne", "$not"])]: pick([...strs, ...nums]) } };
      else if (q < 0.52) {
        const path = pick(linkPaths);
        opts.where = { [path]: pathValue(path) };
      } else if (q < 0.6) {
        const path = pick(hopPaths);
        opts.where = { [path]: pathValue(path) };
      } else if (q < 0.625) opts.where = { $entityIdStartsWith: pick(entities).slice(0, 8) };
      else if (q < 0.69) {
        const branch = () =>
          pick([
            () => ({ tnum: { $gt: pick(nums) } }),
            () => ({ [pick(["tstr", "owner.name"])]: pick([...strs, ...names]) }),
            () => ({ tdate: { [pick(["$lt", "$gte"])]: pick(dateQs) } }),
            () => ({ tbool: pick([true, false]) }),
            () => ({ "tags.label": pick(tagLabels) }),
            () => {
              const path = pick(hopPaths);
              return { [path]: pathValue(path) };
            },
          ])();
        opts.where = { [pick(["or", "and"])]: [branch(), branch()] };
      } else if (q < 0.72) {
        // invalid on both: comparison on an unindexed attr / $like on a number
        opts.where = pick([{ p1: { $gt: 1 } }, { tnum: { $like: "%1%" } }, { or: [] }]);
      }
      const paged = rand();
      if (paged < 0.25) opts.limit = 1 + Math.floor(rand() * 5);
      else if (paged < 0.4) opts.first = 1 + Math.floor(rand() * 4);
      else if (paged < 0.5) opts.last = 1 + Math.floor(rand() * 4);
      if ((opts.limit || opts.first || opts.last) && rand() < 0.75) {
        opts.order = { [pick(orderKeys)]: pick(["asc", "desc"]) };
      }
      if ((opts.limit || opts.first || opts.last) && rand() < 0.3) opts.offset = Math.floor(rand() * 3);
      // the inclusive flags are validated as booleans whether or not a cursor
      // is given; null is "absent"
      if ((opts.first || opts.last) && chance(0.15)) opts[opts.first ? "afterInclusive" : "beforeInclusive"] = pick([true, false, null, "yes", 1]);
      if (chance(0.12)) opts.fields = pick([["p1"], ["tnum", "tstr"], ["id"], ["p3", "owner"], ["tdate", "tbool"], ["tdate", "tags", "profile"]]);
      if (chance(0.04)) opts.aggregate = "count"; // admin-only: rejected alike
      // A paginated where path through a has-many link keeps one where row per
      // entity on legacy; nesting the same link then reveals the plan-chosen
      // row. That known artifact is handled by pagedWhereOnly when the query
      // does not nest the link; do not generate the ambiguous combination in
      // the random (non-page-walk) queries. Page walks still combine where
      // clauses and nested links, using scalar where paths.
      const pageOpts = opts.limit || opts.first || opts.last || opts.offset;
      if (pageOpts && opts.where && /(tags|items|fuzzes)/.test(JSON.stringify(opts.where))) {
        delete opts.where;
      }
      const form = Object.keys(opts).length ? { $: opts } : {};
      if (chance(0.25)) form.owner = chance(0.5) ? {} : { $: { fields: ["name"] } };
      if (chance(0.2)) form.tags = pick([{}, { $: { where: { label: { $in: [pick(tagLabels), pick(tagLabels)] } } } }, { fuzzes: {} }]);
      if (chance(0.15)) form.profile = pick([{}, { fuzz: { owner: {} } }]);
      if (chance(0.08)) form.$$ruleParams = { k: 1 };
      const rp = rand();
      let root;
      if (rp < 0.08) {
        // owner -> items (reverse of the cardinality-one link)
        const items = chance(0.4)
          ? {}
          : { $: { where: pick([{ tnum: { $gt: 0 } }, { "tags.label": pick(tagLabels) }, { tdate: { $lt: pick(dateQs) } }, { "profile.handle": pick(handles) }]) } };
        root = { [OWNER]: chance(0.3) ? { $: { where: pick([{ "items.tags.label": pick(tagLabels) }, { "items.tdate": { $gte: pick(dateQs) } }]) }, items } : { items } };
      } else if (rp < 0.13) {
        root = {
          [TAG]: pick([
            { fuzzes: {} },
            { $: { where: { "fuzzes.owner.name": pick(names) } }, fuzzes: {} },
            { $: { where: { "fuzzes.tbool": pick([true, false]) } } },
            { $: { where: { "fuzzes.profile.handle": pick(handles) } } },
            { $: { order: { label: pick(["asc", "desc"]) }, first: 1 + Math.floor(rand() * 3) } },
            { fuzzes: { $: { where: { tdate: { $gte: pick(dateQs) } } } } },
          ]),
        };
      } else if (rp < 0.17) {
        root = {
          [PROFILE]: pick([
            { fuzz: {} },
            { fuzz: { owner: {}, tags: {} } },
            { $: { where: { "fuzz.tdate": { $lt: pick(dateQs) } } } },
            { $: { where: { "fuzz.owner.name": pick(names) } }, fuzz: {} },
            { $: { where: { fuzz: { $isNull: pick([true, false]) } } } },
            { $: { where: { handle: { $in: [pick(handles), pick(handles)] } } } },
          ]),
        };
      } else {
        root = { [NS]: form };
      }
      script.push({ kind: "query", q: root });
    }
  }
  // Fixed regression cases from nightly seed 31299. Keep the shape here to
  // exercise it on every run: an `id`-attr lookup creates an entity that the
  // same tx then deletes. Legacy's post-create lookup fetch refuses this tx
  // (documented
  // bug); Rust commits the create + delete. The named exception below pins
  // both replies. The second tx is the negative control: a truly missing
  // link-value lookup with no same-tx create/delete must stay a strict
  // two-sided validation error, not be swallowed by that exception.
  const lookupRegressionId = mk();
  script.push({
    kind: "tx",
    regression: true,
    steps: [
      ["add-triple", [attrs.profileId, lookupRegressionId], attrs.profileBio, "lookup-create-then-delete"],
      ["delete-entity", lookupRegressionId, PROFILE],
    ],
  });
  // Nightly seed 31299's 400-round shape mixes the same create-then-delete
  // with an unrelated write and a retract through a non-id lookup, whose
  // target the harness cannot name statically. The id lookup updates an
  // entity that already exists, so legacy's rollback leaves it while Rust
  // deletes it; the mixed exception masks the known entities it records.
  const mixedLookupTarget = mk();
  const mixedLookupHelper = mk();
  const mixedLookupHelperHandle = `mixed-lookup-helper-${seed}`;
  script.push({
    kind: "tx",
    regression: true,
    steps: [
      ["add-triple", mixedLookupTarget, attrs.profileId, mixedLookupTarget],
      ["add-triple", mixedLookupTarget, attrs.profileHandle, `mixed-lookup-target-${seed}`],
      ["add-triple", mixedLookupTarget, attrs.profileBio, "before"],
      ["add-triple", mixedLookupHelper, attrs.profileId, mixedLookupHelper],
      ["add-triple", mixedLookupHelper, attrs.profileHandle, mixedLookupHelperHandle],
    ],
  });
  script.push({
    kind: "tx",
    regression: true,
    steps: [
      ["add-triple", [attrs.profileId, mixedLookupTarget], attrs.profileBio, "after"],
      ["retract-triple", [attrs.profileHandle, mixedLookupHelperHandle], attrs.profileBio, "never"],
      ["add-triple", entities[0], attrs.labels.p1, `mixed-lookup-${seed}`],
      ["delete-entity", mixedLookupTarget, PROFILE],
    ],
  });
  // Nightly seed 32446's tx140: the id lookup creates a fresh entity (legacy
  // refuses only then; the tx above updates an existing one, which legacy
  // commits) and a non-id lookup step writes. Legacy rolls the helper's bio
  // back, Rust commits it, and the read right after sees the helper differ.
  // The harness resolves the handle lookup on both servers before the tx and
  // must mask exactly that helper (checked below as MIXED LOOKUP RESOLUTION).
  const mixedLookupCreated = mk();
  script.push({
    kind: "tx",
    regression: true,
    steps: [
      ["deep-merge-triple", [attrs.profileHandle, mixedLookupHelperHandle], attrs.profileBio, { k1: [1, 2] }],
      ["add-triple", [attrs.id, mixedLookupCreated], attrs.labels.p1, `mixed-lookup-created-${seed}`],
      ["delete-entity", mixedLookupCreated, NS],
    ],
  });
  script.push({
    kind: "query",
    regression: true,
    mixedLookupHelper,
    q: { [PROFILE]: { $: { where: { handle: mixedLookupHelperHandle } } } },
  });
  script.push({
    kind: "tx",
    regression: true,
    steps: [
      ["add-triple", entities[0], attrs.profile, [attrs.profileHandle, "lookup-regression-missing"]],
    ],
  });
  // A batch with both an unknown attr and a missing link-value lookup
  // (nightly seed 31255): legacy's INSERT plan sometimes raises for the attr
  // (`sql-raise`) and sometimes answers the lookup validation error, while
  // Rust always answers the lookup. Both row orders are fixed here so PR
  // runs exercise the shape and the narrowly pinned exception.
  const unknownBeforeMissingAttr = mk();
  script.push({
    kind: "tx",
    regression: true,
    steps: [
      ["add-triple", entities[0], unknownBeforeMissingAttr, "lookup-regression-unknown-first"],
      ["add-triple", entities[0], attrs.profile, [attrs.profileHandle, "lookup-regression-mixed-missing"]],
    ],
  });
  const missingBeforeUnknownAttr = mk();
  script.push({
    kind: "tx",
    regression: true,
    steps: [
      ["add-triple", entities[0], attrs.profile, [attrs.profileHandle, "lookup-regression-mixed-missing"]],
      ["add-triple", entities[0], missingBeforeUnknownAttr, "lookup-regression-unknown-second"],
    ],
  });
  // Fixed regression case from nightly seed 31642. Its mismatch was at round
  // 411, past PR depth: a delete-entity lookup as the first step must not move
  // a later delete group behind the add group. Legacy computes op-group order
  // from the raw steps before it drops the missed lookup, so the delete group
  // runs first and the add group re-creates the entity; Rust used to derive
  // the order after dropping the lookup, run the add group first and leave the
  // entity deleted. The full read below pins the surviving entity on both
  // servers (`crates/instant-core/tests/tx_test.rs` has the unit-level case).
  const recreatedByLaterAdd = mk();
  script.push({
    kind: "tx",
    regression: true,
    steps: [
      ["delete-entity", [attrs.profileHandle, "op-order-regression-missing"], PROFILE],
      ["add-triple", recreatedByLaterAdd, attrs.id, recreatedByLaterAdd],
      ["add-triple", recreatedByLaterAdd, attrs.labels.p3, 1],
      ["delete-entity", recreatedByLaterAdd, NS],
    ],
  });
  script.push({ kind: "query", q: { [NS]: {} } });
  // A final hop seed and read: random churn can delete or unlink every entity
  // a generated multi-hop where clause would match, which used to leave the
  // `hops` floor with ten queries and no data (seed 31255). Re-create one
  // owner, tag and entity with a known chain, then read it through a
  // three-segment path so the feature always compares rows, not only errors.
  const hopOwner = mk();
  const hopTag = mk();
  const hopLabel = `hop-${seed}`;
  script.push({
    kind: "tx",
    steps: [
      ["add-triple", hopOwner, attrs.ownerId, hopOwner],
      ["add-triple", hopOwner, attrs.ownerName, hopLabel],
      ["add-triple", hopTag, attrs.tagId, hopTag],
      ["add-triple", hopTag, attrs.tagLabel, hopLabel],
      ["add-triple", entities[0], attrs.id, entities[0]],
      ["add-triple", entities[0], attrs.typedStr, hopLabel],
      ["add-triple", entities[0], attrs.owner, hopOwner],
      ["add-triple", entities[0], attrs.tags, hopTag],
    ],
  });
  script.push({
    kind: "query",
    q: { [NS]: { $: { where: { "owner.items.tstr": { $isNull: false } } }, owner: {} } },
  });
  // Fixed regression from nightly seeds 32047 / 32139. Legacy's add/retract
  // hash `value_md5` from the raw JSON text, but deep-merge-multi! rewrites it
  // from Postgres' canonical jsonb text, so a later retract with the same
  // object value no longer matches on legacy and the merged triple survives
  // until the entity is deleted. Rust uses the canonical hash everywhere and
  // removes it. A second identical retract (seed 32139) still misses on
  // legacy, so the stale-read exception has to follow the retract chain. Then
  // delete the entity so both final tables agree.
  const staleRetractId = mk();
  script.push({
    kind: "tx",
    regression: true,
    steps: [
      ["add-triple", staleRetractId, attrs.id, staleRetractId],
      ["add-triple", staleRetractId, attrs.labels.p3, { k: 1 }],
    ],
  });
  script.push({
    kind: "tx",
    regression: true,
    steps: [["deep-merge-triple", staleRetractId, attrs.labels.p3, { k2: null }]],
  });
  // a retract of another value in between matches nothing on either server
  // (nightly seed 128465 retracted `1` and `[1,2]` before the stale value)
  script.push({
    kind: "tx",
    regression: true,
    steps: [["retract-triple", staleRetractId, attrs.labels.p3, [1, 2]]],
  });
  script.push({
    kind: "tx",
    regression: true,
    steps: [["retract-triple", staleRetractId, attrs.labels.p3, { k: 1 }]],
  });
  script.push({
    kind: "tx",
    regression: true,
    steps: [["retract-triple", staleRetractId, attrs.labels.p3, { k: 1 }]],
  });
  script.push({
    kind: "query",
    regression: true,
    q: { [NS]: { $: { where: { id: staleRetractId } } } },
  });
  script.push({
    kind: "tx",
    regression: true,
    steps: [["delete-entity", staleRetractId, NS]],
  });
  // Fixed regression from nightly seed 128235: an item with no `id` triple
  // (link steps alone made it; the seed's item lost its id to a delete and
  // was linked again) under a nested where on another link. Legacy's child
  // where patterns join the link pattern without the id attr, so it
  // matches; a `$isNull` leaf, which legacy anchors on the item's own id
  // triple, must not. Then delete all three so the final reads agree.
  const idlessOwner = mk();
  const idlessTag = mk();
  const idlessItem = mk();
  const idlessLabel = `idless-${seed}`;
  script.push({
    kind: "tx",
    regression: true,
    steps: [
      ["add-triple", idlessOwner, attrs.ownerId, idlessOwner],
      ["add-triple", idlessOwner, attrs.ownerName, idlessLabel],
      ["add-triple", idlessTag, attrs.tagId, idlessTag],
      ["add-triple", idlessTag, attrs.tagLabel, idlessLabel],
      ["add-triple", idlessItem, attrs.owner, idlessOwner],
      ["add-triple", idlessItem, attrs.tags, idlessTag],
    ],
  });
  script.push({
    kind: "query",
    regression: true,
    q: { [OWNER]: { $: { where: { id: idlessOwner } }, items: { $: { where: { "tags.label": idlessLabel } } } } },
  });
  script.push({
    kind: "query",
    regression: true,
    q: { [OWNER]: { $: { where: { id: idlessOwner } }, items: { $: { where: { tags: { $isNull: false } } } } } },
  });
  script.push({
    kind: "tx",
    regression: true,
    steps: [
      ["delete-entity", idlessItem, NS],
      ["delete-entity", idlessOwner, OWNER],
      ["delete-entity", idlessTag, TAG],
    ],
  });
  // final full queries on every namespace, both directions of every link
  script.push({ kind: "query", q: { [TAG]: { fuzzes: {} } } });
  script.push({ kind: "query", q: { [PROFILE]: { fuzz: {} } } });
  script.push({ kind: "query", q: { [NS]: { owner: {}, tags: {}, profile: {} } } });
  script.push({ kind: "query", q: { [OWNER]: { items: {} } } });

  // Admin HTTP phase: the admin SDK's op grammar (create / update / merge /
  // link / unlink / delete / ruleParams, lookup strings / pairs / objects,
  // throw-on-missing-attrs?) and queries over the same typed attrs, dates,
  // booleans, links, lookups, where grammar, fields, orders and pagination.
  // It runs right after the seed data and before the random churn (marker
  // below) on fixed ids only; the one auto-created attr's entity is deleted
  // again so later reads do not depend on a server-chosen attr id.
  const admin = { txs: [], queries: [] };
  const atx = (steps, flags = {}) => admin.txs.push({ steps, ...flags });
  const aq = (q, inference = false, label = null) => admin.queries.push({ q, inference, label });
  const adminMissingEntity = mk();
  const adminMissingYesEntity = mk();
  const adminAutoEntity = mk();
  const adminUpsertEntity = mk();
  const adminEmpty = mk();
  const adminRefEntity = mk();
  const adminRefProfile = mk();
  const adminRefHandle = `adminref-${seed}`;
  const adminTagLabel = "red";
  const adminMissingLabel = `adminMissing${seed}`;
  const adminMissingYesLabel = `adminMissingYes${seed}`;
  const adminAutoLabel = `adminAuto${seed}`;
  const lookup = (label, value) => `lookup__${label}__${JSON.stringify(value)}`;
  const e0 = entities[0];
  atx([["create", NS, adminEmpty, { p1: "admin-empty" }]]);
  atx([["update", NS, e0, {
    p1: pick(values),
    tnum: pick(nums),
    tstr: pick(strs),
    tdate: pick(dates),
    tbool: pick([true, false]),
  }]]);
  atx([["update", NS, entities[1], { tdate: "2024-06-15T12:00:00+02:00", tbool: false }]]);
  atx([["update", NS, entities[1], { tnum: "oops" }]]);
  atx([["update", NS, entities[1], { tdate: pick(["not-a-date", "2024-13-45", "", true, { d: 1 }]) }]]);
  atx([["update", NS, entities[1], { tbool: "true" }]]);
  atx([["create", NS, entities[2], { p1: pick(values), tnum: pick(nums) }]]);
  atx([["update", NS, e0, { p1: pick(values) }, { upsert: false }]]);
  atx([["update", NS, adminUpsertEntity, { p1: pick(values) }, { upsert: false }]]);
  atx([["update", NS, adminUpsertEntity, { p1: pick(values) }, { upsert: true }]]);
  atx([["merge", NS, entities[2], { p3: { k: pick(values) } }]]);
  atx([["update", NS, entities[2], { p3: { k2: pick(values) } }]]);
  atx([["link", NS, e0, { owner: pick(owners) }]]);
  atx([["link", NS, e0, { tags: [pick(tags), pick(tags)] }]]);
  atx([["link", NS, e0, { profile: pick(profiles) }]]);
  atx([["unlink", NS, e0, { profile: profiles }]]);
  atx([["unlink", NS, e0, { tags: [pick(tags)] }]]);
  atx([["unlink", NS, e0, { owner: pick(owners) }]]);
  atx([["link", OWNER, pick(owners), { items: pick(entities) }]]);
  atx([["link", TAG, pick(tags), { fuzzes: pick(entities) }]]);
  atx([["link", PROFILE, pick(profiles), { fuzz: pick(entities) }]]);
  atx([["unlink", OWNER, pick(owners), { items: pick(entities) }]]);
  // lookups in every admin form: the SDK's lookup__ string, an [attr, value]
  // pair and a single-key object, as the entity and as a link target
  atx([["update", NS, lookup("id", e0), { p1: pick(values) }]]);
  atx([["update", NS, ["id", e0], { p1: pick(values) }]]);
  atx([["update", NS, { id: e0 }, { p1: pick(values) }]]);
  atx([["link", NS, lookup("id", e0), {
    tags: [lookup("label", adminTagLabel), pick(tags)],
  }]]);
  atx([["link", NS, entities[3], { tags: [["label", adminTagLabel]] }]]);
  atx([["link", NS, entities[3], { tags: [{ label: adminTagLabel }] }]]);
  // a ref lookup on its own fixed entity/profile, so a lookup that matches
  // nothing can never mint a server-chosen NS id that a later page walk would
  // order differently
  atx([["create", NS, adminRefEntity, { p1: "admin-ref" }]]);
  atx([["create", PROFILE, adminRefProfile, { handle: adminRefHandle, bio: "ref" }]]);
  atx([["link", NS, adminRefEntity, { profile: adminRefProfile }]]);
  atx([["update", NS, lookup("profile.id", adminRefProfile), { p1: pick(values) }]]);
  atx([["link", NS, adminRefEntity, { profile: lookup("id", adminRefProfile) }]]);
  atx([["ruleParams", NS, e0, { k: pick([0, 1]) }]]);
  // throw-on-missing-attrs? true refuses the missing label; false (default)
  // auto-creates it on the throwaway entity, which is deleted again
  atx([["create", NS, adminMissingEntity, { p1: pick(values), [adminMissingLabel]: 1 }]], {
    "throw-on-missing-attrs?": true,
  });
  // legacy's boolean coercion: a string is truthy too
  atx([["create", NS, adminMissingYesEntity, { p1: pick(values), [adminMissingYesLabel]: 1 }]], {
    "throw-on-missing-attrs?": "yes",
  });
  atx([["update", NS, adminAutoEntity, { [adminAutoLabel]: pick(values) }]]);
  atx([["delete", NS, adminAutoEntity]]);
  atx([["delete", NS, entities[7]]]);
  // the admin route takes the SDK op grammar, not raw client tx-steps
  atx([["add-triple", e0, attrs.id, e0]]);
  atx([["frobnicate", NS, e0, {}]]);
  atx([["update", NS, "not-a-uuid", { p1: 1 }]]);
  aq({ [NS]: { owner: {}, tags: {}, profile: {} } });
  aq({ [NS]: { owner: {}, tags: {}, profile: {} } }, true);
  aq({ [NS]: { owner: {}, tags: {}, profile: {} } }, "yes");
  aq({ [NS]: { owner: {}, tags: {}, profile: {} } }, 0);
  aq({ [OWNER]: { items: {} } });
  aq({ [OWNER]: { items: {} } }, true);
  aq({ [TAG]: { fuzzes: {} } });
  aq({ [PROFILE]: { fuzz: {} } }, true);
  aq({
    [NS]: {
      $: { where: { tnum: { $gte: pick(nums) } }, order: { tdate: "desc" }, limit: 3 },
      owner: {},
      tags: {},
    },
  });
  aq({
    [NS]: {
      $: { where: { tdate: { $lt: pick(dateQs) } }, first: 2, order: { tnum: "asc" }, afterInclusive: true },
      owner: {},
    },
  });
  aq({ [NS]: { $: { where: { tbool: pick([true, false]), "owner.items.tstr": pick(strs) } } } });
  aq({ [NS]: { $: { where: { and: [{ tnum: { $gt: 0 } }, { tstr: { $like: "%a%" } }] } } } });
  aq({ [NS]: { $: { where: { or: [{ tnum: { $gt: 0 } }, { tstr: pick(strs) }] } } } });
  aq({ [NS]: { $: { where: { tdate: { $gte: pick(dateQs) } }, order: { tdate: "asc" }, last: 2 }, owner: {} } });
  aq({ [NS]: { $: { where: { tags: { $isNull: true } } } } });
  aq({ [NS]: { $: { where: { "owner.name": { $isNull: false } } } } });
  aq({ [NS]: { $: { fields: ["p1", "tdate", "tbool", "owner"], where: { tbool: true }, order: { tdate: "desc" }, limit: 2 } } });
  aq({ [NS]: { $: { order: { id: "asc" }, limit: 2, offset: 1 } } });
  aq({ [NS]: { $: { where: { id: adminEmpty } }, owner: {}, profile: {} } }, true);
  aq({ $$ruleParams: { k: 1 }, [NS]: { $: { where: { tnum: { $gt: 0 } } }, owner: {} } });
  // $aggregate is admin-only; legacy's one-shot object tree drops the count,
  // this server keeps {count} (the socket fuzz compares the count itself)
  aq({ [NS]: { $: { aggregate: "count" } } }, false, "aggregate");
  // invalid on both servers, compared by the admin error envelope. The
  // mixed invalid $in (nightly seed 32141) also pins legacy's set-order
  // choice: the boolean's error comes before the unparseable date string's,
  // regardless of the request order.
  aq({ [NS]: { $: { where: { p1: { $gt: 1 } } } } });
  aq({ [NS]: { $: { where: { tnum: { $like: "%1%" } } } } });
  aq({ [NS]: { $: { where: { or: [] } } } });
  aq({ [NS]: { $: { where: { tdate: { $in: ["2024-13-45", true] } }, fields: ["tnum", "tstr"] }, owner: {} } });
  aq({ [NS]: { $: { where: { tdate: { $in: [true, "2024-13-45"] } } } } });
  script.admin = admin;

  // what each label of a namespace names: [attr id, namespace a link leads
  // to, whether it is the link's reverse, whether it can reach several
  // entities] (pagedWhereOnly resolves where paths with it)
  script.schema = {
    [NS]: {
      ...Object.fromEntries(Object.entries(attrs.labels).map(([l, id]) => [l, [id]])),
      id: [attrs.id],
      tnum: [attrs.typedNum],
      tstr: [attrs.typedStr],
      tdate: [attrs.typedDate],
      tbool: [attrs.typedBool],
      tpage: [attrs.typedPage],
      owner: [attrs.owner, OWNER],
      tags: [attrs.tags, TAG, false, true],
      profile: [attrs.profile, PROFILE],
    },
    [OWNER]: { id: [attrs.ownerId], name: [attrs.ownerName], items: [attrs.owner, NS, true, true] },
    [TAG]: { id: [attrs.tagId], label: [attrs.tagLabel], fuzzes: [attrs.tags, NS, true, true] },
    [PROFILE]: { id: [attrs.profileId], handle: [attrs.profileHandle], bio: [attrs.profileBio], fuzz: [attrs.profile, NS, true] },
  };
  // the value-edge battery (value-edges.mjs) on its own namespace; its ids
  // come after every other id so the main script's ids do not move
  script.valueEdges = buildValueEdges(mk, seed);

  // Fixed regression from nightly seed 134286: a write that depends on what a
  // rolled-back mixed lookup tx left behind. The second tx has the mixed
  // shape and links the holder to a profile through the unique `profile`
  // link: legacy rolls it back, Rust commits it. The third links another
  // entity to that profile, which is still free on legacy and taken here
  // (`unique-value-held-by-rolled-back-write`, checked below as ROLLED-BACK
  // CLAIM), and the read shows who holds it. Then delete all three so the
  // final reads agree. Its ids come last, for the same reason as the
  // battery's; its ops go right before the four final reads.
  const claimHolder = mk();
  const claimant = mk();
  const claimedProfile = mk();
  const claimLookupCreated = mk();
  const claimHandle = `rolled-back-claim-${seed}`;
  const tx = (...steps) => ({ kind: "tx", regression: true, steps });
  script.splice(
    script.length - 4,
    0,
    tx(
      ["add-triple", claimHolder, attrs.id, claimHolder],
      ["add-triple", claimant, attrs.id, claimant],
      ["add-triple", claimedProfile, attrs.profileId, claimedProfile],
      ["add-triple", claimedProfile, attrs.profileHandle, claimHandle],
    ),
    tx(
      ["add-triple", claimHolder, attrs.profile, claimedProfile],
      ["delete-entity", claimLookupCreated, PROFILE],
      ["add-triple", [attrs.profileId, claimLookupCreated], attrs.profileBio, null],
    ),
    tx(
      ["add-triple", claimant, attrs.labels.p1, claimHandle],
      ["add-triple", claimant, attrs.profile, claimedProfile],
    ),
    {
      kind: "query",
      regression: true,
      rolledBackClaim: { holder: claimHolder, claimant },
      q: { [PROFILE]: { $: { where: { handle: claimHandle } }, fuzz: {} } },
    },
    tx(
      ["delete-entity", claimHolder, NS],
      ["delete-entity", claimant, NS],
      ["delete-entity", claimedProfile, PROFILE],
    ),
  );

  // Fixed regression from nightly seed 138927: a rolled-back mixed lookup tx
  // reorders a page both servers return whole, so only its cursor moves. Four
  // rows hold tnum 0, 1, 1, 100; the second tx sets the first 1 to 7 (legacy
  // rolls it back). The last three are then the same rows on both servers,
  // but start at the written row on legacy and at the other 1 here (checked
  // below as ROLLED-BACK CURSOR). Ids and place as above.
  const cursorRows = [0, 1, 1, 100].map((tnum) => [mk(), tnum]);
  const cursorLookupCreated = mk();
  const cursorTag = `rolled-back-cursor-${seed}`;
  script.splice(
    script.length - 4,
    0,
    tx(
      ...cursorRows.flatMap(([e, tnum]) => [
        ["add-triple", e, attrs.id, e],
        ["add-triple", e, attrs.typedNum, tnum],
        ["add-triple", e, attrs.typedStr, cursorTag],
      ]),
    ),
    tx(
      ["add-triple", [attrs.id, cursorRows[1][0]], attrs.typedNum, 7],
      ["add-triple", [attrs.profileId, cursorLookupCreated], attrs.profileBio, "c"],
      ["delete-entity", cursorLookupCreated, PROFILE],
    ),
    {
      kind: "paginate",
      regression: true,
      rolledBackCursor: { legacy: cursorRows[1][0], rust: cursorRows[2][0] },
      ns: NS,
      key: "tnum",
      dir: "asc",
      size: 3,
      modifier: "last",
      backwards: true,
      offset: 0,
      where: { tstr: cursorTag },
      nested: null,
      inclusive: false,
      adminSse: false,
    },
    tx(...cursorRows.map(([e]) => ["delete-entity", e, NS])),
  );
  return script;
}

async function runOn(serverName, script) {
  const { url, appId } = SERVERS[serverName];
  const conn = connect(url, appId, serverName);
  await conn.open;
  conn.send({ "client-event-id": uuid(), op: "init", "app-id": appId, versions: { "@instantdb/core": "v0.21.0" } });
  await conn.waitFor((m) => m.op === "init-ok");

  const queryResults = [];
  const adminResults = [];
  // by adminResults index: the same query without its `fields`, for the
  // admin-fields-hide-links exception only (never compared itself)
  const adminWitness = {};
  let lastTxId = 0;
  let violations = 0;
  let txOk = 0;
  // committed transacts per grammar feature (success floor)
  const txOkBy = {};
  let watermarkLags = 0;

  const query = async (q) => {
    conn.takeNewFrames();
    const ceid = uuid();
    conn.send({ "client-event-id": ceid, op: "add-query", q });
    const reply = await conn.waitFor(
      (m) =>
        ((m.op === "add-query-ok" || m.op === "add-query-exists") && canon(m.q) === canon(q)) ||
        (m.op === "error" && m["client-event-id"] === ceid),
    );
    if (reply.op === "add-query-ok") {
      // add-query-ok's processed-tx-id is the invalidator watermark, which
      // legacy legitimately reports behind the last confirmed tx; track as
      // informational only (the hard >= invariant applies to refresh-ok,
      // covered by the replay scenario)
      if (!(reply["processed-tx-id"] >= lastTxId)) watermarkLags++;
      conn.takeNewFrames();
      conn.send({ "client-event-id": uuid(), op: "remove-query", q });
      await conn.waitFor((m) => m.op === "remove-query-ok" && canon(m.q) === canon(q));
      return { result: projectTriples(reply.result), raw: reply.result };
    }
    if (reply.op === "error") return { error: errorOf(reply) };
    return { error: { type: "unexpected", op: reply.op } };
  };

  // Resolve a mixed lookup rollback tx's non-id lookups (see
  // MIXED_LOOKUP_ROLLBACK_EXCEPTION) to the entity each names on this server
  // right before the tx runs. Only a scenario-chosen id counts: a lookup that
  // matches nothing, or an entity with a server-chosen id, stays unresolved.
  const lookupTargets = {};
  const resolveLookup = async ([attrId, value]) => {
    const identity = attrIdentity.get(attrId);
    if (!identity || typeof value !== "string") return null;
    const [ns, label] = identity;
    const r = await query({ [ns]: { $: { where: { [label]: value } } } });
    const hits = (r.result?.triples ?? []).filter(([, a, v]) => a === attrId && v === value).map(([e]) => e);
    return hits.length === 1 && isFixedId(hits[0]) ? hits[0] : null;
  };

  for (const [i, op] of script.entries()) {
    const unknownLookups = mixedLookupCreateDelete(op)?.unknownLookups ?? [];
    if (unknownLookups.length) {
      lookupTargets[i] = [];
      for (const ref of unknownLookups) lookupTargets[i].push(await resolveLookup(ref));
    }
    // each op only ever matches frames that arrive after it was sent
    conn.takeNewFrames();
    const ceid = uuid();
    if (op.kind === "admin-phase") {
      for (const t of script.admin?.txs ?? []) {
        const body = { steps: t.steps };
        if ("throw-on-missing-attrs?" in t) body["throw-on-missing-attrs?"] = t["throw-on-missing-attrs?"];
        const r = await adminHttp(serverName, "/admin/transact", body);
        adminResults.push({
          kind: "admin-tx",
          steps: t.steps,
          flags: t["throw-on-missing-attrs?"] ?? null,
          ...adminTxView(r),
        });
      }
      for (const q of script.admin?.queries ?? []) {
        const r = await adminHttp(serverName, "/admin/query", { query: q.q, "inference?": q.inference });
        adminResults.push({
          kind: "admin-query-fixed",
          label: q.label,
          q: normalize(q.q),
          inference: q.inference,
          ...adminQueryView(r, q.q),
        });
      }
      // keep queryResults slot-aligned with the script for the fixed
      // regression checks below
      queryResults.push({ i, kind: "admin-phase" });
    } else if (op.kind === "tx") {
      conn.send({ "client-event-id": ceid, op: "transact", "tx-steps": op.steps });
      const reply = await conn.waitFor(
        (m) => ["transact-ok", "error"].includes(m.op) && m["client-event-id"] === ceid,
      );
      if (reply.op === "transact-ok") {
        txOk++;
        for (const f of op.features ?? []) txOkBy[f] = (txOkBy[f] ?? 0) + 1;
        // invariant: tx-ids strictly increase per server
        if (!(reply["tx-id"] > lastTxId)) {
          console.error(`[${serverName}] tx-id not increasing at op ${i}: ${reply["tx-id"]} <= ${lastTxId}`);
          violations++;
        }
        lastTxId = reply["tx-id"];
        // every outcome takes a slot, so one transact that commits on a
        // single server shows up as itself instead of shifting every later
        // comparison
        queryResults.push({ i, tx: "ok" });
      } else {
        queryResults.push({ i, error: errorOf(reply) });
      }
    } else if (op.kind === "query") {
      const r = await query(op.q);
      queryResults.push({ i, q: op.q, ...(r.error ? { error: r.error } : { result: r.result }) });
      // the same question over the admin one-shot route, with the option the
      // SDK sends (`inference?` when the app has a schema). Vary it so both
      // singular and array link shapes are compared.
      if (
        !adminMirrorUnsafe(op.q) &&
        !adminDateBooleanUnsafe(op.q) &&
        !adminNestedCycle(op.q, script.schema) &&
        !adminNestedWherePathUnsafe(op.q)
      ) {
        const inference = i % 3 === 0;
        const ar = await adminHttp(serverName, "/admin/query", { query: op.q, "inference?": inference });
        adminResults.push({
        i,
        kind: "admin-query",
        q: normalize(op.q),
        inference,
        ...adminQueryView(ar, op.q),
      });
        const wq = withoutFields(op.q);
        if (wq) {
          const wr = await adminHttp(serverName, "/admin/query", { query: wq, "inference?": inference });
          adminWitness[adminResults.length - 1] = adminQueryView(wr, wq).result;
        }
      }
    } else if (op.kind === "paginate") {
      // Walk the pages with each server's own pageInfo cursors, and compare
      // every page's full result plus its page-info. Cursors are sent back
      // raw (the fourth slot is the server-local triple timestamp) but
      // compared normalized.
      const { ns, key, dir, size, modifier, backwards, offset, where, nested, inclusive } = op;
      const formFor = (cursor, first) => {
        const $ = { order: { [key]: dir } };
        if (modifier === "last") $.last = size;
        else if (modifier === "first") $.first = size;
        else $.limit = size;
        if (first && offset > 0) $.offset = offset;
        if (cursor) $[backwards ? "before" : "after"] = cursor;
        if (where) $.where = where;
        return { [ns]: { $, ...(nested ?? {}) } };
      };
      const featuresFor = (cursor, first, extra = []) => {
        const f = [`pagination.${modifier}`, ...pageFeatures(key, dir), ...extra];
        if (first && offset > 0) f.push("pagination.offset");
        if (cursor) f.push(`pagination.${backwards ? "before" : "after"}`);
        if (where) f.push("pagination.where");
        if (nested && Object.keys(nested).length) f.push("pagination.nested");
        return f;
      };
      const pages = [];
      let cursor = null;
      let firstCursor = null;
      let error = null;
      for (let pageNo = 0; pageNo < 30; pageNo++) {
        const pageForm = formFor(cursor, pageNo === 0);
        const r = await query(pageForm);
        const ar = await adminHttp(serverName, "/admin/query", { query: pageForm, "inference?": false });
        adminResults.push({
          i,
          kind: "admin-paginate-page",
          pageNo,
          q: normalize(pageForm),
          ...adminQueryView(ar, pageForm),
        });
        const features = featuresFor(cursor, pageNo === 0);
        if (r.error) {
          pages.push({ features, error: r.error });
          error = r.error;
          break;
        }
        const rawInfo = pageInfoOf(r.raw, ns);
        if (rawInfo) features.push("pagination.pageInfo");
        pages.push({
          features,
          result: { triples: r.result.triples, pageInfo: normalizePageInfo(rawInfo, key) },
        });
        if (pageNo === 0) firstCursor = rawInfo?.[backwards ? "start-cursor" : "end-cursor"] ?? null;
        // Legacy's string-order page flags are the documented result
        // exception below, so a string-order walk stops after its first page
        // (its rows and page-info are still compared; the other orders are
        // the ones that follow real cursors).
        if (isStringOrderPage(op)) break;
        const more = backwards ? rawInfo?.["has-previous-page?"] : rawInfo?.["has-next-page?"];
        const next = backwards ? rawInfo?.["start-cursor"] : rawInfo?.["end-cursor"];
        if (!more || !next) break;
        cursor = next;
      }
      // An inclusive page from the first page's boundary cursor: the
      // boundary row must come back with its page-info on both servers.
      let inclusivePage;
      if (inclusive && firstCursor) {
        const $ = { order: { [key]: dir } };
        if (modifier === "last") $.last = size;
        else if (modifier === "first") $.first = size;
        else $.limit = size;
        $[backwards ? "before" : "after"] = firstCursor;
        $[backwards ? "beforeInclusive" : "afterInclusive"] = true;
        if (where) $.where = where;
        const pageForm = { [ns]: { $, ...(nested ?? {}) } };
        const r = await query(pageForm);
        const ar = await adminHttp(serverName, "/admin/query", { query: pageForm, "inference?": false });
        adminResults.push({
          i,
          kind: "admin-inclusive-page",
          q: normalize(pageForm),
          ...adminQueryView(ar, pageForm),
        });
        const features = featuresFor(firstCursor, false, ["pagination.inclusive"]);
        const rawInfo = r.error ? null : pageInfoOf(r.raw, ns);
        if (rawInfo) features.push("pagination.pageInfo");
        inclusivePage = r.error
          ? { features, error: r.error }
          : { features, result: { triples: r.result.triples, pageInfo: normalizePageInfo(rawInfo, key) } };
      }
      queryResults.push({ i, paginate: op, pages, ...(inclusivePage ? { inclusivePage } : {}), ...(error ? { error } : {}) });
      if (op.adminSse) {
        adminResults.push({ i, kind: "admin-sse-paginate", paginate: op, pages: await adminSseWalk(serverName, op) });
      }
    }
  }
  if (watermarkLags) {
    console.log(`[${serverName}] add-query watermark lagged last tx ${watermarkLags} times (informational)`);
  }
  await settle([conn], 500);
  conn.close();
  return { queryResults, adminResults, adminWitness, violations, txOk, txOkBy, lookupTargets };
}

// An error compares by type and status. Its message rides along
// non-enumerable, so canon() leaves it out; mismatch reports print it and
// EXCEPTIONS may pin it.
function errorOf(reply) {
  const error = { type: reply.type, status: reply.status };
  Object.defineProperty(error, "message", { value: reply.message, enumerable: false });
  return error;
}

// The client flattens a result's join-rows into a set of [e a v] triples
// (model/instaqlResult.js:1-25); t is a server timestamp and the order is
// the server's, so neither is compared. Unlike lib.mjs projectResult, values
// stay raw: its normalize turns numbers past 1e12 into "<ts>", and here
// those are epoch-ms dates the script wrote. Only uuids a server chose
// (entities a lookup on a non-id attr created) become "<uuid>" on both.
function projectTriples(result) {
  const triples = [];
  const walk = (nodes) => {
    for (const node of nodes ?? []) {
      for (const rows of node?.data?.["datalog-result"]?.["join-rows"] ?? []) {
        for (const [e, a, v] of rows) triples.push([normalize(e), normalize(a), typeof v === "string" ? normalize(v) : v]);
      }
      walk(node?.["child-nodes"]);
    }
  };
  walk(result);
  const deduped = [...new Map(triples.map((t) => [canon(t), t])).values()];
  deduped.sort((x, y) => (canon(x) < canon(y) ? -1 : 1));
  return { triples: deduped, aggregate: normalize(result?.[0]?.data?.aggregate ?? null) };
}

// page-info is keyed by the top-level form key.
function pageInfoOf(result, ns) {
  return result?.[0]?.data?.["page-info"]?.[ns] ?? null;
}

// A page cursor is [e, a, v, t]. The entity/attr can name an entity a
// lookup created with a server-chosen id, and t is the server-local triple
// timestamp; both normalize. The order value v stays raw (it can be an
// epoch-ms date), except under serverCreatedAt where it is the entity id.
function normalizePageInfo(info, orderKey) {
  if (!info) return null;
  const out = {};
  for (const [k, v] of Object.entries(info)) {
    if (k === "start-cursor" || k === "end-cursor") {
      out[k] = Array.isArray(v)
        ? v.map((part, idx) => {
            if (idx === 0 || idx === 1 || idx === 3) return normalize(part);
            if (idx === 2 && orderKey === "serverCreatedAt") return normalize(part);
            return part;
          })
        : normalize(v);
    } else {
      out[k] = normalize(v);
    }
  }
  return out;
}

// String-order page walks stop after one page: legacy orders by the raw
// jsonb value but its cursor comparisons treat a null/SQL-null differently,
// which is the result exception below.
function isStringOrderPage(op) {
  return op?.kind === "paginate" && (op.key === "tstr" || (op.ns === "tag" && op.key === "label"));
}

// Per-feature success floor labels for the page walks.
function pageFeatures(key, dir) {
  const f = [`pagination.order.${dir}`];
  if (key === "serverCreatedAt") {
    f.push("pagination.order.serverCreatedAt");
  } else {
    f.push("pagination.order.typed");
    if (key === "tpage") f.push("pagination.order.nulls", "pagination.order.ties");
  }
  return f;
}

const script = buildScript();
// An `id`-attr lookup creates an entity, the same tx deletes it by id, and
// other steps write elsewhere. Legacy's post-create lookup fetch runs after
// all groups, cannot resolve the deleted lookup, and rolls the whole tx back;
// Rust commits every step. The pure two-step version leaves both databases in
// the same state and has its own exception. This mixed version needs a second
// narrow exception that also remembers the exact entities the rolled-back tx
// wrote, so later reads can ignore only those entities (nightly seed 32063).
// Defined before the runs: runOn resolves the shape's non-id lookups.
const MIXED_LOOKUP_ROLLBACK_EXCEPTION = "lookup-created-entity-deleted-with-other-writes";
const idAttrIds = new Set(
  script[0].steps
    .filter(([o, a]) => o === "add-attr" && a["forward-identity"]?.[2] === "id")
    .map(([, a]) => a.id),
);
// link attrs: a link step also writes its target's reverse side
const refAttrIds = new Set(
  script[0].steps.filter(([o, a]) => o === "add-attr" && a["value-type"] === "ref").map(([, a]) => a.id),
);
const uniqueAttrIds = new Set(
  script[0].steps.filter(([o, a]) => o === "add-attr" && a["unique?"]).map(([, a]) => a.id),
);
const knownStepEntity = (e) => stepEntity(e, idAttrIds);
const mixedLookupCreateDelete = (op) => mixedLookupShape(op, idAttrIds, refAttrIds);
// attr id -> [namespace, label], to read a lookup ref back as a where query
const attrIdentity = new Map(
  script[0].steps
    .filter(([o, a]) => o === "add-attr" && Array.isArray(a["forward-identity"]))
    .map(([, a]) => [a.id, a["forward-identity"].slice(1, 3)]),
);
const LOOKUP_REGRESSION_EXCEPTION = "lookup-created-entity-deleted-in-same-tx";
const lookupRegressionSlot = script.findIndex(
  (op) => op.kind === "tx" && op.steps.some(([, , , v]) => v === "lookup-create-then-delete"),
);
const missingLookupSlot = script.findIndex(
  (op) =>
    op.kind === "tx" &&
    op.steps.some(([, , , v]) => Array.isArray(v) && v[1] === "lookup-regression-missing"),
);
const unknownBeforeMissingSlot = script.findIndex(
  (op) => op.kind === "tx" && op.steps.some(([, , , v]) => v === "lookup-regression-unknown-first"),
);
const missingBeforeUnknownSlot = script.findIndex(
  (op) => op.kind === "tx" && op.steps.some(([, , , v]) => v === "lookup-regression-unknown-second"),
);
console.log(`fuzz: seed=${seed} rounds=${rounds} ops=${script.length}`);
console.log("running against legacy…");
const legacy = await runOn("legacy", script);
console.log("running against rust…");
const rust = await runOn("rust", script);
console.log("value-edge battery against legacy…");
const legacyValues = await runValueEdges("legacy", SERVERS.legacy, adminToken, script.valueEdges);
console.log("value-edge battery against rust…");
const rustValues = await runValueEdges("rust", SERVERS.rust, adminToken, script.valueEdges);
const valueEdges = compareValueEdges(script.valueEdges, legacyValues, rustValues);

// A paginated form keeps one where row per entity (legacy's page cte is a
// DISTINCT ON over its where ctes). An entity has several where rows when a
// path crosses a link that reaches several entities (a has-many link, the
// reverse of a has-many or cardinality-one link) or when it matches several
// branches of an `or` (gathered as disjoint rows). Which row survives is up
// to legacy's query plan; rust keeps the first. So for those paths the
// triples only a where row carries are compared on neither side: an attr
// the `fields` leave out, a has-many link's triples (an entity's own
// triples are its cardinality-one attrs), a hop past the nested forms the
// query asks for. A path that walks a link back (tags.fuzzes) reuses its
// attr id, which then drops at every hop.
function pagedWhereOnly(q) {
  const form = q?.fuzz;
  const $ = form?.$;
  if (!$?.where || !($.limit || $.first || $.last)) return null;
  const drop = new Set();
  const visit = (where, inOr) => {
    for (const [path, v] of Object.entries(where)) {
      if (path === "or" || path === "and") {
        if (Array.isArray(v)) v.forEach((branch) => visit(branch, inOr || path === "or"));
        continue;
      }
      const segs = path.split(".");
      // does the query nest forms along the path down to depth d?
      const nested = (d) => segs.slice(0, d).reduce((node, seg) => node?.[seg], form) !== undefined;
      const hops = [];
      let ns = "fuzz";
      for (const seg of segs) {
        const entry = script.schema[ns]?.[seg];
        if (!entry) break;
        hops.push(entry);
        ns = entry[1];
      }
      if (!inOr && !hops.some(([, , , many]) => many)) continue;
      hops.forEach(([id, next, reverse, many], k) => {
        // a hop's triple ships without the where row when it is one of the
        // entity's own triples and the query reads that entity, or when the
        // query nests the link's form
        const own = !reverse && !many && (k === 0 ? !$.fields || $.fields.includes(segs[0]) : nested(k));
        if (!own && !(next && nested(k + 1))) drop.add(id);
      });
    }
  };
  visit($.where, false);
  return drop.size ? drop : null;
}
const comparable = (entry) => {
  const drop = entry?.result && pagedWhereOnly(entry.q);
  if (!drop) return entry;
  return { ...entry, result: { ...entry.result, triples: entry.result.triples.filter(([, a]) => !drop.has(a)) } };
};

const knownAttrs = new Set(
  script[0].steps.filter(([o]) => o === "add-attr").map(([, a]) => a.id),
);
const unknownAddAttrs = (op) => [
  ...new Set(
    op.steps
      .filter(([o, , a]) => (o === "add-triple" || o === "deep-merge-triple") && !knownAttrs.has(a))
      .map(([, , a]) => a),
  ),
];

// Named exceptions: a documented legacy defect this server doesn't copy.
// Each matches one script op shape and pins both servers' replies whole, so
// anything else that differs, or either side changing, still fails. A reply
// may be an error or a committed transact (`{tx: "ok"}`). Hits are counted
// and reported.
const whereEntries = (v, out = []) => {
  if (Array.isArray(v)) v.forEach((x) => whereEntries(x, out));
  else if (v && typeof v === "object") {
    for (const [k, x] of Object.entries(v)) {
      out.push([k, x]);
      whereEntries(x, out);
    }
  }
  return out;
};
const EXCEPTIONS = [
  {
    // attr_pat.clj:308-317 coerced-type-comparison-value!: for a `date`
    // attr it `case`s over the value's tag with only :number and :string
    // branches, so a boolean bound (which the ::comparator spec admits,
    // instaql.clj:56-58) throws IllegalArgumentException, and
    // handle-uncaught-err (session.clj:1101-1118) answers a typeless 500.
    // This server refuses it like any other non-date value: 400
    // validation-failed, the client's ordinary query error.
    name: "date-comparison-with-boolean",
    matches: (op) =>
      op?.kind === "query" &&
      whereEntries(op.q).some(
        ([k, v]) => (k === "tdate" || k.endsWith(".tdate")) && v && typeof v === "object" && ["$gt", "$gte", "$lt", "$lte"].some((c) => typeof v[c] === "boolean"),
      ),
    legacy: { type: null, status: 500 },
    rust: { type: "validation-failed", status: 400 },
  },
  {
    // A lookup that matches nothing and a write of its own attr on the
    // entity it creates (a rename at creation) in a tx that also writes a
    // value another row of the same INSERT holds. Legacy runs the batch as
    // one INSERT ... ON CONFLICT (triple.clj insert-multi!): the rename hits
    // the row the lookup just inserted ("cannot affect row a second time",
    // reported as `lookup` validation-failed, triple.clj:1128-1139) and the
    // duplicate is a unique violation (record-not-unique), and the created
    // entity's random id decides which row Postgres reaches first. Rust
    // refuses the rename before it inserts anything, so it always answers
    // the former; the message is pinned.
    name: "lookup-rename-or-unique-violation",
    matches: (op) =>
      op?.kind === "tx" &&
      op.steps.some(([o, e, a]) => o === "add-triple" && Array.isArray(e) && e[0] === a),
    legacy: { type: "record-not-unique", status: 400 },
    rust: { type: "validation-failed", status: 400 },
    rustMessage:
      "Validation failed for lookup: Updates with lookups can only update the lookup attribute if an entity with the unique attribute value already exists.",
  },
  {
    // An entity an `id`-attr lookup creates in this tx, then deleted by id
    // before the tx ends. Legacy's post-create checks fetch the tx's
    // lookups back after the writes (create-lookups-map /
    // fetch-lookups->eid, permissioned_transaction.clj:727-729), so the
    // lookup no longer resolves and run-checks! refuses the whole tx
    // (:619-621) although the create step ran. Rust accepts the create and
    // the later delete, which leaves the same final database state; the
    // legacy refusal is a bug (the same post-create lookup bug listed in
    // docs/PARITY.md for a link target) and is not copied.
    //
    // Only the fixed two-step regression matches: a tx that also carries
    // unrelated writes is the separate mixed-shape exception below, which
    // also has to account for the writes legacy rolled back.
    name: "lookup-created-entity-deleted-in-same-tx",
    matches: (op) => {
      if (op?.kind !== "tx" || op.steps.length !== 2) return false;
      const idAttrs = new Set(
        script[0].steps
          .filter(([o, a]) => o === "add-attr" && a["forward-identity"]?.[2] === "id")
          .map(([, a]) => a.id),
      );
      const [create, del] = op.steps;
      if (!["add-triple", "deep-merge-triple"].includes(create[0])) return false;
      const e = create[1];
      return (
        Array.isArray(e) &&
        idAttrs.has(e[0]) &&
        typeof e[1] === "string" &&
        del[0] === "delete-entity" &&
        del[1] === e[1]
      );
    },
    legacy: { type: "validation-failed", status: 400 },
    rust: { tx: "ok" },
    legacyMessage: "Validation failed for lookup: Could not find the entity for this lookup",
  },
  {
    // The same post-create lookup bug, but the tx also writes elsewhere, so
    // legacy rolls back those writes while Rust commits them. Pin only the
    // exact mixed shape, and remember the entities it touched so the rest of
    // the seed can mask reads of just those entities (nightly seed 32063).
    name: MIXED_LOOKUP_ROLLBACK_EXCEPTION,
    matches: (op) => mixedLookupCreateDelete(op) !== null,
    record: (op, slot) => [...(mixedLookupCreateDelete(op)?.entities ?? []), ...resolvedLookupTargets(slot)],
    legacy: { type: "validation-failed", status: 400 },
    rust: { tx: "ok" },
    legacyMessage: "Validation failed for lookup: Could not find the entity for this lookup",
  },
  {
    // A batch that has both an unknown attr add/deep-merge row and a
    // link-value lookup. When the lookup also misses, legacy's insert plan
    // can raise for the unknown attr (`sql-raise`, nightly seed 31255)
    // instead of the value lookup's validation error. Which row Postgres
    // reaches first is plan/state-dependent: the same fixed batch asks for
    // the attr error on some seeds and the lookup error on others. Rust
    // always answers the lookup. Pin only that exact legacy attr raise (its
    // message must name one of the batch's unknown attrs) with Rust's
    // missing-lookup error; a missing lookup without an unknown attr, or
    // any other lookup validation failure, is still compared strictly.
    name: "unknown-attr-vs-missing-lookup-precedence",
    matches: (op) =>
      op?.kind === "tx" &&
      unknownAddAttrs(op).length > 0 &&
      op.steps.some(
        ([o, , , v]) =>
          (o === "add-triple" || o === "deep-merge-triple") && Array.isArray(v) && v.length === 2,
      ),
    legacy: { type: "sql-raise", status: 400 },
    rust: { type: "validation-failed", status: 400 },
    legacyMessage: (op) =>
      unknownAddAttrs(op).map((id) => `Raised Exception: We could not find an attribute with id = '${id}'`),
    rustMessage: "Validation failed for lookup: The entity for the lookup does not exist.",
  },
];
const exceptionHits = {};
const exceptionSlots = {};
// The rolledBack* sets below cover the txs only one server committed: a mixed
// lookup tx legacy rolled back, or a tx this server refused because of one
// (`rolledBackClaimRefused`), where the two servers' roles are swapped.
const rolledBackEntities = new Set();
// attr id -> entities (canon) a rolled-back tx wrote that attr on, by
// direct id or `id`-attr lookup (see rolledBackWindowShift)
const rolledBackWrites = new Map();
// namespace -> entities (canon) a rolled-back tx deleted there by direct id,
// its target aside: only the server that refused the tx still has the row
const rolledBackDeletes = new Map();
// every entity (canon) such a tx deleted, the target included: that server
// also keeps the links to it that the delete takes away (see cutRolledBack)
const rolledBackDeleted = new Set();
// A mixed lookup rollback tx's non-id lookup targets, kept only where both
// servers resolved the same lookup to the same entity before the tx.
function resolvedLookupTargets(slot) {
  const l = legacy.lookupTargets[slot] ?? [];
  const r = rust.lookupTargets[slot] ?? [];
  return l.filter((e, k) => e !== null && e === r[k]);
}
function recordOneSidedTx(op, entities, { target = null, deletes }) {
  for (const e of entities) rolledBackEntities.add(canon(e));
  for (const [kind, e, a] of op.steps) {
    const entity = knownStepEntity(e);
    if (!["add-triple", "deep-merge-triple", "retract-triple"].includes(kind) || typeof a !== "string" || !entity) continue;
    if (!rolledBackWrites.has(a)) rolledBackWrites.set(a, new Set());
    rolledBackWrites.get(a).add(canon(entity));
  }
  for (const [e, etype] of deletes) {
    rolledBackDeleted.add(canon(e));
    if (e === target) continue;
    if (!rolledBackDeletes.has(etype)) rolledBackDeletes.set(etype, new Set());
    rolledBackDeletes.get(etype).add(canon(e));
  }
}
const matchesReply = (entry, expected) =>
  expected.tx === "ok" ? entry?.tx === "ok" && !entry.error : canon(entry?.error) === canon(expected);
const allowedByException = (l, r) => {
  const op = script[l?.i];
  if (l?.i !== r?.i || canon(l?.q) !== canon(r?.q)) return null;
  const ex = EXCEPTIONS.find(
    (x) =>
      x.matches(op) &&
      matchesReply(l, x.legacy) &&
      matchesReply(r, x.rust) &&
      (x.legacyMessage === undefined ||
        (typeof x.legacyMessage === "function"
          ? x.legacyMessage(op).includes(l.error.message)
          : l.error.message === x.legacyMessage)) &&
      (x.rustMessage === undefined || r.error?.message === x.rustMessage),
  );
  if (ex) {
    exceptionHits[ex.name] = (exceptionHits[ex.name] ?? 0) + 1;
    (exceptionSlots[ex.name] ??= []).push(l.i);
    if (ex.record) recordOneSidedTx(op, ex.record(op, l.i), mixedLookupCreateDelete(op));
  }
  return ex;
};

// A tx legacy commits and this server refuses with record-not-unique because
// a rolled-back mixed lookup tx, which only this server committed, gave the
// unique value to another entity (nightly seed 134286, slots 249 and 256).
// The refusal follows from this server's own committed state; the root cause
// is legacy's rollback of a valid tx (docs/PARITY.md, same row). Accepted
// only when this server's message names a value `rolledBackClaims` traces to
// such a write that still stands. Legacy's writes of this tx are then the
// one-sided ones, and are masked the same way; a non-id lookup in it is
// not resolved and masks nothing.
const ROLLED_BACK_CLAIM_EXCEPTION = "unique-value-held-by-rolled-back-write";
function rolledBackClaimRefused(l, r) {
  const op = script[l?.i];
  if (l?.i !== r?.i || op?.kind !== "tx" || !matchesReply(l, { tx: "ok" })) return false;
  if (!matchesReply(r, { type: "record-not-unique", status: 400 })) return false;
  const claims = rolledBackClaims(script, l.i, {
    uniqueAttrIds,
    idAttrIds,
    rolledBack: exceptionSlots[MIXED_LOOKUP_ROLLBACK_EXCEPTION] ?? [],
    committed: (slot) => rust.queryResults[slot]?.tx === "ok",
  });
  const claim = claims.find(({ attr, value }) => {
    const [ns, label] = attrIdentity.get(attr);
    return (
      r.error.message ===
      `\`${label}\` is a unique attribute on \`${ns}\` and an entity already exists with \`${ns}.${label}\` = ${JSON.stringify(value)}`
    );
  });
  const named = claim && namedByTx(op.steps, idAttrIds, refAttrIds);
  if (!named) return false;
  exceptionHits[ROLLED_BACK_CLAIM_EXCEPTION] = (exceptionHits[ROLLED_BACK_CLAIM_EXCEPTION] ?? 0) + 1;
  (exceptionSlots[ROLLED_BACK_CLAIM_EXCEPTION] ??= []).push(l.i);
  recordOneSidedTx(op, named.entities, named);
  console.log(`unique value claimed at slot ${l.i} is held here by the tx legacy rolled back at slot ${claim.slot}; only rust refuses the claim`);
  return true;
}

// Result exceptions: a documented legacy defect this server does not copy.
// Unlike EXCEPTIONS (whole error replies), these allow only named sub-paths
// of one op shape, and each differing leaf must be one of the pinned value
// pairs. Everything else on the page stays compared.
const RESULT_EXCEPTIONS = [
  {
    // For a string order legacy orders by the raw jsonb `value` without a
    // NULLS clause, while its cursor comparisons (add-cursor-comparisons,
    // datalog.clj:2362-2431) treat a null cursor like SQL NULL. Its
    // has-next/has-previous flags then disagree with the page it just
    // returned; the rows and cursors match this server. Keep the logical
    // flags and pin the legacy/rust boolean pair.
    name: "string-order-page-info-flags",
    matches: isStringOrderPage,
    pairs: [
      [true, false],
      [false, true],
    ],
    allows: (segs) => {
      const flag = segs.at(-1);
      if (flag !== "has-next-page?" && flag !== "has-previous-page?") return false;
      if (segs[0] === "inclusivePage") {
        return segs.length === 4 && segs[1] === "result" && segs[2] === "pageInfo";
      }
      return (
        segs.length === 5 &&
        segs[0] === "pages" &&
        /^\d+$/.test(segs[1]) &&
        segs[2] === "result" &&
        segs[3] === "pageInfo"
      );
    },
  },
];

// Takes the leaves a result exception pins out of both entries (see
// fuzz-exceptions.mjs pinLeaves): null when no exception covers the op or none
// of its leaves differ. Whatever else differs is left for the other checks,
// since one page can carry this defect and another documented one at once
// (nightly seed 131915, slot 348: a `last` page ordered by tstr, with
// legacy's wrong has-next flag, that also read an entity a rolled-back mixed
// lookup tx wrote).
const withoutPinnedLeaves = (l, r) => {
  const op = script[l?.i];
  if (l?.i !== r?.i || !op) return null;
  const ex = RESULT_EXCEPTIONS.find((x) => x.matches(op));
  const pinned = ex && pinLeaves(l, r, ex);
  return pinned ? { ...pinned, name: ex.name } : null;
};

// Legacy's delete-entity-multi! can remove a triple a deep-merge step wrote
// earlier in the SAME transaction, when the transaction also deletes a
// different entity. Nightly seed 31586 tx73 deep-merges fuzz.p3 on entity 025
// and deletes profile 036: legacy's database ends up without the p3 triple,
// while the same deep-merge followed by a separate delete tx keeps it (and
// deleting a different profile keeps it too). The delete CTE is supposed to
// remove only the deleted entity's forward triples and reverse refs, so this
// is a legacy delete bug, not a contract. Accept only the exact shape:
// a one-shot query where legacy's result is a strict subset of rust's, every
// missing triple is the target of a deep-merge-triple in the most recent tx
// before the query, that tx also has delete-entity steps, and none of those
// deletes names the missing triple's own entity. Extra/different values,
// errors, pages, or a missing triple from any other write still fail.
const DEEP_MERGE_DELETE_EXCEPTION = "legacy-same-tx-delete-drops-deep-merge";
function lastTripleWriteTx(slot, e, a) {
  for (let i = slot - 1; i >= 0; i--) {
    const op = script[i];
    if (op?.kind !== "tx") continue;
    const touchesAttr = op.steps.some(
      ([kind, arg]) =>
        (kind === "delete-attr" || kind === "restore-attr") &&
        canon(arg) === canon(a),
    ) || op.steps.some(
      ([kind, arg]) =>
        kind === "update-attr" &&
        canon(arg?.id) === canon(a),
    );
    if (touchesAttr) return op;
    const touchesTriple = op.steps.some(([kind, se, sa]) => {
      if (!["add-triple", "deep-merge-triple", "retract-triple"].includes(kind)) return false;
      if (canon(sa) !== canon(a)) return false;
      // an unresolved lookup may name the entity; stay conservative
      return Array.isArray(se) || canon(se) === canon(e);
    });
    const deletesEntity = op.steps.some(
      ([kind, se]) => kind === "delete-entity" && (Array.isArray(se) || canon(se) === canon(e)),
    );
    if (touchesTriple || deletesEntity) return op;
  }
  return null;
}
function legacyDropsSameTxDeepMerge(l, r) {
  const op = script[l?.i];
  if (l?.i !== r?.i || op?.kind !== "query" || l.error || r.error || !l.result || !r.result) return false;
  if (canon(l.result.aggregate) !== canon(r.result.aggregate)) return false;
  const lt = l.result.triples ?? [];
  const rt = r.result.triples ?? [];
  const lset = new Set(lt.map((t) => canon(t)));
  const rset = new Set(rt.map((t) => canon(t)));
  if (!lt.every((t) => rset.has(canon(t)))) return false;
  const missing = rt.filter((t) => !lset.has(canon(t)));
  if (!missing.length) return false;
  for (const [e, a] of missing) {
    const tx = lastTripleWriteTx(l.i, e, a);
    if (!tx) return false;
    const merged = tx.steps.some(
      ([kind, me, ma]) => kind === "deep-merge-triple" && canon(me) === canon(e) && canon(ma) === canon(a),
    );
    if (!merged) return false;
    const deletes = tx.steps.filter(([kind]) => kind === "delete-entity");
    // direct ids only: an unresolved lookup could name the same entity
    if (!deletes.length || deletes.some(([, de]) => Array.isArray(de))) return false;
    if (deletes.some(([, de]) => canon(de) === canon(e))) return false;
  }
  exceptionHits[DEEP_MERGE_DELETE_EXCEPTION] = (exceptionHits[DEEP_MERGE_DELETE_EXCEPTION] ?? 0) + 1;
  console.log(`legacy dropped same-tx deep-merge triples at slot ${l.i}; its delete-entity removed them, rust kept them`);
  return true;
}

// Nightly seeds 32047 and 32139: legacy's insert-multi! / delete-multi!
// hash value_md5 from the JSON text as the client sent it, while
// deep-merge-multi! rewrites it from Postgres' canonical jsonb text
// (`{"k":1}` vs `{"k": 1}`). A retract of the same object value after a
// deep-merge therefore misses on legacy and leaves the old triple behind;
// Rust hashes every write the same canonical way and removes it. Legacy keeps
// that stale value through repeated retracts, and later deep-merges build on
// it (seed 32139: p3 stays `{"k":1}` on legacy, so a later `{"k1":"a"}`
// merge yields `{"k":1,"k1":"a"}` where Rust has `{"k1":"a"}`).
//
// Accept only result differences confined to (entity, attr) pairs with that
// lineage: the latest committed write before the query is a retract of the
// stale value, every write between the originating deep-merge and that
// retract is only a repeated retract of the same value, and every write after
// it is a deep-merge. Recompute both sides by applying those deep-merges to
// the stale base on legacy and to an absent triple on Rust; every other
// triple, page shape, page-info and error still has to match.
const STALE_RETRACT_EXCEPTION = "legacy-stale-retract-after-deep-merge";
const ABSENT = Symbol("absent");
const sameDirectEntity = (stepEid, eid) => !Array.isArray(stepEid) && canon(stepEid) === canon(eid);
// A failed tx wrote nothing, so only committed txs count when following a
// retract / deep-merge lineage (seed 32047's tx319 retracts the same value
// but fails on an invalid date step and changes neither database).
const committedTx = (slot) =>
  legacy.queryResults[slot]?.tx === "ok" && rust.queryResults[slot]?.tx === "ok";
const isPlainObject = (v) => v !== null && typeof v === "object" && !Array.isArray(v);
// Mirror of server-side deep_merge / legacy jsonb_deep_merge: objects merge
// recursively, a null patch value deletes a key, anything else replaces.
function legacyDeepMerge(base, patch) {
  if (base !== ABSENT && isPlainObject(base) && isPlainObject(patch)) {
    const out = { ...base };
    for (const [k, pv] of Object.entries(patch)) {
      if (k in out && isPlainObject(out[k]) && isPlainObject(pv)) out[k] = legacyDeepMerge(out[k], pv);
      else if (pv === null) delete out[k];
      else out[k] = pv;
    }
    return out;
  }
  return patch;
}
const legacyDeepMerges = (base, patches) => patches.reduce((v, p) => legacyDeepMerge(v, p), base);

function staleRetractExpectation(slot, e, a) {
  const writesTo = (tx) => {
    const writes = [];
    let deletes = false;
    for (const [kind, se, sa, sv] of tx.steps) {
      if (kind === "delete-entity" && sameDirectEntity(se, e)) deletes = true;
      if (!["add-triple", "deep-merge-triple", "retract-triple"].includes(kind)) continue;
      if (canon(sa) !== canon(a) || !sameDirectEntity(se, e)) continue;
      writes.push({ kind, value: sv });
    }
    return { writes, deletes };
  };
  const post = []; // deep-merge patches after the latest retract, chronological
  let retractValue;
  let originPatches = null;
  // retracts of another value between the origin and the latest retract
  // (seed 128465: `1` and `[1,2]` before the `{"k":1}` retract): they match
  // nothing on either server as long as none is the merged value
  const otherRetracts = [];
  for (let i = slot - 1; i >= 0; i--) {
    const tx = script[i];
    if (tx?.kind !== "tx" || !committedTx(i)) continue;
    const { writes, deletes } = writesTo(tx);
    // A delete resets the triple; no stale lineage crosses it.
    if (deletes) return null;
    if (!writes.length) continue;
    const deep = writes.filter((w) => w.kind === "deep-merge-triple");
    const retracts = writes.filter((w) => w.kind === "retract-triple");
    if (writes.some((w) => w.kind === "add-triple")) return null;
    if (retractValue === undefined) {
      if (retracts.length) {
        const rv = retracts[0].value;
        if (!retracts.every((w) => canon(w.value) === canon(rv))) return null;
        retractValue = rv;
        // A deep-merge and retract in one tx is the origin itself (seed
        // 32139's tx267); the retracts in it still miss on legacy.
        if (deep.length) {
          originPatches = deep.map((w) => w.value);
          break;
        }
        continue;
      }
      if (deep.length) {
        post.unshift(...deep.map((w) => w.value));
        continue;
      }
      return null;
    }
    otherRetracts.push(...retracts.filter((w) => canon(w.value) !== canon(retractValue)).map((w) => w.value));
    if (deep.length) {
      originPatches = deep.map((w) => w.value);
      break;
    }
    if (!retracts.length) return null;
  }
  if (retractValue === undefined || !originPatches) return null;
  const merged = legacyDeepMerges(retractValue, originPatches);
  if (otherRetracts.some((v) => canon(v) === canon(merged))) return null;
  const legacyValue = legacyDeepMerges(merged, post);
  // Rust's canonical retract removes the triple only when the merge left the
  // retracted value unchanged; otherwise both servers keep the merged value.
  const rustBase = canon(merged) === canon(retractValue) ? ABSENT : merged;
  const rustValue = legacyDeepMerges(rustBase, post);
  return { legacy: legacyValue, rust: rustValue };
}

const sameMaybe = (a, b) => (a === ABSENT || b === ABSENT ? a === b : canon(a) === canon(b));
const tripleKey = (t) => canon([t[0], t[1]]);
function resultTriples(entry) {
  const arrays = [];
  if (Array.isArray(entry?.result?.triples)) arrays.push(entry.result.triples);
  for (const p of entry?.pages ?? []) if (Array.isArray(p?.result?.triples)) arrays.push(p.result.triples);
  if (Array.isArray(entry?.inclusivePage?.result?.triples)) arrays.push(entry.inclusivePage.result.triples);
  return arrays;
}
function tripleValueMap(entry) {
  const values = new Map();
  const entities = new Map();
  for (const triples of resultTriples(entry)) {
    for (const t of triples) {
      const key = tripleKey(t);
      // A has-many link has several values under one (entity, attr) key; keep
      // them all so only the differing keys are considered.
      if (!values.has(key)) values.set(key, []);
      values.get(key).push(t[2]);
      entities.set(key, [t[0], t[1]]);
    }
  }
  return { values, entities };
}
const sameTripleValues = (a, b) => {
  const left = a.map(canon).sort();
  const right = b.map(canon).sort();
  return canon(left) === canon(right);
};
function stripTripleKeys(entry, keys) {
  const copy = JSON.parse(JSON.stringify(entry));
  const strip = (res) => {
    if (Array.isArray(res?.triples)) res.triples = res.triples.filter((t) => !keys.has(tripleKey(t)));
  };
  strip(copy.result);
  for (const p of copy.pages ?? []) strip(p.result);
  strip(copy.inclusivePage?.result);
  return copy;
}
function legacyStaleRetractAfterDeepMerge(l, r) {
  const op = script[l?.i];
  if (l?.i !== r?.i || !["query", "paginate"].includes(op?.kind)) return false;
  if (l.error || r.error || !resultTriples(l).length || !resultTriples(r).length) return false;
  const left = tripleValueMap(l);
  const right = tripleValueMap(r);
  if (!left || !right) return false;
  const keys = new Set([...left.values.keys(), ...right.values.keys()]);
  const stale = new Set();
  for (const key of keys) {
    const lvs = left.values.get(key) ?? [];
    const rvs = right.values.get(key) ?? [];
    if (sameTripleValues(lvs, rvs)) continue;
    // A stale deep-merged triple is cardinality one: exactly one value (or
    // none) on each side. A differing has-many key is not this defect.
    if (lvs.length > 1 || rvs.length > 1) return false;
    const lv = lvs.length ? lvs[0] : ABSENT;
    const rv = rvs.length ? rvs[0] : ABSENT;
    const [e, a] = left.entities.get(key) ?? right.entities.get(key);
    const expected = staleRetractExpectation(l.i, e, a);
    if (!expected || !sameMaybe(lv, expected.legacy) || !sameMaybe(rv, expected.rust)) return false;
    stale.add(key);
  }
  if (!stale.size) return false;
  if (canon(stripTripleKeys(l, stale)) !== canon(stripTripleKeys(r, stale))) return false;
  exceptionHits[STALE_RETRACT_EXCEPTION] = (exceptionHits[STALE_RETRACT_EXCEPTION] ?? 0) + stale.size;
  console.log(`legacy kept ${stale.size} stale deep-merged triple(s) through retract/deep-merge writes at slot ${l.i}; rust removed/advanced them`);
  return true;
}

// Reads after a matched mixed lookup rollback differ only because legacy kept
// the pre-tx rows for entities the tx wrote (and Rust applied the new ones).
// Cut exactly those rows out of both sides (fuzz-exceptions.mjs
// cutRolledBack); every other triple, the query shape and every error still
// have to match.
const attrIdOf = (ns, label) => [...attrIdentity].find(([, [n, l]]) => n === ns && l === label)?.[0];
const maskRolledBack = (l, r) => {
  if (!rolledBackEntities.size || !l || !r) return [l, r];
  const op = script[l.i];
  const namespaces = op?.kind === "paginate" ? [op.ns] : Object.keys(op?.q ?? l.q ?? {});
  const scope = {
    entities: rolledBackEntities,
    deleted: rolledBackDeleted,
    refAttrIds,
    rootIdAttrs: new Set(namespaces.map((ns) => attrIdOf(ns, "id"))),
  };
  const maskPage = (a, b) => {
    if (!a?.result && !b?.result) return [a, b];
    const [ta, tb] = cutRolledBack(a?.result?.triples ?? [], b?.result?.triples ?? [], scope);
    const put = (page, triples) => (page?.result?.triples ? { ...page, result: { ...page.result, triples } } : page);
    return [put(a, ta), put(b, tb)];
  };
  [l, r] = maskPage(l, r);
  if (l.pages && r.pages) {
    const pairs = Array.from({ length: Math.max(l.pages.length, r.pages.length) }, (_, k) => maskPage(l.pages[k], r.pages[k]));
    const side = (k) => pairs.map((p) => p[k]).filter((p) => p !== undefined);
    [l, r] = [{ ...l, pages: side(0) }, { ...r, pages: side(1) }];
  }
  if (l.inclusivePage && r.inclusivePage) {
    const [a, b] = maskPage(l.inclusivePage, r.inclusivePage);
    [l, r] = [{ ...l, inclusivePage: a }, { ...r, inclusivePage: b }];
  }
  return [l, r];
};

// The movers of a read: the entities a rolled-back tx wrote one of its order /
// where attrs on, or deleted from its namespace by direct id. Only they sort
// or match differently on the two servers.
function rolledBackMovers(ns, orderLabel, where) {
  const whereLabels = new Set();
  for (const [k] of whereEntries(where ?? {})) {
    if (k.startsWith("$") || k === "or" || k === "and") continue;
    whereLabels.add(k.split(".")[0]);
  }
  const readLabels = new Set([orderLabel, ...whereLabels]);
  const movers = new Set();
  for (const label of readLabels) for (const e of rolledBackWrites.get(attrIdOf(ns, label)) ?? []) movers.add(e);
  const deleted = rolledBackDeletes.get(ns) ?? new Set();
  for (const e of deleted) movers.add(e);
  return { movers, deleted, whereLabels, readLabels };
}

// A page walk whose rows differ only by rolled-back entities, as
// maskRolledBack allows, but whose page cursors differ too, because a mover
// sits at a page's edge on one server and not on the other (nightly seed
// 138927, slot 232). The cursors that `cutRolledBackCursors` proves right for
// each server's own page are blanked; then the whole walk, the inclusive page
// and every page flag included, must match under the usual mask. Only orders
// whose values the harness can rank qualify, so not serverCreatedAt or a
// string.
const ORDER_RANKS = {
  tnum: (v) => (typeof v === "number" ? v : NaN),
  tpage: (v) => (typeof v === "number" ? v : NaN),
  tbool: (v) => (typeof v === "boolean" ? Number(v) : NaN),
  tdate: dateInstant,
};
const rolledBackCursorSlots = [];
function rolledBackCursorShift(l, r) {
  const op = script[l?.i];
  if (l?.i !== r?.i || op?.kind !== "paginate" || l.error || r.error) return false;
  const rank = ORDER_RANKS[op.key];
  const { movers } = rolledBackMovers(op.ns, op.key, op.where);
  if (!rank || !movers.size || l.pages.length !== r.pages.length) return false;
  const scope = { movers, rootIdAttr: attrIdOf(op.ns, "id"), orderAttr: attrIdOf(op.ns, op.key), dir: op.dir, rank };
  let moved = false;
  const cutPage = (a, b) => {
    const cut = a?.result && b?.result && cutRolledBackCursors(a.result, b.result, scope);
    if (!cut) return [a, b];
    moved = true;
    return [{ ...a, result: cut[0] }, { ...b, result: cut[1] }];
  };
  const pages = l.pages.map((p, k) => cutPage(p, r.pages[k]));
  const inclusive = cutPage(l.inclusivePage, r.inclusivePage);
  if (!moved) return false;
  const side = (entry, k) => ({
    ...entry,
    pages: pages.map((p) => p[k]),
    ...(entry.inclusivePage ? { inclusivePage: inclusive[k] } : {}),
  });
  const [maskedL, maskedR] = maskRolledBack(side(l, 0), side(r, 1));
  if (canon(maskedL) !== canon(maskedR)) return false;
  exceptionHits[MIXED_LOOKUP_ROLLBACK_EXCEPTION] = (exceptionHits[MIXED_LOOKUP_ROLLBACK_EXCEPTION] ?? 0) + 1;
  rolledBackCursorSlots.push(l.i);
  console.log(`rolled-back mixed-lookup write moved a page cursor of ${op.key} at slot ${l.i}; each is the edge of its own server's page`);
  return true;
}

// A window read (a page walk, or a query with limit / first / last /
// offset) ordered or filtered by an attr a rolled-back mixed lookup tx
// wrote: the rolled-back entity sorts (or matches) by its old value on
// legacy and its new one here, so the window itself moves and other
// entities enter or leave it. maskRolledBack can't see that: the entity
// that moved in is not one the tx wrote. Nightly seed 129233: slot 56 set
// #26.tbool true, legacy rolled it back, and the `tbool desc` top 3 took
// #21 on legacy, #26 here. Seed 130445: tx 273 set #24.tdate to 2024-01-01,
// so `where tdate < 2024-06-15, offset 1` held #22 here and nothing on
// legacy. The root cause is legacy's rollback of a valid tx (docs/PARITY.md,
// lookup-created-entity-deleted-with-other-writes); this server's reads
// agree with its own committed state. Every condition must hold:
//   - the read is a window (page walk, or limit / first / last / offset)
//     on one namespace, with no error on either side;
//   - movers: the entities a rolled-back tx wrote (by direct id or id
//     lookup) one of the read's order / where attrs on, or deleted from the
//     read's namespace by direct id (a delete takes the row out of every
//     window; seed 131903's tx 393); at least one;
//   - page by page: the same page count, the same non-triple fields, and
//     every entity both sides return (root or nested) has identical
//     triples unless it is a recorded rolled-back entity;
//   - root entities (those with the namespace's id attr) only one side
//     holds, recorded ones not counted: at most |movers| per side per page
//     (each mover enters or leaves the window once, pushing one row out or
//     in);
//   - the same number of roots on both sides, and then the same page flags,
//     unless a mover's attr is in the where or a mover was deleted (only
//     those change how many rows match; that window may run out first).
function rolledBackWindowShift(l, r) {
  const op = script[l?.i];
  if (!rolledBackEntities.size || l?.i !== r?.i || l.error || r.error) return false;
  let ns;
  let orderLabel;
  let where;
  if (op?.kind === "paginate") {
    ns = op.ns;
    orderLabel = op.key;
    where = op.where;
  } else if (op?.kind === "query") {
    const keys = Object.keys(op.q ?? {});
    if (keys.length !== 1) return false;
    ns = keys[0];
    const $ = op.q[ns]?.$ ?? {};
    if (!["limit", "first", "last", "offset"].some((k) => $[k] !== undefined)) return false;
    orderLabel = Object.keys($.order ?? {})[0];
    where = $.where;
  } else return false;
  const attrOf = (label) => attrIdOf(ns, label);
  // each mover can move in or out of the window by one position, so they
  // bound how many rows only one side may hold
  const { movers, deleted, whereLabels, readLabels } = rolledBackMovers(ns, orderLabel, where);
  if (!movers.size) return false;
  // only a mover on a filtered attr, or a deleted row, changes how many rows
  // match; one that only reorders leaves every page the same size
  const filterMoved = deleted.size > 0 || [...whereLabels].some((label) => rolledBackWrites.has(attrOf(label)));
  const idAttr = attrOf("id");
  if (!idAttr) return false;
  const pages = (e) => (e.pages ? e.pages : e.result ? [{ result: e.result }] : null);
  const lp = pages(comparable(l));
  const rp = pages(comparable(r));
  if (!lp || !rp || lp.length !== rp.length) return false;
  const byEntity = (triples) => {
    const m = new Map();
    for (const t of triples ?? []) {
      // a link the rolled-back delete took away (cutRolledBack)
      if (refAttrIds.has(t[1]) && rolledBackDeleted.has(canon(t[2]))) continue;
      const k = canon(t[0]);
      if (!m.has(k)) m.set(k, []);
      m.get(k).push(canon(t));
    }
    for (const v of m.values()) v.sort();
    return m;
  };
  const flags = (info) => (info ? Object.fromEntries(Object.entries(info).filter(([k]) => !k.endsWith("-cursor"))) : info);
  const moved = movers.size;
  let shifted = false;
  for (let k = 0; k < lp.length; k++) {
    const a = lp[k]?.result;
    const b = rp[k]?.result;
    if (!a || !b) return false;
    const { triples: _ta, pageInfo: _pa, ...restA } = a;
    const { triples: _tb, pageInfo: _pb, ...restB } = b;
    if (canon(restA) !== canon(restB)) return false;
    // nested link targets ride along with the window's roots: count only
    // the read namespace's entities (those carrying its id attr), but every
    // entity both sides return, root or nested, must match
    const ea = byEntity(a.triples);
    const eb = byEntity(b.triples);
    for (const [e, ts] of ea) {
      if (eb.has(e) && canon(ts) !== canon(eb.get(e)) && !rolledBackEntities.has(e)) return false;
    }
    // the window's size counts every root; the one-sided count leaves the
    // recorded entities out (masked like everywhere else)
    const roots = (triples) => new Set((triples ?? []).filter((t) => t[1] === idAttr).map((t) => canon(t[0])));
    const ra = roots(a.triples);
    const rb = roots(b.triples);
    const onlyA = [...ra].filter((e) => !rb.has(e) && !rolledBackEntities.has(e)).length;
    const onlyB = [...rb].filter((e) => !ra.has(e) && !rolledBackEntities.has(e)).length;
    if (onlyA > moved || onlyB > moved) return false;
    if (ra.size !== rb.size && !filterMoved) return false;
    if (ra.size === rb.size && canon(flags(a.pageInfo)) !== canon(flags(b.pageInfo))) return false;
    if (onlyA || onlyB) shifted = true;
  }
  if (!shifted) return false;
  exceptionHits[MIXED_LOOKUP_ROLLBACK_EXCEPTION] = (exceptionHits[MIXED_LOOKUP_ROLLBACK_EXCEPTION] ?? 0) + 1;
  console.log(`rolled-back mixed-lookup write moved the window of ${[...readLabels].join("/")} at slot ${l.i}; only its membership differs`);
  return true;
}

let mismatches = 0;
// Admin mirrors that run after a socket result the harness had to tolerate
// are skipped for that seed: the legacy database state itself differs after
// those documented bugs, so an object tree cannot be compared strictly. The
// fixed admin phase runs before the churn and stays compared.
const adminSkipOps = new Set();
let adminTaintedFrom = Infinity;
const n = Math.max(legacy.queryResults.length, rust.queryResults.length);
for (let i = 0; i < n; i++) {
  let l = legacy.queryResults[i], r = rust.queryResults[i];
  if (canon(comparable(l)) !== canon(comparable(r))) {
    const pinned = withoutPinnedLeaves(l, r);
    if (pinned) {
      exceptionHits[pinned.name] = (exceptionHits[pinned.name] ?? 0) + pinned.count;
      adminSkipOps.add(l.i);
      l = pinned.l;
      r = pinned.r;
      if (canon(comparable(l)) === canon(comparable(r))) continue;
    }
    if (allowedByException(l, r)) {
      adminSkipOps.add(l?.i ?? r?.i);
      // the mixed lookup rollback and the same-tx delete bug leave the two
      // databases in different states, not just one reply different
      if (script[l?.i]?.kind === "tx") adminTaintedFrom = Math.min(adminTaintedFrom, l.i);
      continue;
    }
    if (rolledBackClaimRefused(l, r)) {
      adminTaintedFrom = Math.min(adminTaintedFrom, l.i);
      continue;
    }
    if (legacyDropsSameTxDeepMerge(l, r)) {
      adminSkipOps.add(l?.i ?? r?.i);
      adminTaintedFrom = Math.min(adminTaintedFrom, l?.i ?? Infinity);
      continue;
    }
    if (legacyStaleRetractAfterDeepMerge(l, r)) {
      adminSkipOps.add(l?.i ?? r?.i);
      adminTaintedFrom = Math.min(adminTaintedFrom, l?.i ?? Infinity);
      continue;
    }
    const [maskedL, maskedR] = maskRolledBack(l, r);
    if (canon(comparable(maskedL)) === canon(comparable(maskedR))) {
      exceptionHits[MIXED_LOOKUP_ROLLBACK_EXCEPTION] = (exceptionHits[MIXED_LOOKUP_ROLLBACK_EXCEPTION] ?? 0) + 1;
      console.log(`ignoring rolled-back mixed-lookup writes at slot ${i}; only their entities differ`);
      adminTaintedFrom = Math.min(adminTaintedFrom, l?.i ?? Infinity);
      continue;
    }
    if (rolledBackCursorShift(l, r) || rolledBackWindowShift(l, r)) {
      adminTaintedFrom = Math.min(adminTaintedFrom, l?.i ?? Infinity);
      continue;
    }
    const msgs = l?.error || r?.error ? `\n  messages: legacy ${JSON.stringify(l?.error?.message)} / rust ${JSON.stringify(r?.error?.message)}` : "";
    // the replies as they came, pinned leaves included
    console.error(`query mismatch at slot ${i}:\n  legacy: ${JSON.stringify(legacy.queryResults[i])}\n  rust:   ${JSON.stringify(rust.queryResults[i])}${msgs}`);
    mismatches++;
  }
}
// Admin HTTP parity: every mirrored /admin/query page and result, every fixed
// admin query and every admin transact outcome. Both servers ran the same op
// sequence, so the arrays align slot by slot.
//
// One named result exception: legacy's one-shot admin object tree has no
// aggregate branch (instaql-nodes->object-tree only walks child-nodes, so an
// aggregate form comes back as `[]`), while this server exposes `{count}` like
// the socket result. The count itself is already compared over the socket by
// the main fuzz, and the exception pins legacy `[]` against this server's
// `{count: <number>}` before comparing every other form strictly.
const adminAggregateException = (l, r) => {
  if (l?.label !== "aggregate" || r?.label !== "aggregate") return false;
  if (l.status !== 200 || r.status !== 200) return false;
  const keys = Object.keys(l.q ?? {}).filter((k) => l.q?.[k]?.$?.aggregate != null);
  if (!keys.length) return false;
  const left = { ...l.result };
  const right = { ...r.result };
  for (const k of keys) {
    const lv = left[k];
    const rv = right[k];
    if (!Array.isArray(lv) || lv.length) return false;
    if (!rv || typeof rv !== "object" || Array.isArray(rv)) return false;
    if (Object.keys(rv).length !== 1 || typeof rv.count !== "number") return false;
    delete left[k];
    delete right[k];
  }
  if (canon(left) !== canon(right)) return false;
  exceptionHits["admin-object-tree-aggregate"] = (exceptionHits["admin-object-tree-aggregate"] ?? 0) + 1;
  return true;
};

// Another named one: legacy loses the nested links of an entity that has no
// triple for `id` or any projected attr (fuzz-exceptions.mjs
// hollowProjection). Only a generated query's tree qualifies, and only when
// legacy's own answer without the `fields` (its witness) names the links this
// server returned.
const adminFieldsHideLinks = (l, r, witness) => {
  if (l?.kind !== "admin-query" || l.status !== 200 || r?.status !== 200) return false;
  const { result: lres, ...lrest } = l;
  const { result: rres, ...rrest } = r;
  if (canon(lrest) !== canon(rrest) || !hollowProjection(l.q, lres, rres, witness)) return false;
  exceptionHits["admin-fields-hide-links"] = (exceptionHits["admin-fields-hide-links"] ?? 0) + 1;
  return true;
};

let adminMismatches = 0;
const adminN = Math.max(legacy.adminResults.length, rust.adminResults.length);
for (let k = 0; k < adminN; k++) {
  const l = legacy.adminResults[k];
  const r = rust.adminResults[k];
  if (canon(l) === canon(r)) continue;
  const opIndex = l?.i ?? r?.i;
  if (
    opIndex !== undefined &&
    (adminSkipOps.has(opIndex) || opIndex > adminTaintedFrom)
  ) {
    continue;
  }
  if (adminAggregateException(l, r)) continue;
  if (adminFieldsHideLinks(l, r, legacy.adminWitness[k])) continue;
  adminMismatches++;
  if (adminMismatches > 12) continue;
  const shape = l?.kind ?? r?.kind ?? "?";
  const idx = l?.i ?? r?.i;
  console.error(`admin mismatch at slot ${k} (${shape}${idx !== undefined ? ` op ${idx}` : ""}):`);
  if (l?.q || r?.q) console.error(`  query:  ${JSON.stringify(l?.q ?? r?.q).slice(0, 1200)}`);
  if (l?.steps || r?.steps) console.error(`  steps:  ${JSON.stringify(l?.steps ?? r?.steps).slice(0, 1200)}`);
  if (l?.pages || r?.pages) {
    const lp = l?.pages ?? [];
    const rp = r?.pages ?? [];
    console.error(`  pages:  legacy ${lp.length} / rust ${rp.length}`);
    for (let p = 0; p < Math.max(lp.length, rp.length); p++) {
      if (canon(lp[p]) === canon(rp[p])) continue;
      console.error(`    page ${p} legacy: ${JSON.stringify(lp[p]).slice(0, 1600)}`);
      console.error(`    page ${p} rust:   ${JSON.stringify(rp[p]).slice(0, 1600)}`);
      break;
    }
  } else {
    console.error(`  legacy: ${JSON.stringify(l).slice(0, 2500)}`);
    console.error(`  rust:   ${JSON.stringify(r).slice(0, 2500)}`);
  }
}

// Admin coverage floor: the mirrored grammar must actually have been sent and
// answered, not just generated.
const adminCount = (pred, arr = legacy.adminResults) => arr.filter(pred).length;
const adminQueryEntries = legacy.adminResults.filter((e) => e.kind === "admin-query" || e.kind === "admin-query-fixed");
const adminTxEntries = legacy.adminResults.filter((e) => e.kind === "admin-tx");
const adminSsePages = legacy.adminResults
  .filter((e) => e.kind === "admin-sse-paginate")
  .flatMap((e) => e.pages ?? []);
const adminSseWithInfo = adminSsePages.filter((p) => {
  const info = p["result-meta"]?.["page-info"] ?? {};
  return Object.values(info).some(Boolean);
});
const adminFloor = {
  queries: adminQueryEntries.length,
  queryOk: adminQueryEntries.filter((e) => e.status === 200).length,
  queryErr: adminQueryEntries.filter((e) => e.status !== 200).length,
  queriesInference: adminQueryEntries.filter((e) => e.inference === true).length,
  queriesNoInference: adminQueryEntries.filter((e) => e.inference === false).length,
  pageRequests: adminCount((e) => e.kind === "admin-paginate-page" || e.kind === "admin-inclusive-page"),
  pageRequestsOk: adminCount((e) => (e.kind === "admin-paginate-page" || e.kind === "admin-inclusive-page") && e.status === 200),
  ssePages: adminSsePages.length,
  ssePagesWithPageInfo: adminSseWithInfo.length,
  ssePagesWithData: adminSsePages.filter((p) => (p.result?.[Object.keys(p.result ?? {})[0]] ?? []).length > 0).length,
  transacts: adminTxEntries.length,
  transactsOk: adminTxEntries.filter((e) => e.status === 200).length,
  transactErrors: adminTxEntries.filter((e) => e.status !== 200).length,
  missingFlags: adminTxEntries.filter((e) => e.flags === true).length,
};
let adminFloorOk =
  adminFloor.queries >= 10 &&
  adminFloor.queryOk >= 5 &&
  adminFloor.queryErr >= 3 &&
  adminFloor.queriesInference >= 2 &&
  adminFloor.queriesNoInference >= 2 &&
  adminFloor.pageRequests >= 2 &&
  adminFloor.pageRequestsOk >= 2 &&
  adminFloor.ssePages >= 2 &&
  adminFloor.ssePagesWithPageInfo >= 1 &&
  adminFloor.ssePagesWithData >= 1 &&
  adminFloor.transacts >= 20 &&
  adminFloor.transactsOk >= 5 &&
  adminFloor.transactErrors >= 5 &&
  adminFloor.missingFlags >= 1;
if (!adminFloorOk) {
  console.error(`ADMIN HTTP FLOOR NOT MET: ${JSON.stringify(adminFloor)}`);
}
console.log(`admin HTTP floor: ${JSON.stringify(adminFloor)}`);

// The fixed regression must hit its pinned exception, and the missing
// link-value lookup control must not be covered by it.
const lookupRegressionHit = (exceptionSlots[LOOKUP_REGRESSION_EXCEPTION] ?? []).includes(lookupRegressionSlot);
const lrLegacy = legacy.queryResults[lookupRegressionSlot];
const lrRust = rust.queryResults[lookupRegressionSlot];
const lookupRegressionAsExpected =
  lrLegacy?.error?.type === "validation-failed" &&
  lrLegacy.error.status === 400 &&
  lrLegacy.error.message === "Validation failed for lookup: Could not find the entity for this lookup" &&
  lrRust?.tx === "ok";
if (!lookupRegressionHit || !lookupRegressionAsExpected) {
  console.error(
    `LOOKUP REGRESSION CASE FAILED at slot ${lookupRegressionSlot}: exception hit=${lookupRegressionHit}, ` +
      `legacy=${JSON.stringify(lrLegacy)}, rust=${JSON.stringify(lrRust)}`,
  );
  mismatches++;
}
const missingLookupCoveredByException = (exceptionSlots[LOOKUP_REGRESSION_EXCEPTION] ?? []).includes(missingLookupSlot);
const mlLegacy = legacy.queryResults[missingLookupSlot];
const mlRust = rust.queryResults[missingLookupSlot];
const missingLookupAsExpected =
  mlLegacy?.error?.type === "validation-failed" &&
  mlLegacy.error.status === 400 &&
  mlRust?.error?.type === "validation-failed" &&
  mlRust.error.status === 400 &&
  mlLegacy.error.message === mlRust.error.message;
if (!missingLookupAsExpected || missingLookupCoveredByException) {
  console.error(
    `MISSING LOOKUP CONTROL FAILED at slot ${missingLookupSlot}: ` +
      `legacy=${JSON.stringify(mlLegacy)}, rust=${JSON.stringify(mlRust)}, ` +
      `covered by exception=${missingLookupCoveredByException}`,
  );
  mismatches++;
}
// Mixed-invalid batches are plan-dependent on legacy: either both servers
// answer the missing lookup, or legacy raises for the unknown attr and the
// pinned exception must allow it. Rust must always answer the lookup.
const lookupMessage = "Validation failed for lookup: The entity for the lookup does not exist.";
const mixedException = "unknown-attr-vs-missing-lookup-precedence";
for (const [slot, label] of [
  [unknownBeforeMissingSlot, "UNKNOWN-BEFORE-MISSING"],
  [missingBeforeUnknownSlot, "MISSING-BEFORE-UNKNOWN"],
]) {
  const l = legacy.queryResults[slot];
  const r = rust.queryResults[slot];
  const unknownAttr = script[slot]?.steps?.find(
    ([o, , a]) => (o === "add-triple" || o === "deep-merge-triple") && !knownAttrs.has(a),
  )?.[2];
  const rustOk =
    r?.error?.type === "validation-failed" &&
    r.error.status === 400 &&
    r.error.message === lookupMessage;
  const legacyLookup =
    l?.error?.type === "validation-failed" &&
    l.error.status === 400 &&
    l.error.message === lookupMessage;
  const legacyUnknown =
    l?.error?.type === "sql-raise" &&
    l.error.status === 400 &&
    l.error.message === `Raised Exception: We could not find an attribute with id = '${unknownAttr}'`;
  const covered = (exceptionSlots[mixedException] ?? []).includes(slot);
  if (!rustOk || !(legacyLookup ? !covered : legacyUnknown && covered)) {
    console.error(
      `${label} CONTROL FAILED at slot ${slot}: legacy=${JSON.stringify(l)}, ` +
        `rust=${JSON.stringify(r)}, covered by exception=${covered}`,
    );
    mismatches++;
  }
}
// The fixed mixed lookup rollback regression (nightly seed 32446): its tx
// must hit the mixed exception, the harness must have resolved the handle
// lookup to the helper on both servers and masked it, and the read right
// after must still show the defect itself (Rust committed the helper's bio
// through the handle lookup, legacy rolled it back), or the regression no
// longer exercises the masking.
{
  const readSlot = script.findIndex((op) => op.kind === "query" && op.mixedLookupHelper);
  const txSlot = readSlot - 1;
  const helper = script[readSlot]?.mixedLookupHelper;
  const bioAttr = script[txSlot]?.steps?.find(([o]) => o === "deep-merge-triple")?.[2];
  const hasBio = (entry) =>
    (entry?.result?.triples ?? []).some(([e, a, v]) => e === helper && a === bioAttr && canon(v) === canon({ k1: [1, 2] }));
  const l = legacy.queryResults[readSlot];
  const r = rust.queryResults[readSlot];
  const txHit = (exceptionSlots[MIXED_LOOKUP_ROLLBACK_EXCEPTION] ?? []).includes(txSlot);
  const resolved = resolvedLookupTargets(txSlot).includes(helper);
  const masked = rolledBackEntities.has(canon(helper));
  if (!txHit || !resolved || !masked || hasBio(l) || !hasBio(r)) {
    console.error(
      `MIXED LOOKUP RESOLUTION CASE FAILED at slot ${txSlot}: exception hit=${txHit}, resolved=${resolved}, ` +
        `masked=${masked}, legacy=${JSON.stringify(l)}, rust=${JSON.stringify(r)}`,
    );
    mismatches++;
  }
}
// The fixed rolled-back claim regression (nightly seed 134286): the mixed tx
// and the claim must each hit their exception, and the read right after must
// show the profile linked from the claimant on legacy and from the holder here.
{
  const readSlot = script.findIndex((op) => op.rolledBackClaim);
  const claimSlot = readSlot - 1;
  const { holder, claimant } = script[readSlot].rolledBackClaim;
  const [, claimedBy, linkAttr, profile] = script[claimSlot].steps.at(-1);
  const linkedFrom = (entry) =>
    (entry?.result?.triples ?? []).filter(([, a, v]) => a === linkAttr && v === profile).map(([e]) => e);
  const l = legacy.queryResults[readSlot];
  const r = rust.queryResults[readSlot];
  const rolledBackHit = (exceptionSlots[MIXED_LOOKUP_ROLLBACK_EXCEPTION] ?? []).includes(claimSlot - 1);
  const claimHit = (exceptionSlots[ROLLED_BACK_CLAIM_EXCEPTION] ?? []).includes(claimSlot);
  const heldBy = claimedBy === claimant && canon(linkedFrom(l)) === canon([claimant]) && canon(linkedFrom(r)) === canon([holder]);
  if (!rolledBackHit || !claimHit || !heldBy) {
    console.error(
      `ROLLED-BACK CLAIM CASE FAILED at slot ${claimSlot}: rollback hit=${rolledBackHit}, claim hit=${claimHit}, ` +
        `legacy=${JSON.stringify(l)}, rust=${JSON.stringify(r)}`,
    );
    mismatches++;
  }
}
// The fixed rolled-back cursor regression (nightly seed 138927): the tx must
// hit the rollback exception and the walk the cursor one, with the first page
// starting at the written row on legacy and at the row tied with its old value
// here.
{
  const readSlot = script.findIndex((op) => op.rolledBackCursor);
  const expected = script[readSlot].rolledBackCursor;
  const startOf = (entry) => entry?.pages?.[0]?.result?.pageInfo?.["start-cursor"]?.[0];
  const l = legacy.queryResults[readSlot];
  const r = rust.queryResults[readSlot];
  const rolledBackHit = (exceptionSlots[MIXED_LOOKUP_ROLLBACK_EXCEPTION] ?? []).includes(readSlot - 1);
  const cursorHit = rolledBackCursorSlots.includes(readSlot);
  if (!rolledBackHit || !cursorHit || startOf(l) !== expected.legacy || startOf(r) !== expected.rust) {
    console.error(
      `ROLLED-BACK CURSOR CASE FAILED at slot ${readSlot}: rollback hit=${rolledBackHit}, cursor hit=${cursorHit}, ` +
        `legacy=${JSON.stringify(l)}, rust=${JSON.stringify(r)}`,
    );
    mismatches++;
  }
}
const finalL = legacy.queryResults.at(-1);
const finalR = rust.queryResults.at(-1);
const [maskedFinalL, maskedFinalR] = maskRolledBack(finalL, finalR);
const finalMatch = canon(maskedFinalL?.result) === canon(maskedFinalR?.result);
if (!finalMatch) {
  console.error("FINAL full-table results differ between servers");
}
// success floor: identical failure on both sides is not parity. Most of the
// script's transacts must have committed and the final full-table read must
// hold data, or the comparison compared nothing.
const txTotal = script.filter((op) => op.kind === "tx" && !op.regression).length;
let floorOk = legacy.txOk > txTotal / 2 && rust.txOk > txTotal / 2 && (finalL?.result?.triples?.length ?? 0) > 0;
if (!floorOk) {
  console.error(`FUZZ FLOOR NOT MET: transact-ok legacy=${legacy.txOk} rust=${rust.txOk} of ${txTotal}, final triples=${finalL?.result?.triples?.length ?? 0}`);
}
// The same per grammar feature, once a script exercises it a few times:
// some transact that wrote it committed on both servers, and some query
// that reads it answered with data (both servers' answers are equal when
// the comparison above passed).
const queryFeatures = (op) => {
  const text = JSON.stringify(op.kind === "paginate" ? { [op.ns]: op.key } : op.q ?? null);
  const f = [];
  if (text.includes("tdate")) f.push("date");
  if (text.includes("tbool")) f.push("bool");
  // the tag and profile namespaces and the links to them
  if (text.includes("tag")) f.push("tags");
  if (text.includes("profile")) f.push("profile");
  if (/"\w+\.\w+\.\w+/.test(text)) f.push("hops");
  return f;
};
const floor = {};
const tally = (feature, key) => ((floor[feature] ??= { tx: 0, txOkLegacy: 0, txOkRust: 0, queries: 0, withData: 0 })[key] += 1);
for (const op of script) for (const f of op.features ?? []) tally(f, "tx");
for (const [f, k] of Object.entries(legacy.txOkBy)) floor[f].txOkLegacy = k;
for (const [f, k] of Object.entries(rust.txOkBy)) floor[f].txOkRust = k;
for (const entry of legacy.queryResults) {
  const op = script[entry.i];
  if (op.kind === "query") {
    const data = entry.result ? entry.result.triples.length > 0 : false;
    for (const f of queryFeatures(op)) {
      tally(f, "queries");
      if (data) tally(f, "withData");
    }
    continue;
  }
  if (op.kind !== "paginate") continue;
  const pages = [...(entry.pages ?? []), ...(entry.inclusivePage ? [entry.inclusivePage] : [])];
  const anyData = pages.some((p) => (p.result?.triples?.length ?? 0) > 0);
  // keep the old per-namespace/kind feature floor for page walks too
  for (const f of queryFeatures(op)) {
    tally(f, "queries");
    if (anyData) tally(f, "withData");
  }
  // Per page-request features: modifier, cursor direction, offset, where,
  // nested links, inclusive flag and the order kinds/directions. A feature
  // only counts when a request carrying it actually came back with data.
  for (const p of pages) {
    const data = (p.result?.triples?.length ?? 0) > 0;
    for (const f of p.features ?? []) {
      tally(f, "queries");
      if (data) tally(f, "withData");
    }
  }
}
for (const [f, c] of Object.entries(floor)) {
  // Pagination features are query-only, and a couple of requests with data
  // already proves the path was reached; the older grammar features keep
  // their transact + 10-query floors.
  const pageFeature = f.startsWith("pagination.");
  const txFloor = pageFeature || c.tx < 5 || (c.txOkLegacy > 0 && c.txOkRust > 0);
  const queryFloor = c.queries < (pageFeature ? 2 : 10) || c.withData > 0;
  if (!txFloor || !queryFloor) {
    console.error(`FUZZ FLOOR NOT MET for ${f}: ${JSON.stringify(c)}`);
    floorOk = false;
  }
}
// When a seed makes enough page walks, every pagination path must have
// actually been requested with data, not merely generated.
const pageWalks = script.filter((op) => op.kind === "paginate").length;
if (pageWalks >= 8) {
  const expected = [
    "pagination.first", "pagination.last", "pagination.limit",
    "pagination.after", "pagination.before",
    "pagination.offset", "pagination.where", "pagination.nested", "pagination.inclusive", "pagination.pageInfo",
    "pagination.order.serverCreatedAt", "pagination.order.typed",
    "pagination.order.asc", "pagination.order.desc",
    "pagination.order.nulls", "pagination.order.ties",
  ];
  for (const f of expected) {
    if (!floor[f] || floor[f].queries < 2 || floor[f].withData === 0) {
      console.error(`FUZZ FLOOR NOT MET for ${f}: ${JSON.stringify(floor[f] ?? null)}`);
      floorOk = false;
    }
  }
}
console.log(`grammar floor: ${JSON.stringify(floor)}`);
for (const [name, hits] of Object.entries(exceptionHits)) {
  console.log(`exception ${name}: ${hits} result(s) allowed`);
}
if (legacy.violations || rust.violations || !finalMatch || mismatches || !floorOk || adminMismatches || !adminFloorOk || valueEdges.failed) {
  console.error(
    `FUZZ FAILED: ${mismatches} query mismatches, ${adminMismatches} admin HTTP mismatches, ${valueEdges.mismatches} value-edge mismatches (${valueEdges.failed - valueEdges.mismatches} value-edge floor / stale exception failures), invariant violations legacy=${legacy.violations} rust=${rust.violations}, final match=${finalMatch}`,
  );
  process.exit(1);
}
console.log(
  `FUZZ PASSED: ${script.length} ops replayed identically, ${adminN} admin HTTP results identical, ${script.valueEdges.steps.length} value-edge probes identical (seed ${seed})`,
);
