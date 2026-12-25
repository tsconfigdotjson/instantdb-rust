// CEL runtime-error layer of the differential harness (`celerrors`).
//
// A permission rule that throws while it is evaluated is a
// `permission-evaluation-failed` reply on legacy (util/exception.clj:299-323)
// whose `hint.error.type` is the cel-java `CelErrorCode` name, and whose cause
// text is the CEL message on the perms-check sandbox routes
// (`show-cel-errors?`, admin/routes.clj:240, :355) and "You may have a typo"
// everywhere else. Which rules throw at all is CEL evaluation semantics:
// `&&` / `||` / `all` / `exists` absorb an error when another branch decides
// the result, `cel.bind` is lazy, and the `data` / `auth` / `ruleParams` /
// `newData` maps answer null for any missing key (legacy's CelMap).
//
// Each rule is installed on its own namespace (`ce<i>`), one entity per
// namespace is seeded with known values, and the rule is exercised as a
// guest (and, for `auth` rules, as a signed-in user):
//   - view rules: socket add-query, `/admin/query` as-guest and
//     `/admin/query_perms_check` as-guest;
//   - create / update / delete rules: socket transact, `/admin/transact`
//     as-guest and `/admin/transact_perms_check` as-guest (dry run);
//   - field rules: the same three view paths.
// Compared on both servers: status, error type, message and the whole hint
// (rule, error.type, error.message, error.hint), or the success outcome
// (visible entities / fields, transact-ok, the perms-check check results).
//
// The fixed probes below cover every CelErrorCode legacy can produce from a
// rule plus the error-absorbing combinators; each seed then adds generated
// rules that nest error atoms inside && / || / ! / ternaries / comprehensions
// / binds and field rules.
//
// Usage: node cel-errors.mjs <app-id-legacy> <app-id-rust> <admin-token> [seed] [count]
// Env: LEGACY_URL, RUST_URL, LEGACY_DATABASE_URL, RUST_DATABASE_URL,
//      DUMP=1 prints every outcome, ONLY=<regex> runs the matching probes

import { canon, connect, firstDifference, makeIdFactory, psql, uuid } from "./lib.mjs";

const appIdLegacy = process.argv[2];
const appIdRust = process.argv[3];
const adminToken = process.argv[4];
const seed = Number(process.argv[5] ?? 801);
const count = Number(process.argv[6] ?? 40);
if (!appIdLegacy || !appIdRust || !adminToken)
  throw new Error("usage: node cel-errors.mjs <app-id-legacy> <app-id-rust> <admin-token> [seed] [count]");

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

// ---------------------------------------------------------------------------
// seeded rng (mulberry32)

function rng(s) {
  let a = s >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}
const rand = rng(seed);
const pick = (xs) => xs[Math.floor(rand() * xs.length)];

// ---------------------------------------------------------------------------
// probes: {name, action: view|create|update|delete|field, rule, bind?, auth?}

const FIXED = [];
const fixed = (name, rule, opts = {}) => FIXED.push({ name, rule, action: "view", ...opts });

// DIVIDE_BY_ZERO
fixed("div/int", "data.n / 0 == 1");
fixed("div/mod", "data.n % 0 == 1");
fixed("div/uint", "1u / 0u > 0u");
fixed("div/umod", "1u % 0u > 0u");
fixed("div/computed", "data.n / (data.n - 3) == 1");
fixed("div/double-inf", "1.0 / 0.0 > 0.0");
// NUMERIC_OVERFLOW
fixed("overflow/add", "9223372036854775807 + data.n > 0");
fixed("overflow/sub", "-9223372036854775807 - data.n - 10 > 0");
fixed("overflow/mul", "data.n * 9223372036854775807 > 0");
fixed("overflow/neg", "-(-9223372036854775807 - 1) > 0");
fixed("overflow/usub", "0u - 1u > 0u");
fixed("overflow/uadd", "18446744073709551615u + 1u > 0u");
fixed("overflow/uint-of-neg", "uint(-1) == 1u");
fixed("overflow/int-of-double", "int(1e19) == 1");
fixed("overflow/int-of-uint", "int(18446744073709551615u) == 1");
// ATTRIBUTE_NOT_FOUND
fixed("attr/literal-map-select", "{'a': 1}.b == 1");
fixed("attr/literal-map-index", "{'a': 1}['b'] == 1");
fixed("attr/select-on-string", "data.s.x == 1");
fixed("attr/select-on-int", "data.n.x == 1");
fixed("attr/select-on-null", "data.missing.x == 1");
fixed("attr/auth-select-on-null", "auth.missing.x == 1");
fixed("attr/auth-select-on-null-user", "auth.missing.x == 1", { auth: true });
fixed("attr/rule-params-select-on-null", "ruleParams.missing.x == 1");
fixed("attr/has-on-int", "has(data.n.x)");
fixed("attr/has-on-null", "has(data.missing.x)");
fixed("attr/dynamic-select-on-null", "data['x' + 'y'].z == 1");
// a missing key on a bound map is null, not an error (legacy CelMap)
fixed("nullkey/data-dynamic", "data['x' + 'y'] == 1");
fixed("nullkey/data-dynamic-null", "data['x' + 'y'] == null");
fixed("nullkey/data-nested-dynamic", "data.m['x' + 'y'] == null");
fixed("nullkey/data-from-field", "data[data.s] == null");
fixed("nullkey/auth-dynamic", "auth['x' + 'y'] == null");
fixed("nullkey/auth-dynamic-user", "auth['x' + 'y'] == null", { auth: true });
fixed("nullkey/rule-params-dynamic", "ruleParams['x' + 'y'] == null");
fixed("nullkey/new-data-dynamic", "newData['x' + 'y'] == null", { action: "update" });
fixed("nullkey/in-list", "data.missing in data.l");
// INDEX_OUT_OF_BOUNDS
fixed("index/literal", "[1, 2][5] == 1");
fixed("index/negative", "[1, 2][-1] == 1");
fixed("index/computed", "[1, 2][data.n] == 1");
fixed("index/auth-ref-empty", "auth.ref('$user.x')[0] == 1", { auth: true });
// ref(): a path legacy can't build a query for fails the request with
// record-not-found when the call is reached (attr_pat.clj:97-130)
fixed("ref/missing-link", "data.ref('nope.name') == []");
fixed("ref/missing-value-attr", "data.ref('owner.nope').size() == 0", { owner: "" });
fixed("ref/missing-absorbed", "data.ref('nope.name') == [] || true");
fixed("ref/missing-short-circuit", "false && data.ref('nope.name') == []");
fixed("ref/empty-index", "data.ref('owner.name')[0] == 'x'", { owner: "" });
fixed("ref/value-overload", "data.ref('owner.name')[0] + 1 == 1", { owner: "bob" });
fixed("ref/value-ok", "data.ref('owner.name')[0] == 'bob'", { owner: "bob" });
fixed("ref/write-missing-link", "data.ref('nope.name') == []", { action: "update" });
// only data, linkedData and auth have refs
fixed("ref/new-data-create", "newData.ref('owner.name') == []", { action: "create" });
fixed("ref/new-data-update", "newData.ref('owner.name') == []", { action: "update" });
fixed("ref/new-data-absorbed", "newData.ref('owner.name') == [] || true", { action: "update" });
fixed("ref/error-or-missing", "data.n / 0 == 1 || data.ref('nope.name') == []");
fixed("ref/missing-or-error", "data.ref('nope.name') == [] || data.n / 0 == 1");
fixed("ref/missing-and-false", "data.ref('nope.name') == [] && false");
fixed("ref/not-missing", "!(data.ref('nope.name') == [])");
// OVERLOAD_NOT_FOUND
fixed("overload/string-plus-int", "data.s + 1 == 1");
fixed("overload/list-gt-int", "data.l > 1");
fixed("overload/string-lt-int", "data.s < 1");
fixed("overload/null-lt-int", "data.missing < 1");
fixed("overload/null-plus-int", "data.missing + 1 == 1");
fixed("overload/size-null", "size(data.missing) == 1");
fixed("overload/size-int", "size(data.n) == 1");
fixed("overload/size-method-int", "data.n.size() == 1");
fixed("overload/int-of-null", "int(data.missing) == 1");
fixed("overload/string-of-map", "string(data.m) == 'x'");
fixed("overload/starts-with-null", "data.missing.startsWith('a')");
fixed("overload/not-string", "!data.s");
fixed("overload/neg-string", "-data.s == 1");
fixed("overload/in-string", "data.n in data.s");
fixed("overload/in-int", "1 in data.n");
fixed("overload/dyn-plus", "dyn(data.s) + 1 == 1");
fixed("overload/hetero-list", "[1, 'a'][1] + 1 == 2");
fixed("overload/timestamp-gt-string", "request.time + duration('1s') > data.s");
// heterogeneous equality is false, not an error
fixed("eq/list-int", "data.l == 1");
fixed("eq/string-int", "data.s == 1");
fixed("eq/null-int", "data.missing == 1");
// BAD_FORMAT
fixed("format/int", "int('x') == 1");
fixed("format/int-decimal", "int('1.5') == 1");
fixed("format/int-of-field", "int(data.s) > 0");
fixed("format/uint", "uint('x') == 1u");
fixed("format/double", "double('x') == 1.0");
fixed("format/bool", "bool('maybe')");
fixed("format/duration", "duration('bad') > duration('1s')");
fixed("format/duration-unitless", "duration('1') > duration('1s')");
// INVALID_ARGUMENT
fixed("arg/ternary-non-bool", "data.s ? true : false");
fixed("arg/or-non-bool-left", "data.s || false");
fixed("arg/or-non-bool-right", "false || data.s");
fixed("arg/and-non-bool-left", "data.s && true");
fixed("arg/regex", "data.s.matches('[')");
fixed("arg/regex-group", "data.s.matches('x(?P<n>a')");
fixed("arg/regex-escape", "data.s.matches('\\\\q')");
fixed("arg/regex-repeat", "data.s.matches('a{2,1}')");
fixed("arg/regex-class-range", "data.s.matches('[z-a]')");
fixed("arg/regex-missing-repeat-arg", "data.s.matches('*')");
// RE2 rejects nested repetition, the regex crate accepts it (EXCEPTIONS)
fixed("gap/regex-dialect", "data.s.matches('a**')");
fixed("arg/iterate-int", "data.n.all(x, true)");
fixed("arg/non-bool-data-list", "data.l || false");
fixed("arg/non-bool-data-map", "data.m ? true : false");
fixed("arg/non-bool-null", "data.missing || false");
fixed("arg/non-bool-int", "data.n && true");
fixed("arg/exists-non-bool", "[1, 2].exists(x, data.s)");
// INTERNAL_ERROR
fixed("internal/char-at", "data.s.charAt(10) == 'x'");
fixed("internal/substring", "data.s.substring(5) == 'x'");
fixed("internal/substring-range", "data.s.substring(2, 1) == 'x'");
fixed("internal/index-of", "data.s.indexOf('b', 10) == 1");
fixed("internal/timestamp-overflow", "timestamp('9999-12-31T23:59:59Z') + duration('100000h') > request.time");
// legacy's CelList / CelMap wrappers implement neither size() nor keySet(),
// so sizing, indexing, iterating or comparing a list / map read from data
// throws an AbstractMethodError there: a 500. Not reproduced (EXCEPTIONS).
fixed("legacy-500/list-size", "size(data.l) == 2");
fixed("legacy-500/list-index", "data.l[0] == 1");
fixed("legacy-500/map-size", "size(data.m) == 1");
fixed("legacy-500/map-iterate", "data.m.exists(k, k == 'a')");
fixed("legacy-500/map-equals", "data.m == {'a': 1}");
// timestamp accessors with a time-zone argument (cel-java's
// `timestamp_to_*_with_tz`, `DateTimeHelpers.timeZone`): each `tz/` probe
// echoes accessor values through a BAD_FORMAT `int('v...')`, so the
// perms-check message compares the numbers themselves on both servers
const ACCESSORS = ["getFullYear", "getMonth", "getDayOfYear", "getDayOfMonth", "getDate", "getDayOfWeek", "getHours", "getMinutes", "getSeconds", "getMilliseconds"];
const echo = (parts) =>
  `int('v' + ${parts.flatMap(([ts, tz, fs = ACCESSORS]) => fs.map((f) => `string(timestamp(${ts}).${f}('${tz}'))`)).join(" + '/' + ")}) == 0`;
const tzEcho = (name, ts, tz) => fixed(`tz/${name}`, echo([[ts, tz]]));
// DST transitions, each side of the instant (spring gap, fall overlap)
tzEcho("ny-spring-before", 1710053999999, "America/New_York");
tzEcho("ny-spring-after", 1710054000000, "America/New_York");
tzEcho("ny-fall-before", 1730613599999, "America/New_York");
tzEcho("ny-fall-after", 1730613600000, "America/New_York");
tzEcho("london-bst-before", 1711846799999, "Europe/London");
tzEcho("london-bst-after", 1711846800000, "Europe/London");
tzEcho("sydney-dst-end-before", 1712419199999, "Australia/Sydney");
tzEcho("sydney-dst-end-after", 1712419200000, "Australia/Sydney");
// half / quarter hour zones and DST
tzEcho("lord-howe-winter", 1721001600000, "Australia/Lord_Howe");
tzEcho("chatham-summer", 1705276800000, "Pacific/Chatham");
tzEcho("kathmandu", 1700000000123, "Asia/Kathmandu");
tzEcho("st-johns", 1700000000123, "America/St_Johns");
tzEcho("kolkata", 1700000000123, "Asia/Kolkata");
// DST rules past 2100, a local year 10000, local mean time, a local year 0
tzEcho("ny-2150-summer", 5695963200000, "America/New_York");
tzEcho("paris-9999-summer", 253386446400000, "Europe/Paris");
tzEcho("kiritimati-year-10000", 253402297200000, "Pacific/Kiritimati");
tzEcho("ny-lmt-1800", -5364662400000, "America/New_York");
tzEcho("la-year-one", -62135596800000, "America/Los_Angeles");
// zone spellings: region aliases, UTC forms, offsets, the `H:M` fallback
const HMS = ["getDate", "getHours", "getMinutes", "getSeconds"];
const spellings = (name, zones) => fixed(`tz/${name}`, echo(zones.map((tz) => [1700000000123, tz, HMS])));
spellings("aliases", ["Etc/GMT+5", "GMT0", "Zulu", "US/Pacific", "EST5EDT", "Etc/UTC", "Asia/Calcutta"]);
spellings("utc-forms", ["UTC", "Z", "GMT", "UT", "UTC+3", "GMT-05:00", "UT+01:30"]);
spellings("offsets", ["+05:30", "-08:00", "+0530", "+5", "-5", "+05:30:15", "+053015", "+18:00", "-18:00"]);
spellings("hour-minute-fallback", ["5:30", "+5:30", "-9:30", "05:30", "10:5", "0:30", "-0:00"]);
// the accessors' plain results
fixed("tz/compare", "timestamp(1710054000000).getHours('America/New_York') == 3 && timestamp(1710054000000).getDayOfWeek('Asia/Tokyo') == 0");
fixed("tz/request-time", "request.time.getHours('America/New_York') >= 0 && request.time.getFullYear('Asia/Tokyo') > 2000");
fixed("tz/request-time-create", "request.time.getMinutes('+05:45') >= 0", { action: "create" });
fixed("tz/request-time-update", "request.time.getDayOfWeek('Europe/Berlin') < 7", { action: "update" });
fixed("tz/request-time-delete", "request.time.getDate('Pacific/Auckland') > 0", { action: "delete" });
fixed("tz/request-time-field", "request.time.getMonth('America/Sao_Paulo') < 12", { action: "field" });
fixed("tz/absorbed", "timestamp(1700000000123).getHours('Mars/Base') == 1 || true");
// zones legacy can't read: BAD_FORMAT with the java.time message, or the
// NumberFormatException the `H:M` fallback lets escape (INTERNAL_ERROR)
const tzError = (name, tz, f = "getHours") => fixed(`tz-error/${name}`, `timestamp(1700000000123).${f}('${tz}') == 1`);
fixed("tz-error/request-time-unknown", "request.time.getHours('Bad/Zone') > 0");
tzError("unknown", "Mars/Base");
tzError("wrong-case", "america/new_york", "getDate");
tzError("jdk-excluded-est", "EST", "getMinutes");
tzError("jdk-excluded-roc", "ROC");
tzError("factory", "Factory");
tzError("empty", "", "getFullYear");
tzError("lowercase-z", "z");
tzError("space", "New York", "getMonth");
tzError("prefix-offset-range", "UTC+25");
tzError("prefix-bare-sign", "GMT+");
tzError("offset-hours-range", "+25:00", "getDayOfYear");
tzError("offset-18-minutes", "+18:01");
tzError("offset-missing-colon", "+05-30");
tzError("offset-non-numeric", "+a", "getSeconds");
tzError("fallback-minutes-range", "5:75", "getDayOfMonth");
tzError("fallback-negative-zero-bad-minutes", "-0:75");
tzError("fallback-parse-int", "a:b", "getDayOfWeek");
tzError("fallback-parse-seconds", "5:30:00", "getMilliseconds");
tzError("fallback-prefixed", "UTC+5:30");
// no overload: a non-timestamp receiver, a non-string zone
fixed("tz-error/string-receiver", "data.s.getHours('UTC') == 1");
fixed("tz-error/string-receiver-no-zone", "data.s.getHours() == 1");
fixed("tz-error/int-zone", "timestamp(1700000000123).getHours(data.n) == 1");
// three documented divergences (EXCEPTIONS): the JDK-only SystemV/* IDs,
// cel-java's `-0:MM` fallback building `+00:MM`, and that fallback's
// Integer.parseInt reading non-ASCII decimal digits (Arabic-Indic `٥:٣٠`)
fixed("gap/time-zone-systemv", echo([[1700000000123, "SystemV/EST5", HMS]]));
fixed("gap/time-zone-negative-zero-hour", echo([[1700000000123, "-0:30", HMS]]));
fixed("gap/time-zone-non-ascii-digits", echo([[1700000000123, "\u0665:\u0663\u0660", HMS]]));

// error absorption
fixed("absorb/or-left-error", "data.n / 0 == 1 || true");
fixed("absorb/or-right-error", "true || data.n / 0 == 1");
fixed("absorb/or-false-error", "false || data.n / 0 == 1");
fixed("absorb/or-error-false", "data.n / 0 == 1 || false");
fixed("absorb/or-both-errors", "data.s + 1 == 1 || data.n / 0 == 2");
fixed("absorb/or-both-errors-swapped", "data.n / 0 == 2 || data.s + 1 == 1");
fixed("absorb/and-error-false", "data.n / 0 == 1 && false");
fixed("absorb/and-false-error", "false && data.n / 0 == 1");
fixed("absorb/and-true-error", "true && data.n / 0 == 1");
fixed("absorb/and-error-true", "data.n / 0 == 1 && true");
fixed("absorb/and-guarded", "data.n == 4 && data.s + 1 == 1");
fixed("absorb/and-unguarded", "data.n == 3 && data.s + 1 == 1");
fixed("absorb/or-guarded", "data.n == 3 || data.s + 1 == 1");
fixed("absorb/ternary-cond-error", "(data.n / 0 == 1) ? true : false");
fixed("absorb/ternary-taken-error", "true ? data.n / 0 == 1 : false");
fixed("absorb/ternary-untaken-error", "false ? data.n / 0 == 1 : true");
fixed("absorb/not-error", "!(data.n / 0 == 1)");
fixed("absorb/all-error-true", "[0, 1].all(x, 1 / x > 0)");
fixed("absorb/all-error-false", "[0, 1].all(x, 1 / x > 1)");
fixed("absorb/exists-error-true", "[0, 1].exists(x, 1 / x > 0)");
fixed("absorb/exists-true-error", "[1, 0].exists(x, 1 / x > 0)");
fixed("absorb/exists-error-false", "[0, 2].exists(x, 1 / x > 0)");
fixed("absorb/exists-one-error", "[0, 1].exists_one(x, 1 / x > 0)");
fixed("absorb/map-error", "[0, 1].map(x, 1 / x).size() > 0");
fixed("absorb/filter-error", "[0, 1].filter(x, 1 / x > 0).size() > 0");
// binds are lazy (cel.bind): an erroring bind only fails a rule that reads it
fixed("bind/used", "b1 == 1", { bind: ["b1", "data.n / 0"] });
fixed("bind/unread-branch", "false && b1 == 1", { bind: ["b1", "data.n / 0"] });
fixed("bind/unused", "true", { bind: ["b1", "data.n / 0"], extra: "data.n == 3" });
fixed("bind/chain", "b2 > 0", { bind: ["b1", "data.s + 1", "b2", "b1 * 2"] });
fixed("bind/chain-guarded", "data.n == 4 && b2 > 0", { bind: ["b1", "data.s + 1", "b2", "b1 * 2"] });
fixed("bind/ok", "b1 == 'abc'", { bind: ["b1", "data.s"] });
fixed("bind/null-key", "b1 == null", { bind: ["b1", "data['x' + 'y']"] });
// write actions and newData
fixed("write/create-div", "newData.n / 0 == 1", { action: "create" });
fixed("write/create-overload", "newData.s + 1 == 1", { action: "create" });
fixed("write/create-absorbed", "newData.n / 0 == 1 || true", { action: "create" });
fixed("write/update-format", "int(newData.s) > 0", { action: "update" });
fixed("write/update-attr", "newData.missing.x == 1", { action: "update" });
fixed("write/update-index", "[1][newData.n] == 1", { action: "update" });
fixed("write/delete-overflow", "9223372036854775807 + data.n > 0", { action: "delete" });
fixed("write/delete-arg", "data.s && true", { action: "delete" });
fixed("write/delete-absorbed", "false && data.s + 1 == 1", { action: "delete" });
// field rules
fixed("field/div", "data.n / 0 == 1", { action: "field" });
fixed("field/overload", "data.s + 1 == 1", { action: "field" });
fixed("field/absorbed", "data.n / 0 == 1 || true", { action: "field" });
fixed("field/false", "data.n == 4", { action: "field" });

// ---------------------------------------------------------------------------
// generated rules: error atoms inside combinators

const ERROR_ATOMS = [
  "data.n / 0 == 1",
  "data.n % 0 == 1",
  "data.s + 1 == 1",
  "int(data.s) == 1",
  "{'a': 1}.b == 1",
  "[1, 2][data.n] == 1",
  "9223372036854775807 + data.n > 0",
  "data.s.x == 1",
  "data.missing.x == 1",
  "size(data.missing) == 1",
  "duration(data.s) > duration('1s')",
  "uint(-data.n) == 1u",
  "bool(data.s)",
  "data.s.charAt(10) == 'x'",
  "data.missing.startsWith('a')",
  "data.l > 1",
  "data.s < 1",
  "ruleParams.missing.x == 1",
  "auth.missing.x == 1",
  "!data.s",
  "data.s ? true : false",
  "data.n || false",
  "{'a': 1}[data.s] == 1",
  "-(-9223372036854775807 - 1) > 0",
  "int(1e19) == 1",
  "data.n < 3.5",
  "request.time.getHours('Bad/Zone') > 0",
  "timestamp(1700000000123).getMinutes('+25:00') == 1",
  "timestamp(1700000000123).getHours('a:b') == 1",
];
const BOOL_ATOMS = [
  "true",
  "false",
  "data.n == 3",
  "data.n == 4",
  "data.s == 'abc'",
  "data.missing == null",
  "has(data.s)",
  "data['x' + 'y'] == null",
  "data.s.size() == 3",
  "auth.id == null",
  "data.s == 1",
  "data[data.s] == null",
  "'zz' in data.m",
  "has(data.m.zz)",
  "data.n == 3.0",
  "request.time.getHours('America/New_York') >= 0",
  "timestamp(1700000000123).getHours('Asia/Kolkata') == 3",
];

function genExpr(depth, binds) {
  const r = rand();
  if (depth <= 0 || r < 0.25) {
    if (binds.length && rand() < 0.2) return `${pick(binds)} == 1`;
    return rand() < 0.5 ? pick(ERROR_ATOMS) : pick(BOOL_ATOMS);
  }
  const a = () => genExpr(depth - 1, binds);
  switch (pick(["and", "and", "or", "or", "not", "ternary", "all", "exists", "exists_one", "paren"])) {
    case "and":
      return `${a()} && ${a()}`;
    case "or":
      return `${a()} || ${a()}`;
    case "not":
      return `!(${a()})`;
    case "ternary":
      return `(${a()}) ? (${a()}) : (${a()})`;
    case "all":
      return `[0, 1, 2].all(x, x == ${pick(["0", "1", "2"])} ? (${a()}) : (${a()}))`;
    case "exists":
      return `[0, 1, 2].exists(x, x == ${pick(["0", "1", "2"])} ? (${a()}) : (${a()}))`;
    case "exists_one":
      return `[0, 1].exists_one(x, x == 0 ? (${a()}) : (${a()}))`;
    default:
      return `(${a()})`;
  }
}

function generated() {
  const out = [];
  for (let i = 0; i < count; i++) {
    const action = pick(["view", "view", "view", "create", "update", "delete", "field"]);
    const bind = [];
    const names = [];
    if (rand() < 0.3) {
      // a bind is an int expression, possibly erroring; the rule reads it as `bN == 1`
      bind.push("b1", pick(["data.n / 0", "data.n - 2", "int(data.s)", "data.s + 1", "1", "[1][data.n]"]));
      names.push("b1");
      if (rand() < 0.4) {
        bind.push("b2", pick(["b1 + 1", "b1 / 0", "b1 * 9223372036854775807", "b1"]));
        names.push("b2");
      }
    }
    let rule = genExpr(pick([1, 2, 3]), names);
    if (action === "create" || action === "update") rule = rule.replaceAll("data.", "newData.").replaceAll("newnewData.", "newData.");
    out.push({ name: `gen/${seed}/${i}`, action, rule, ...(bind.length ? { bind } : {}) });
  }
  return out;
}

const ONLY = process.env.ONLY ? new RegExp(process.env.ONLY) : null;
const PROBES = [...FIXED, ...generated()].filter((p) => !ONLY || ONLY.test(p.name));
PROBES.forEach((p, i) => (p.ns = `ce${i}`));

// ---------------------------------------------------------------------------
// rules and data

function rulesFor(probes) {
  const code = { owners: { allow: { view: "true" } } };
  for (const p of probes) {
    const allow = { view: "true", create: "true", update: "true", delete: "true" };
    const entry = { allow };
    if (p.action === "field") entry.fields = { s: p.rule };
    else allow[p.action] = p.rule;
    if (p.bind) entry.bind = p.bind;
    if (p.extra) allow.update = p.extra;
    code[p.ns] = entry;
  }
  return code;
}

const ids = makeIdFactory(appIdLegacy);
// every id precomputed so both servers see the same ones
for (const p of PROBES) {
  p.entity = ids();
  if (p.owner !== undefined) p.ownerName = p.owner;
  p.owner = p.owner !== undefined ? ids() : undefined;
  p.creates = { ws: ids(), http: ids(), check: ids() };
}
const VALUES = { s: "abc", n: 3, l: [1, 2], m: { a: 1 } };

// ---------------------------------------------------------------------------
// transport helpers

async function call(base, method, p, { token = adminToken, body, headers = {} } = {}) {
  const h = {
    ...(token ? { Authorization: `Bearer ${token}` } : {}),
    ...(body !== undefined ? { "content-type": "application/json" } : {}),
    ...headers,
  };
  let res;
  try {
    res = await fetch(base + p, { method, headers: h, body: body !== undefined ? JSON.stringify(body) : undefined });
  } catch (e) {
    // a handler that dies mid-request (a panic) closes the connection
    return { status: "<no response>", body: String(e.cause?.code ?? e.message) };
  }
  const text = await res.text();
  let json;
  try {
    json = JSON.parse(text);
  } catch {
    json = text;
  }
  return { status: res.status, body: json };
}

const UUID_RE = /[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/gi;
const isFixed = (s) => s.includes("-0000-4000-8000-");
const DROP_KEYS = new Set(["trace-id", "session-id", "client-event-id", "original-event", "debug-uri", "tx-id", "txId", "tx_id"]);
// cel-java's "found: <value>" prints legacy's CelList / CelMap wrappers with
// Object.toString, whose identity hash is per-JVM noise
const CEL_WRAPPER_RE = /instant\.db\.cel\.Cel(List|Map)@[0-9a-f]+/g;
function norm(v) {
  if (typeof v === "string")
    return v.replace(UUID_RE, (m) => (isFixed(m) ? m : "<uuid>")).replace(CEL_WRAPPER_RE, "instant.db.cel.Cel$1@<hash>");
  if (Array.isArray(v)) return v.map(norm);
  if (v && typeof v === "object") {
    const out = {};
    for (const [k, val] of Object.entries(v)) if (!DROP_KEYS.has(k)) out[k] = norm(val);
    return out;
  }
  return v;
}
const errView = (status, b) => ({ status, type: b?.type ?? null, message: b?.message ?? null, hint: b?.hint ?? null });

function httpView(res, ok) {
  if (res.status === 200) return { status: 200, ...ok(res.body) };
  if (res.body && typeof res.body === "object") return norm(errView(res.status, res.body));
  return { status: res.status, raw: String(res.body).slice(0, 200) };
}
function wsView(frame, ok) {
  if (!frame) return { error: "<no reply>" };
  if (frame.op === "error") return norm(errView(frame.status, frame));
  return { op: frame.op, ...ok(frame) };
}

// add-query-ok: the probe entity's visible attribute labels
function visibleFromWs(frame, attrNames) {
  const out = [];
  for (const row of frame.result ?? []) {
    for (const jr of row?.data?.["datalog-result"]?.["join-rows"] ?? []) {
      for (const triple of jr) {
        const label = attrNames.get(triple[1]);
        if (label) out.push(`${triple[0]}.${label}`);
      }
    }
  }
  return { visible: [...new Set(out)].sort() };
}
function visibleFromHttp(body, ns) {
  const rows = body?.[ns] ?? [];
  return { visible: rows.map((r) => Object.keys(r).filter((k) => k !== "id").sort().map((k) => `${r.id}.${k}`)).flat().sort() };
}
// perms-check bodies (the dashboard sandbox): every check result and, for
// queries, the entities the result shows
function checkView(body, ns) {
  return norm({
    checks: (body?.["check-results"] ?? []).map((r) => ({ ...r, record: undefined })),
    allOk: body?.["all-checks-ok?"] ?? null,
    committed: body?.["committed?"] ?? null,
    ...(body?.result ? visibleFromHttp(body.result, ns) : {}),
  });
}

// ---------------------------------------------------------------------------
// one server

async function seedServer(server) {
  const { url, appId } = server;
  const steps = [];
  for (const p of PROBES) {
    steps.push(["update", p.ns, p.entity, VALUES]);
    // a linked `owner` entity (auto-created link attr ns.owner -> owner),
    // with or without a name
    if (p.owner !== undefined) {
      steps.push(["update", "owner", p.owner, p.ownerName ? { name: p.ownerName } : { tag: "x" }]);
      steps.push(["link", p.ns, p.entity, { owner: p.owner }]);
    }
  }
  const res = await call(url, "POST", "/admin/transact", { body: { steps }, headers: { "app-id": appId } });
  if (res.status !== 200) throw new Error(`[${server.name}] seed failed: ${JSON.stringify(res.body).slice(0, 500)}`);
}

async function reseed(server, p) {
  const res = await call(server.url, "POST", "/admin/transact", { body: { steps: [["update", p.ns, p.entity, VALUES]] }, headers: { "app-id": server.appId } });
  if (res.status !== 200) throw new Error(`[${server.name}] reseed failed: ${JSON.stringify(res.body).slice(0, 500)}`);
}

async function session(server, token) {
  const conn = connect(server.url, server.appId, `${server.name}:celerrors`);
  await conn.open;
  const ceid = uuid();
  conn.send({ "client-event-id": ceid, op: "init", "app-id": server.appId, versions: { "@instantdb/core": "v0.21.0" }, ...(token ? { "refresh-token": token } : {}) });
  const ok = await conn.waitFor((m) => m.op === "init-ok" || m.op === "error");
  if (ok.op !== "init-ok") throw new Error(`[${server.name}] init failed: ${JSON.stringify(ok)}`);
  const attrNames = new Map();
  const attrsByNs = new Map();
  for (const a of ok.attrs ?? []) {
    const [, ns, label] = a["forward-identity"] ?? [];
    attrNames.set(a.id, label);
    if (!attrsByNs.has(ns)) attrsByNs.set(ns, {});
    attrsByNs.get(ns)[label] = a.id;
  }
  conn.attrNames = attrNames;
  conn.attrsByNs = attrsByNs;
  return conn;
}
async function wsSend(conn, msg) {
  const ceid = uuid();
  conn.takeNewFrames();
  conn.send({ "client-event-id": ceid, ...msg });
  try {
    return await conn.waitFor((m) => m["client-event-id"] === ceid, 15000);
  } catch {
    return null;
  }
}

async function runProbe(server, conns, p) {
  const { url, appId } = server;
  const principal = p.auth ? { conn: conns.user, headers: { "as-email": server.email } } : { conn: conns.guest, headers: { "as-guest": "true" } };
  const hdr = { "app-id": appId, ...principal.headers };
  const out = {};
  if (p.action === "view" || p.action === "field") {
    const q = { [p.ns]: {} };
    out.ws = wsView(await wsSend(principal.conn, { op: "add-query", q }), (f) => visibleFromWs(f, principal.conn.attrNames));
    // the subscription is not needed again; a stale one would refresh on reseeds
    principal.conn.send({ "client-event-id": uuid(), op: "remove-query", q });
    out.http = httpView(await call(url, "POST", "/admin/query", { body: { query: q }, headers: hdr }), (b) => visibleFromHttp(b, p.ns));
    out.check = httpView(await call(url, "POST", "/admin/query_perms_check", { body: { query: q }, headers: hdr }), (b) => checkView(b, p.ns));
    return out;
  }
  const stepFor = (kind) => {
    if (p.action === "create") return ["update", p.ns, p.creates[kind], VALUES];
    if (p.action === "update") return ["update", p.ns, p.entity, { ...VALUES, s: "abd" }];
    return ["delete", p.ns, p.entity];
  };
  const attrStep = (kind) => {
    // the socket path needs triples: translate the admin step through the attr catalog
    const [, ns, eid, vals] = stepFor(kind);
    const byLabel = principal.conn.attrsByNs.get(ns);
    if (p.action === "delete") return [["delete-entity", eid, ns]];
    return [["add-triple", eid, byLabel.id, eid], ...Object.entries(vals).map(([k, v]) => ["add-triple", eid, byLabel[k], v])];
  };
  out.ws = wsView(await wsSend(principal.conn, { op: "transact", "tx-steps": attrStep("ws") }), () => ({}));
  if (p.action === "delete") await reseed(server, p);
  out.http = httpView(await call(url, "POST", "/admin/transact", { body: { steps: [stepFor("http")] }, headers: hdr }), () => ({}));
  if (p.action === "delete") await reseed(server, p);
  out.check = httpView(await call(url, "POST", "/admin/transact_perms_check", { body: { steps: [stepFor("check")] }, headers: hdr }), (b) => checkView(b));
  return out;
}

async function runOn(name) {
  const server = { name, ...SERVERS[name] };
  psql(server.db, `INSERT INTO rules (app_id, code) VALUES ('${server.appId}', $rules$${JSON.stringify(rulesFor(PROBES))}$rules$::jsonb) ON CONFLICT (app_id) DO UPDATE SET code = EXCLUDED.code`);
  await seedServer(server);
  await new Promise((r) => setTimeout(r, RULES_SETTLE_MS));
  server.email = "celerrors@example.com";
  const minted = await call(server.url, "POST", "/admin/refresh_tokens", { body: { email: server.email }, headers: { "app-id": server.appId } });
  const userToken = minted.body?.user?.refresh_token;
  if (!userToken) throw new Error(`[${name}] no user: ${JSON.stringify(minted.body)}`);
  const conns = { guest: await session(server, null), user: await session(server, userToken) };
  const results = {};
  for (const p of PROBES) results[p.name] = await runProbe(server, conns, p);
  for (const c of Object.values(conns)) c.close();
  return results;
}

// the servers, databases and apps are independent: probe both at once
const [legacy, rust] = await Promise.all([runOn("legacy"), runOn("rust")]);

// an error envelope as `type/error.type: cause`, anything else as JSON
const short = (v) =>
  v?.type ? `${v.status} ${v.type}/${v.hint?.error?.type ?? "-"}: ${v.hint?.error?.hint ?? v.message}` : JSON.stringify(v)?.slice(0, 800);
// Deliberate divergences (docs/PARITY.md), each pinned on both sides: a
// probe they apply to must show exactly the documented pair, and an
// exception no probe hits fails the run, so a change on either server
// retires it instead of hiding behind it.
const YIKES = "Yikes, something broke on our end! Sorry about that.";
const transports = (v) => Object.values(v ?? {});
// whether a transport's reply (as JSON) contains `text`
const says = (v, text) => JSON.stringify(v ?? null).includes(text);
const evalFailed = (v, code) => v?.type === "permission-evaluation-failed" && v.hint?.error?.type === code;
const EXCEPTIONS = [
  {
    // CelList / CelMap (db/cel.clj:185-217) implement neither size() nor
    // keySet(): legacy answers an AbstractMethodError as a 500 on every
    // transport; this server evaluates the rule (here: to true)
    id: "legacy-cel-wrapper-500",
    applies: (p) => p.name.startsWith("legacy-500/"),
    holds: (p, l, r) =>
      l.ws?.status === 500 && l.ws.message === YIKES && l.http?.status === 500 && l.check?.status === 500 &&
      r.ws?.op === "add-query-ok" && r.ws.visible.length > 0 &&
      r.http?.status === 200 && r.http.visible.length > 0 &&
      r.check?.status === 200 && r.check.visible.length > 0,
  },
  {
    // `matches` runs RE2 (re2j) there and the regex crate here; a pattern
    // RE2 rejects but the crate accepts (nested repetition `a**`) is a
    // rule error on legacy and a match here
    id: "regex-dialect",
    applies: (p) => p.name.startsWith("gap/regex-dialect"),
    holds: (p, l, r) =>
      transports(l).every((v) => evalFailed(v, "INVALID_ARGUMENT")) &&
      r.ws?.op === "add-query-ok" && r.ws.visible.length > 0 && r.http?.status === 200 && r.check?.status === 200,
  },
  {
    // the JDK alone compiles its jdk11_backward file: `SystemV/EST5` (a
    // non-IANA ID) is UTC-5 there and an unknown zone here
    id: "time-zone-systemv",
    applies: (p) => p.name === "gap/time-zone-systemv",
    holds: (p, l, r) =>
      transports(l).every((v) => evalFailed(v, "BAD_FORMAT")) && says(l.check, 'For input string: \\"v14/17/13/20\\"') &&
      transports(r).every((v) => evalFailed(v, "BAD_FORMAT")) && says(r.check, "Unknown time-zone ID: SystemV/EST5"),
  },
  {
    // cel-java's `H:M` fallback signs the offset from Integer.parseInt of
    // the hours, so `-0:30` is +00:30 there (22:43 for 22:13Z) and -00:30
    // here (21:43)
    id: "time-zone-negative-zero-hour",
    applies: (p) => p.name === "gap/time-zone-negative-zero-hour",
    holds: (p, l, r) =>
      transports(l).every((v) => evalFailed(v, "BAD_FORMAT")) && says(l.check, 'For input string: \\"v14/22/43/20\\"') &&
      transports(r).every((v) => evalFailed(v, "BAD_FORMAT")) && says(r.check, 'For input string: \\"v14/21/43/20\\"'),
  },
  {
    // the `H:M` fallback's Integer.parseInt takes any Unicode decimal digit
    // (Character.digit): `٥:٣٠` is +05:30 there (03:43 on the 15th for
    // 22:13Z on the 14th); only ASCII digits are read here, so the zone
    // fails with the fallback's NumberFormatException error
    id: "time-zone-non-ascii-digits",
    applies: (p) => p.name === "gap/time-zone-non-ascii-digits",
    holds: (p, l, r) =>
      transports(l).every((v) => evalFailed(v, "BAD_FORMAT")) && says(l.check, 'For input string: \\"v15/3/43/20\\"') &&
      transports(r).every((v) => evalFailed(v, "INTERNAL_ERROR")) &&
      says(r.check, "Function 'timestamp_to_day_of_month_1_based_with_tz' failed with arg(s)"),
  },
];
const exceptionHits = new Map(EXCEPTIONS.map((e) => [e.id, 0]));

let mismatches = 0;
for (const p of PROBES) {
  const l = legacy[p.name];
  const r = rust[p.name];
  if (process.env.DUMP) console.log(`${p.name} [${p.action}] ${p.rule}${p.bind ? ` bind=${JSON.stringify(p.bind)}` : ""}\n  legacy: ${JSON.stringify(l)}\n  rust:   ${JSON.stringify(r)}`);
  const exception = EXCEPTIONS.find((e) => e.applies(p));
  if (exception) {
    if (exception.holds(p, l, r)) {
      exceptionHits.set(exception.id, exceptionHits.get(exception.id) + 1);
      continue;
    }
    console.error(`EXCEPTION ${exception.id} does not hold for ${p.name}`);
  } else if (canon(l) === canon(r)) continue;
  mismatches++;
  console.error(`MISMATCH ${p.name} [${p.action}] ${p.rule}${p.bind ? ` bind=${JSON.stringify(p.bind)}` : ""}`);
  for (const k of Object.keys(l)) {
    if (canon(l[k]) === canon(r[k])) continue;
    console.error(`  ${k}: first difference at ${JSON.stringify(firstDifference(l[k], r[k]))}`);
    console.error(`    legacy: ${short(l[k])}`);
    console.error(`    rust:   ${short(r[k])}`);
  }
}
if (!ONLY) {
  for (const [id, hits] of exceptionHits) {
    if (hits) continue;
    mismatches++;
    console.error(`STALE EXCEPTION ${id}: no probe showed the documented divergence`);
  }
}
console.log(`celerrors seed=${seed}: ${PROBES.length} rules, ${mismatches} mismatches`);
if (mismatches) {
  console.error(`CELERRORS FAILED: ${mismatches} mismatches (seed ${seed})`);
  process.exit(1);
}
