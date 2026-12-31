// Value-edge battery of the core fuzz layer (run by fuzz.mjs on every seed,
// on its own namespace, after the main script): extreme values written and
// read through the socket (transact, add-query, the settled state of live
// subscriptions) and the admin HTTP routes (/admin/transact, /admin/query),
// compared at the wire level.
//
// The rest of the harness compares JSON.parse output, which cannot tell
// `-0` from `0`, `5.0` from `5`, or 18446744073709551617 from
// 1.8446744073709552e19. Here every frame and HTTP body is re-parsed with
// the number's source text kept (JSON.parse source access), so a number is
// compared by its exact decimal value and by whether it is written as an
// integer token (what a Python / Go / Java client decodes it as), strings by
// their exact code units, and json object members in the order a JS client's
// Object.keys sees them.
//
// Values a JS client can produce go through JSON.stringify like the SDKs;
// the ones only another HTTP / socket client can send (integers past 2^53,
// `5.0`, `-0`, duplicate keys) are spliced in as raw JSON text (`raw(...)`).
//
// Plan: a fixed probe prefix (numbers, strings, $like / $ilike patterns,
// dates, json shapes, booleans / null, unique lookups, inputs a JSON parser
// may refuse) that every seed runs, then a seeded tail drawn from the same
// pools with its own PRNG stream (so the main script's trajectory is
// untouched). Ids are all precomputed when the plan is built.

import { canon, connect, isFixedId, RAW_FRAME as RAW, uuid } from "./lib.mjs";
import { skippedByTruncatedCursor } from "./fuzz-exceptions.mjs";

// ---------------------------------------------------------------------------
// raw JSON in, lossless JSON out

export class Raw {
  constructor(text) {
    this.text = text;
  }
}
export const raw = (text) => new Raw(text);

// JSON.stringify, except that a Raw is spliced in verbatim.
export function rawStringify(v) {
  if (v instanceof Raw) return v.text;
  if (Array.isArray(v)) return `[${v.map(rawStringify).join(",")}]`;
  if (v !== null && typeof v === "object") {
    return `{${Object.entries(v)
      .map(([k, x]) => `${JSON.stringify(k)}:${rawStringify(x)}`)
      .join(",")}}`;
  }
  return JSON.stringify(v);
}

// What a JS client holds after JSON.parse of the text it would send.
const clientValue = (v) => JSON.parse(rawStringify(v));

class LNum {
  constructor(src) {
    this.src = src;
  }
}

export function losslessParse(text) {
  return JSON.parse(text, function (_k, v, ctx) {
    if (typeof v !== "number") return v;
    if (ctx?.source === undefined) throw new Error("value-edges needs JSON.parse source text access (Node >= 21)");
    return new LNum(ctx.source);
  });
}

// Exact decimal value of a JSON number token: `[-]digits e exp` with
// trailing zeros folded into the exponent, and whether the token is an
// integer token (no fraction, no exponent).
export function exactNumber(src) {
  const m = /^(-)?(\d+)(?:\.(\d+))?(?:[eE]([+-]?\d+))?$/.exec(src);
  if (!m) return { exact: `?${src}`, int: false };
  const int = m[3] === undefined && m[4] === undefined;
  let digits = (m[2] + (m[3] ?? "")).replace(/^0+/, "");
  let exp = Number(m[4] ?? 0) - (m[3]?.length ?? 0);
  if (!digits) return { exact: m[1] ? "-0" : "0", int };
  const zeros = digits.length - digits.replace(/0+$/, "").length;
  digits = digits.slice(0, digits.length - zeros);
  exp += zeros;
  return { exact: `${m[1] ?? ""}${digits}e${exp}`, int };
}

// The value a client reads from a number token: an integer token exactly
// (a Long / BigInteger / big.Int), a float token as the double it parses to
// (legacy writes doubles with Java's Double.toString, `4.9E-324`, this
// server with the shortest round-trip digits, `5e-324`: the same double).
export function tokenValue(src) {
  const { exact, int } = exactNumber(src);
  if (int) return { exact, int };
  const d = Number(src);
  return { exact: Number.isFinite(d) ? `d:${Object.is(d, -0) ? "-0" : String(d)}` : `?${src}`, int };
}

// Comparable projection of a lossless value: a number becomes
// {"#num": value, "#int": integer token} (its source text rides along
// non-enumerable for reports), an object the list of its members in
// Object.keys order. Member order is compared only for objects of up to 8
// members, where legacy (a Clojure array map) keeps Postgres' order like this
// server: past 8 legacy's hash map iterates in hash order, an implementation
// accident this server deliberately doesn't copy (JSON object members are
// unordered, RFC 8259), so those objects compare by key set and values
// (docs/PARITY.md, wire-level divergences).
export const ORDERED_OBJECT_MAX = 8;
export function proj(v) {
  if (v instanceof LNum) {
    const { exact, int } = tokenValue(v.src);
    const o = { "#num": exact, "#int": int };
    Object.defineProperty(o, "src", { value: v.src, enumerable: false });
    return o;
  }
  if (Array.isArray(v)) return v.map(proj);
  if (v !== null && typeof v === "object") {
    const keys = Object.keys(v);
    if (keys.length > ORDERED_OBJECT_MAX) keys.sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
    return ["#obj", ...keys.map((k) => [k, proj(v[k])])];
  }
  return v;
}

// Readable form of a projection: numbers as their source text.
export function show(p, max = 600) {
  const walk = (x) => {
    if (x && typeof x === "object" && !Array.isArray(x) && "#num" in x) return `${x.src ?? x["#num"]}`;
    if (Array.isArray(x) && x[0] === "#obj") return `{${x.slice(1).map(([k, v]) => `${JSON.stringify(k)}:${walk(v)}`).join(",")}}`;
    if (Array.isArray(x)) return `[${x.map(walk).join(",")}]`;
    if (x !== null && typeof x === "object") return `{${Object.entries(x).map(([k, v]) => `${JSON.stringify(k)}:${walk(v)}`).join(",")}}`;
    return JSON.stringify(x);
  };
  const s = walk(p);
  return s.length > max ? `${s.slice(0, max)}…(${s.length} chars)` : s;
}

// ---------------------------------------------------------------------------
// the probe pools

const deep = (n, leaf, wrap) => {
  let v = leaf;
  for (let i = 0; i < n; i++) v = wrap(v);
  return v;
};
const deepArr = (n) => deep(n, 1, (v) => [v]);
const deepObj = (n) => deep(n, 1, (v) => ({ a: v }));
const deepArrText = (n) => `${"[".repeat(n)}1${"]".repeat(n)}`;

// deterministic, poorly compressible text (an indexed value is limited to
// 1024 bytes after TOAST compression, so a repeated character would fit)
function noise(n, salt) {
  const abc = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+/";
  let x = salt >>> 0;
  let out = "";
  for (let i = 0; i < n; i++) {
    x = (Math.imul(x, 1664525) + 1013904223) >>> 0;
    out += abc[x >>> 26];
  }
  return out;
}

// numbers a JS client can write (JSON.stringify picks the text)
const JS_NUMS = [
  0, 1, -1, 0.5, -2.5, 4.35, 0.1 + 0.2, 1 / 3, 1e-6, 1e-7, 1.5e-7, 1e20, 1e21, 1.5e21, 123456789012345680000,
  2 ** 53 - 1, 2 ** 53, 2 ** 53 + 2, -(2 ** 53 - 1), 2 ** 63, -(2 ** 63), 2 ** 64, 1e300,
  Number.MAX_VALUE, -Number.MAX_VALUE, Number.MIN_VALUE, 2.2250738585072014e-308, 2.225073858507201e-308,
];
// numbers only another client can write
const RAW_NUMS = [
  "-0", "-0.0", "0.0", "5.0", "5.00", "1E2", "1e+2", "1.0e-7", "9007199254740993", "9223372036854775807",
  "9223372036854775808", "-9223372036854775809", "18446744073709551615", "18446744073709551616",
  "18446744073709551617", "123456789012345678901234567890", "0.1000000000000000055511151231257827", "1e-400",
  "12345678.0", "1.5E3",
].map(raw);
// (numbers past the double range only appear as the `hostile` writes below:
// legacy turns them into the strings "Infinity" / "-Infinity", and a query
// for one gets no answer from it)
const NUMS = [...JS_NUMS, ...RAW_NUMS];

const STRS = [
  "", " ", "  padded  ", "\t\n\r", "\u0001\u001f\u007f", "  ", "﻿bom", "￿",
  "😀", "👨‍👩‍👧‍👦", "🏳️‍🌈", "é", "é", "שלום", "‮abc", "مرحبا", "123", "-0", "1e3", "0x1F", "NaN",
  "Infinity", "2024-01-01", "2024-01-01T00:00:00Z", "00000000-0000-0000-0000-000000000000", "true", "null",
  "%", "_", "\\", "a%b", "a_b", "a\\b", "a\\%b", "ÉCOLE", "école", "STRASSE", "straße", "İstanbul",
  "istanbul", "ı", "ΣΑΣ", "σας", "ǅ", "Ⅻ", "ﬃ", "Zed", "zed", "a".repeat(5000), noise(3000, 7),
  raw('"\\u00e9"'), raw('"\\ud83d\\ude00"'), raw('"\\/"'),
];
// strings Postgres text cannot hold
const NUL_STRS = ["\u0000", "a\u0000b"];
const LIKES = [
  "%", "_", "", "%\\%%", "%\\_%", "%\\\\%", "a\\%b", "a\\_b", "\\", "a\\", "%é%", "%é%", "%😀%",
  "É%", "_cole", "__", "%STRASSE%", "%[a]%", "%.*%", "%\u0000%",
];
const ILIKES = [
  "%école%", "%ÉCOLE%", "%straße%", "%STRASSE%", "%σας%", "%ΣΑΣ%", "i%", "İ%", "%ǆ%", "%ı%", "%é%", "%É%",
  "zed", "%😀%",
];
const DATES = [
  0, -1, 1, 1.5, -0.5, 8.64e15, -8.64e15, 8.64e15 + 1, 1e16, 253402300799999, 253402300800000,
  -62135596800000, -62167219200000, 1e20, Number.MAX_SAFE_INTEGER, raw("1718445600000.0"), raw("1.7184456E12"),
  raw("-0"),
  "+275760-09-13T00:00:00.000Z", "-271821-04-20T00:00:00.000Z", "+010000-01-01T00:00:00.000Z",
  "-000001-01-01T00:00:00.000Z", "0000-01-01T00:00:00Z", "0001-01-01T00:00:00Z", "9999-12-31T23:59:59.999Z",
  "10000-01-01T00:00:00Z", "2024-06-15T10:00:00.123456789Z", "2024-06-15T10:00:00.1234567891Z",
  "2024-06-15T10:00:00,5Z", "2016-12-31T23:59:60Z", "2024-02-29T00:00:00Z", "2023-02-29",
  "2023-02-29T00:00:00Z", "2024-06-15T10:00:00+05:30", "2024-06-15T10:00:00+0530", "2024-06-15T10:00:00+05",
  "2024-06-15T10:00:00-00:00", "2024-06-15T10:00:00+14:00", "2024-06-15T10:00:00+18:00",
  "2024-06-15T10:00:00+19:00", "2024-06-15t10:00:00z", "2024-06-15T24:00:00Z", "  2024-06-15  ",
  "1718445600000", "1718445600", "2024-W24-6", "2024-167", "20240615T100000Z", "Jun 15 2024",
  "Sat Jun 15 2024", "2024-6-5T1:2:3Z", "2024-06-15T10:00Z", "2024-06-15T10Z", "2024-06-15 10:00",
  "2024-06-15T10:00:00 PST", "2024-06-15T10:00:00.000+00:00", '"2024-06-15"', "epoch", "infinity",
  "-infinity", "now", "today", "1970-01-01T00:00:00Z", "1969-12-31T23:59:59.999Z",
];
const tenKeys = Object.fromEntries(Array.from({ length: 10 }, (_, i) => [`k${9 - i}`, i]));
const twentyKeys = Object.fromEntries(Array.from({ length: 20 }, (_, i) => [`key${(i * 7) % 20}`, i]));
const JSONS = [
  {}, [], { a: null }, { a: null, b: { c: null } }, [null], [[]], { "": 1 },
  { b: 1, a: 2, 10: 3, 2: 4, aa: 5 }, tenKeys, twentyKeys, { é: 1, "é": 2 },
  raw('{"a":1,"a":2}'), raw('{"a":{"x":1},"a":{"y":2}}'), raw('{ "a" : 1 , "b" : [ 1 , 2 ] }'),
  { n: [1e21, Number.MIN_VALUE, 0.1 + 0.2, raw("5.0"), raw("18446744073709551617"), raw("-0")] },
  deepArr(20), deepArr(100), deepObj(100), noise(20000, 11),
];
const NUL_JSONS = [{ "\u0000k": 1 }, ["a\u0000"]];
const BOOLS = [true, false, null];

// ---------------------------------------------------------------------------
// plan

function prng(a) {
  return () => {
    a |= 0;
    a = (a + 0x6d2b79f5) | 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

export const VALUE_NS = "vedge";
// a probe's `limit` on the battery's main namespace (undefined: none)
const pageLimit = (st, plan) => st.q[plan.ns]?.$?.limit;

// The fixed per-value probes are cut into `slices` slices and a seed runs
// slice `seed % slices` (the PR seed list covers every slice; VEDGE_SLICES=1
// runs them all). Schema, merges, unique lookups, inputs a parser may refuse,
// walks, subscriptions and the seeded tail run on every seed.
export function buildValueEdges(mk, seed, { seeded = 30, slices = Number(process.env.VEDGE_SLICES ?? 8) } = {}) {
  const NS = VALUE_NS;
  const slice = ((seed % slices) + slices) % slices;
  let group = 0;
  // whether the next value group belongs to this seed's slice
  const mine = () => group++ % slices === slice;
  const A = {
    id: mk(), num: mk(), str: mk(), date: mk(), bool: mk(), any: mk(), unum: mk(), ustr: mk(),
  };
  const blob = (id, label, extra = {}) => [
    "add-attr",
    { id, "forward-identity": [mk(), NS, label], "value-type": "blob", cardinality: "one", "unique?": false, "index?": false, isUnsynced: true, ...extra },
  ];
  const attrSteps = [
    blob(A.id, "id", { "unique?": true, "index?": true }),
    blob(A.num, "num", { "index?": true, "checked-data-type": "number" }),
    blob(A.str, "str", { "index?": true, "checked-data-type": "string" }),
    blob(A.date, "date", { "index?": true, "checked-data-type": "date" }),
    blob(A.bool, "bool", { "index?": true, "checked-data-type": "boolean" }),
    blob(A.any, "any"),
    blob(A.unum, "unum", { "unique?": true, "index?": true, "checked-data-type": "number" }),
    blob(A.ustr, "ustr", { "unique?": true, "index?": true, "checked-data-type": "string" }),
  ];
  // inputs a JSON parser may refuse are written to their own namespace, so
  // a value one server keeps and the other refuses cannot shift the main
  // namespace's pages
  const XNS = `${NS}x`;
  const X = { xid: mk(), xany: mk(), xnum: mk(), xstr: mk() };
  const xblob = (id, label, extra = {}) => [
    "add-attr",
    { id, "forward-identity": [mk(), XNS, label], "value-type": "blob", cardinality: "one", "unique?": false, "index?": false, isUnsynced: true, ...extra },
  ];
  attrSteps.push(
    xblob(X.xid, "id", { "unique?": true, "index?": true }),
    xblob(X.xany, "any"),
    xblob(X.xnum, "num", { "index?": true, "checked-data-type": "number" }),
    xblob(X.xstr, "str", { "index?": true, "checked-data-type": "string" }),
  );
  const labelOf = Object.fromEntries([...Object.entries(A), ...Object.entries(X)].map(([l, id]) => [id, l]));
  const steps = [];
  const at = (label, k, body) => steps.push({ label, k, ...body });
  const write = (label, e, attr, v) =>
    at(label, "tx", { steps: [["add-triple", e, A.id, e], ["add-triple", e, A[attr], v]] });
  const awrite = (label, e, attrs) => at(label, "atx", { steps: [["update", NS, e, attrs]] });
  const q = (label, where, extra = {}) => at(label, "q", { q: { [NS]: { $: { where, ...extra } } } });
  const aq = (label, where, extra = {}) => at(label, "aq", { q: { [NS]: { $: { where, ...extra } } } });
  const tag = (v) => (v instanceof Raw ? `raw ${v.text}` : JSON.stringify(v)).slice(0, 60);

  at("schema", "tx", { steps: attrSteps });
  // live subscriptions opened before any value is written; their settled
  // state is compared at the end (and with a fresh query on each server)
  const SUBS = [
    { [NS]: {} },
    { [NS]: { $: { order: { num: "asc" }, limit: 25 } } },
    { [NS]: { $: { order: { str: "desc" }, limit: 25 } } },
    { [NS]: { $: { where: { date: { $gte: 0 } }, order: { date: "asc" }, limit: 25 } } },
  ];
  SUBS.forEach((sq, i) => at(`sub ${i}`, "sub-open", { q: sq }));

  // -- fixed prefix: writes ------------------------------------------------
  for (const v of NUMS) {
    if (!mine()) continue;
    write(`num ${tag(v)}`, mk(), "num", v);
    at(`any num ${tag(v)}`, "tx", {
      steps: ((e) => [["add-triple", e, A.id, e], ["add-triple", e, A.any, v], ["add-triple", e, A.str, `n:${tag(v)}`]])(mk()),
    });
    awrite(`admin num ${tag(v)}`, mk(), { num: v, any: { n: v, a: [v] } });
  }
  for (const v of STRS) {
    if (!mine()) continue;
    write(`str ${tag(v)}`, mk(), "str", v);
    at(`any str ${tag(v)}`, "tx", {
      steps: ((e) => [["add-triple", e, A.id, e], ["add-triple", e, A.any, { [clientValue(v)]: v }]])(mk()),
    });
    awrite(`admin str ${tag(v)}`, mk(), { str: v });
  }
  for (const v of NUL_STRS) {
    if (!mine()) continue;
    write(`nul str ${tag(v)}`, mk(), "str", v);
    write(`nul any ${tag(v)}`, mk(), "any", v);
    awrite(`admin nul str ${tag(v)}`, mk(), { str: v });
  }
  for (const v of DATES) {
    if (!mine()) continue;
    write(`date ${tag(v)}`, mk(), "date", v);
    awrite(`admin date ${tag(v)}`, mk(), { date: v });
  }
  for (const v of JSONS) {
    if (!mine()) continue;
    write(`json ${tag(v)}`, mk(), "any", v);
    awrite(`admin json ${tag(v)}`, mk(), { any: v });
  }
  for (const v of NUL_JSONS) {
    if (!mine()) continue;
    write(`nul json ${tag(v)}`, mk(), "any", v);
    awrite(`admin nul json ${tag(v)}`, mk(), { any: v });
  }
  for (const [attr, v] of [
    ["num", null], ["str", null], ["date", null], ["bool", null], ["any", null], ["bool", true], ["bool", false],
    ["any", true], ["any", false], ["num", true], ["str", 1], ["bool", "false"], ["date", false],
  ]) {
    if (!mine()) continue;
    write(`typed ${attr} ${tag(v)}`, mk(), attr, v);
    awrite(`admin typed ${attr} ${tag(v)}`, mk(), { [attr]: v });
  }
  // deep merges carrying edge numbers and nulls
  const merged = mk();
  write("merge base", merged, "any", { a: { b: 1 }, keep: raw("5.0") });
  for (const patch of [{ a: { b: 1e21 } }, { a: { c: null } }, { a: { d: raw("18446744073709551617") } }, { keep: null }, { z: { "": raw("-0") } }]) {
    at(`merge ${tag(patch)}`, "tx", { steps: [["deep-merge-triple", merged, A.any, patch]] });
  }
  const amerged = mk();
  awrite("admin merge base", amerged, { any: { a: { b: 1 } } });
  at("admin merge", "atx", { steps: [["merge", NS, amerged, { any: { a: { c: raw("5.0"), d: null } } }]] });

  // unique values and lookups by them
  const uStrs = ["é", "é", "😀", "", "ǅ", "a\\%b"];
  const uNums = [1e21, 0.1 + 0.2, raw("5.0"), raw("18446744073709551617"), 2 ** 53, raw("-0"), 1e-7];
  const uStrIds = uStrs.map(() => mk());
  uStrs.forEach((v, j) => write(`ustr ${tag(v)}`, uStrIds[j], "ustr", v));
  for (const v of uNums) write(`unum ${tag(v)}`, mk(), "unum", v);
  for (const v of ["é", "😀", "", "É", raw('"\\u00e9"')]) {
    at(`lookup ustr ${tag(v)}`, "tx", { steps: [["add-triple", [A.ustr, v], A.any, `via ${tag(v)}`]] });
  }
  for (const v of [raw("1000000000000000000000"), 1e21, raw("5"), raw("5.0"), raw("18446744073709551617"), raw("18446744073709551616"), 2 ** 53, raw("9007199254740992.0"), 0, raw("0.0000001")]) {
    at(`lookup unum ${tag(v)}`, "tx", { steps: [["add-triple", [A.unum, v], A.any, `via ${tag(v)}`]] });
  }
  at("admin lookup unum", "atx", { steps: [["update", NS, ["unum", raw("5")], { any: "admin via 5" }]] });
  at("admin lookup ustr", "atx", { steps: [["update", NS, { ustr: "é" }, { any: "admin via e+acute" }]] });
  // duplicates of a unique value (record-not-unique messages print it)
  for (const [attr, v] of [["ustr", "é"], ["ustr", "😀"], ["unum", 1e21], ["unum", 0.1 + 0.2], ["unum", raw("9007199254740992.0")], ["unum", raw("5")]]) {
    write(`dup ${attr} ${tag(v)}`, mk(), attr, v);
  }

  // inputs a JSON parser may refuse, each on its own fresh connection
  const hostile = (label, value, attr = "xany") => {
    const e = mk();
    at(label, "hostile", { e, steps: [["add-triple", e, X.xid, e], ["add-triple", e, X[attr], value]] });
  };
  const xwrite = (label, attrs) => {
    const e = mk();
    at(label, "atx", { e, steps: [["update", XNS, e, attrs]] });
  };
  hostile("hostile lone high surrogate", "\ud800", "xstr");
  hostile("hostile lone low surrogate", "a\udc00b");
  hostile("hostile lone surrogate key", { "\ud83d": 1 });
  hostile("hostile depth 124", deepArr(124));
  hostile("hostile depth 126", deepArr(126));
  hostile("hostile depth 200", raw(deepArrText(200)));
  hostile("hostile depth 1100", raw(deepArrText(1100)));
  hostile("hostile 1e400", raw("1e400"), "xnum");
  hostile("hostile -1e400", raw("-1e400"));
  at("hostile query lone surrogate", "hostile", { q: { [NS]: { $: { where: { str: "\ud800" } } } } });
  xwrite("admin lone surrogate", { str: "x\ud800" });
  xwrite("admin depth 200", { any: raw(deepArrText(200)) });
  xwrite("admin 1e400", { num: raw("1e400") });
  xwrite("admin -1e400", { any: raw("-1e400") });
  at("hostile read", "q", { q: { [XNS]: {} } });
  at("admin hostile read", "aq", { q: { [XNS]: {} } });

  // -- fixed prefix: reads ---------------------------------------------------
  for (const v of NUMS) {
    if (!mine()) continue;
    q(`where num = ${tag(v)}`, { num: v });
    q(`where num $gt ${tag(v)}`, { num: { $gt: v } });
    q(`where num $in ${tag(v)}`, { num: { $in: [v, 0] } });
    q(`where any = ${tag(v)}`, { any: v });
    aq(`admin where num $lte ${tag(v)}`, { num: { $lte: v } });
  }
  for (const v of [...STRS, ...NUL_STRS]) {
    if (!mine()) continue;
    q(`where str = ${tag(v)}`, { str: v });
    q(`where str $gte ${tag(v)}`, { str: { $gte: v } });
    aq(`admin where str $in ${tag(v)}`, { str: { $in: [v] } });
  }
  for (const p of LIKES) {
    if (!mine()) continue;
    q(`where str $like ${tag(p)}`, { str: { $like: p } });
    aq(`admin where str $like ${tag(p)}`, { str: { $like: p } });
  }
  for (const p of ILIKES) {
    if (!mine()) continue;
    q(`where str $ilike ${tag(p)}`, { str: { $ilike: p } });
    aq(`admin where str $ilike ${tag(p)}`, { str: { $ilike: p } });
  }
  for (const v of DATES) {
    if (!mine()) continue;
    q(`where date = ${tag(v)}`, { date: v });
    q(`where date $gte ${tag(v)}`, { date: { $gte: v } });
    aq(`admin where date $lt ${tag(v)}`, { date: { $lt: v } });
  }
  for (const [label, where] of [
    ["bool null", { bool: null }], ["num null", { num: null }], ["any null", { any: null }], ["any true", { any: true }],
    ["num $in null", { num: { $in: [null, 0] } }], ["any $isNull", { any: { $isNull: true } }],
    ["num $ne null", { num: { $ne: null } }], ["any object", { any: { b: 1, a: 2 } }], ["any array", { any: [null] }],
    ["date $in mixed", { date: { $in: [0, "1970-01-01T00:00:00Z", 1.5] } }],
    ["ustr = e+acute", { ustr: "é" }], ["unum = raw 5", { unum: raw("5") }],
    ["unum $in", { unum: { $in: [raw("18446744073709551617"), 1e21, raw("0.30000000000000004")] } }],
  ]) {
    if (!mine()) continue;
    q(`where ${label}`, where);
    aq(`admin where ${label}`, where);
  }
  // where values legacy's spec refuses, and date `$in` lists legacy's
  // timestamptz[] encoding can't bind: a few probes, run on every seed
  // (nightly seeds 32741 / 32747 / 32755 / 32756 / 32758 / 32759)
  for (const [label, where] of [
    ["bool $in object", { bool: { $in: [false, { é: 1, "é": 2 }] } }],
    ["str $in object array", { str: { $in: [{ é: 1 }, [[]]] } }],
    ["num $in object first", { num: { $in: [{ 2: 4, a: 2 }, raw("-9223372036854775809")] } }],
    ["num in nested array", { num: { in: [[1], null, "x", {}] } }],
    ["num $in number", { num: { $in: 5 } }],
    ["num $in object", { num: { $in: {} } }],
    ["num $isNull 1 $gt object", { num: { $isNull: 1, $gt: {} } }],
    ["num $ne null $in object", { num: { $ne: null, $in: [{}] } }],
    ["date $in year 10000", { date: { $in: ["9999-12-31T23:59:59.999Z", "10000-01-01T00:00:00Z"] } }],
    ["date $in lowercase and -271821", { date: { $in: ["2024-06-15t10:00:00z", "-271821-04-20T00:00:00.000Z"] } }],
    ["date $in past js range and epoch", { date: { $in: [8640000000000001, "epoch"] } }],
    ["date $in short offset and year 10000", { date: { $in: ["2024-06-15T10:00:00+05", "10000-01-01T00:00:00Z"] } }],
    ["date $in infinity", { date: { $in: [0, "infinity"] } }],
    ["date $in year 0 padded", { date: { $in: ['"0000-01-01T00:00:00Z"', 1] } }],
    // fresh seeds 128258-128588 (scheduled runs Dec 8-11): `{}` is legacy's
    // value `{nil nil}` (typed: a data-type error, untyped: an equality),
    // a raw object with duplicate keys is an unknown operator, a BigInteger
    // sorts before a bad date string in legacy's `$in` set (its error names
    // the number), and a four-digit negative year breaks legacy's
    // timestamptz[] literal (invalid-datetime-format)
    ["num empty object", { num: {} }],
    ["date empty object", { date: {} }],
    ["any empty object", { any: {} }],
    ["str raw duplicate keys", { str: raw('{"a":1,"a":2}') }],
    ["date $in bad string and big integer", { date: { $in: ["2024-06-15T10:00:00 PST", raw("100000000000000000000")] } }],
    ["date $in year -1", { date: { $in: ["-000001-01-01T00:00:00.000Z", "1970-01-01T00:00:00Z"] } }],
    // nightly seed 130199: a typed `$in` names the element legacy's hash
    // set iterates first, a BigInteger past the long range hashing as
    // BigInteger.hashCode (Long.MAX comes first here)
    ["bool $in big integer and long max", { bool: { $in: [raw("-9223372036854775809"), raw("9223372036854775807")] } }],
    // nightly seed 135073: numbers up to both ends of the long range are
    // instants on legacy. In a list they break its timestamptz[] literal;
    // alone, the end of the range is Postgres' datetime-field-overflow on
    // both servers. The double 2^63 is still inside (RT.longCast compares
    // it with Long.MAX as a double), the next double is a validation error
    ["date $in long max and zero", { date: { $in: [raw("9223372036854775807"), raw("0.0")] } }],
    ["date $in long min and zero", { date: { $in: [raw("-9223372036854775808"), 0] } }],
    ["date $in the last two longs", { date: { $in: [raw("9223372036854775806"), raw("9223372036854775807")] } }],
    ["date = long max", { date: raw("9223372036854775807") }],
    ["date = double 2^63", { date: raw("9223372036854775808.0") }],
    ["date = double past 2^63", { date: raw("9223372036854777856.0") }],
  ]) {
    q(`where ${label}`, where);
    aq(`admin where ${label}`, where);
  }
  // ordered page walks following each page's own end cursor (sent back as
  // a JS client holds it)
  for (const key of ["num", "str", "date", "bool", "unum", "ustr"]) {
    for (const dir of ["asc", "desc"]) at(`walk ${key} ${dir}`, "walk", { key, dir, size: 7 });
  }
  // a fractional date cursor: both servers truncate it toward zero, so the
  // rows tied with it (the `-0.5` ones, in the slice that writes them) are
  // not on the next page. skippedByTruncatedCursor counts on that.
  for (const [dir, v] of [["asc", -0.5], ["desc", 1.5]]) {
    at(`page after date cursor ${v} ${dir}`, "q", { q: { [NS]: { $: { order: { date: dir }, first: 3, after: ["00000000-0000-4000-8000-000000000000", A.date, v, 1] } } } });
  }
  for (const key of ["num", "str", "date"]) {
    for (const dir of ["asc", "desc"]) {
      at(`admin order ${key} ${dir}`, "aq", { q: { [NS]: { $: { order: { [key]: dir }, limit: 400 } } } });
    }
  }

  // -- seeded tail -------------------------------------------------------------
  const rand = prng((Math.imul(seed, 2654435761) ^ 0x5eedface) >>> 0);
  const pick = (arr) => arr[Math.floor(rand() * arr.length)];
  const pool = Array.from({ length: 6 }, () => mk());
  const anyValue = () => pick([pick(NUMS), pick(STRS), pick(DATES), pick(JSONS.slice(0, 15)), pick(BOOLS)]);
  const valueFor = (attr) =>
    rand() < 0.8 ? { num: () => pick(NUMS), str: () => pick(STRS), date: () => pick(DATES), bool: () => pick(BOOLS), any: anyValue }[attr]() : anyValue();
  for (let i = 0; i < seeded; i++) {
    const r = rand();
    const attr = pick(["num", "str", "date", "bool", "any"]);
    if (r < 0.35) {
      const v = valueFor(attr);
      const e = pick(pool);
      if (rand() < 0.5) write(`seeded ${i} ${attr} ${tag(v)}`, e, attr, v);
      else awrite(`seeded ${i} admin ${attr} ${tag(v)}`, e, { [attr]: v });
    } else if (r < 0.45) {
      const e = pick(pool);
      at(`seeded ${i} merge`, "tx", { steps: [["add-triple", e, A.id, e], ["deep-merge-triple", e, A.any, { [pick(["a", "b", ""])]: { n: pick(NUMS), s: pick(STRS) } }]] });
    } else if (r < 0.85) {
      const typed = attr === "any" ? "num" : attr;
      const op = pick(
        typed === "str"
          ? ["=", "$in", "$gt", "$lte", "$like", "$ilike", "$ne", "$not"]
          : typed === "bool"
            ? ["=", "$in", "$ne"]
            : ["=", "$in", "$gt", "$gte", "$lt", "$lte", "$ne", "$not"],
      );
      const v =
        op === "$like" ? pick(LIKES) : op === "$ilike" ? pick(ILIKES) : op === "$in" ? [valueFor(typed), valueFor(typed)] : valueFor(typed);
      const where = { [typed]: op === "=" ? v : { [op]: v } };
      (rand() < 0.5 ? q : aq)(`seeded ${i} where ${typed} ${op} ${tag(v)}`, where);
    } else {
      at(`seeded ${i} walk`, "walk", { key: pick(["num", "str", "date", "bool"]), dir: pick(["asc", "desc"]), size: 1 + Math.floor(rand() * 4) });
    }
  }

  // -- final reads -----------------------------------------------------------------
  // an admin write right before a socket read of the query sub 0 holds live:
  // the read must already show it (the read barrier, socketQuery; seed 4's
  // tail ended on such a write and legacy answered from its cached page)
  awrite("admin write before final read", uStrIds[0], { any: "ÉCOLE" });
  at("final read", "q", { q: { [NS]: {} } });
  at("final admin read", "aq", { q: { [NS]: {} } });
  SUBS.forEach((sq, i) => at(`sub ${i} settled`, "sub-final", { q: sq }));

  // -- overwrites that only change a number's token kind ----------------------
  // Postgres' jsonb `=` says 0.0 = 0 and 5.0 = 5, so a server that skips
  // "unchanged" writes by it keeps the old token (core fuzz seed 131581:
  // `num` written as -0.0, then -0). On their own namespace and after every
  // other probe (ids included), so the probes above keep their ids and
  // pages. The subscription opens between the two writes: what it settles on
  // is the overwrites' refresh. The last overwrite is not a zero: Clojure
  // hashes 0.0 and 0 alike, so legacy's own result hash can miss that one
  // until another value of the query moves.
  const SNS = `${NS}s`;
  const S = { sid: mk(), snum: mk(), sunum: mk(), sany: mk() };
  const sblob = (id, label, extra = {}) => [
    "add-attr",
    { id, "forward-identity": [mk(), SNS, label], "value-type": "blob", cardinality: "one", "unique?": false, "index?": false, isUnsynced: true, ...extra },
  ];
  // (into the schema step, which holds this array)
  attrSteps.push(
    sblob(S.sid, "id", { "unique?": true, "index?": true }),
    sblob(S.snum, "num", { "index?": true, "checked-data-type": "number" }),
    sblob(S.sunum, "unum", { "unique?": true, "index?": true, "checked-data-type": "number" }),
    sblob(S.sany, "any"),
  );
  for (const [l, id] of Object.entries(S)) labelOf[id] = l;
  const rewrites = [
    ["num", raw("-0.0"), raw("-0")],
    ["num", 0, raw("0.0")],
    ["num", 5, raw("5.0")],
    ["num", raw("1E2"), 100],
    ["num", raw("5.0"), raw("5.0")],
    ["unum", raw("7.0"), 7],
    ["any", { n: raw("5.0"), a: [1, raw("2.0")] }, { n: 5, a: [1, 2] }],
    ["num", raw("5.0"), 5],
  ].flatMap(([attr, from, to]) =>
    // a unique value can only be held once
    (attr === "unum" ? ["socket"] : ["admin", "socket"]).map((via) => ({ e: mk(), attr, from, to, via })),
  );
  const merged2 = mk();
  at("rewrite bases", "tx", {
    steps: [
      ...rewrites.flatMap(({ e, attr, from }) => [["add-triple", e, S.sid, e], ["add-triple", e, S[`s${attr}`], from]]),
      ["add-triple", merged2, S.sid, merged2],
      ["add-triple", merged2, S.sany, { a: { n: raw("6.0") } }],
    ],
  });
  at("rewrite sub", "sub-open", { q: { [SNS]: {} } });
  at("rewrite by merge", "tx", { steps: [["deep-merge-triple", merged2, S.sany, { a: { n: 6 } }]] });
  for (const { e, attr, from, to, via } of rewrites) {
    const label = `rewrite ${via} ${attr} ${tag(from)} -> ${tag(to)}`;
    if (via === "admin") at(label, "atx", { steps: [["update", SNS, e, { [attr]: to }]] });
    else at(label, "tx", { steps: [["add-triple", e, S.sid, e], ["add-triple", e, S[`s${attr}`], to]] });
  }
  at("rewrite read", "q", { q: { [SNS]: {} } });
  at("rewrite walk page", "q", { q: { [SNS]: { $: { order: { num: "desc" }, first: 5 } } } });
  at("rewrite admin read", "aq", { q: { [SNS]: {} } });
  at("rewrite sub settled", "sub-final", { q: { [SNS]: {} } });
  return { ns: NS, attrs: A, labelOf, steps };
}

// ---------------------------------------------------------------------------
// run

function rawOf(m) {
  const r = m?.[RAW];
  if (!r) throw new Error("frame has no raw text (connect with keepRaw)");
  const parsed = losslessParse(r.text);
  return r.idx < 0 ? parsed : parsed[r.idx];
}

const normId = (s) => (typeof s === "string" && !isFixedId(s) && /^[0-9a-f-]{36}$/i.test(s) ? "<uuid>" : s);

function projectSocketResult(result) {
  const triples = [];
  const walk = (nodes) => {
    for (const node of nodes ?? []) {
      for (const rows of node?.data?.["datalog-result"]?.["join-rows"] ?? []) {
        for (const [e, a, v] of rows) triples.push([normId(e), a, proj(v)]);
      }
      walk(node?.["child-nodes"]);
    }
  };
  walk(result);
  const deduped = [...new Map(triples.map((t) => [canon(t), t])).values()];
  deduped.sort((x, y) => (canon(x) < canon(y) ? -1 : 1));
  return { triples: deduped, pageInfo: projectPageInfo(result?.[0]?.data?.["page-info"]) };
}

function projectPageInfo(info) {
  if (!info) return null;
  const out = {};
  for (const [ns, pi] of Object.entries(info)) {
    const o = {};
    for (const [k, v] of Object.entries(pi ?? {})) {
      // a cursor is [e, a, v, t]; t is the server-local triple timestamp
      o[k] = Array.isArray(v) ? [normId(v[0]), v[1], proj(v[2])] : proj(v);
    }
    out[ns] = o;
  }
  return out;
}

const errorView = (m) => ({ error: { type: m.type ?? null, status: m.status ?? null, message: m.message ?? null } });

function projectAdminBody(body, ordered) {
  if (body === null || typeof body !== "object" || Array.isArray(body)) return proj(body);
  const out = {};
  for (const ns of Object.keys(body).sort()) {
    const rows = Array.isArray(body[ns]) ? body[ns] : [body[ns]];
    const ents = rows.map((ent) => {
      if (ent === null || typeof ent !== "object") return proj(ent);
      const o = {};
      for (const k of Object.keys(ent).sort()) o[k] = k === "id" ? normId(ent[k]) : proj(ent[k]);
      return o;
    });
    if (!ordered) ents.sort((x, y) => (canon(x) < canon(y) ? -1 : 1));
    out[ns] = ents;
  }
  return out;
}

async function adminRaw(server, adminToken, route, bodyText) {
  let res;
  try {
    res = await adminFetch(server, adminToken, route, bodyText);
  } catch (err) {
    // the server dropped the connection (a crashed handler)
    return { status: null, raw: `fetch failed: ${err.cause?.message ?? err.message}` };
  }
  const text = await res.text();
  let body;
  try {
    body = losslessParse(text);
  } catch {
    return { status: res.status, raw: text.slice(0, 200) };
  }
  return { status: res.status, body };
}

function adminFetch(server, adminToken, route, bodyText) {
  return fetch(`${server.url}${route}?app_id=${server.appId}`, {
    method: "POST",
    headers: {
      "content-type": "application/json",
      "app-id": server.appId,
      authorization: `Bearer ${adminToken}`,
      "Instant-Admin-Version": "v0.22.0",
      "Instant-Core-Version": "v0.22.0",
    },
    body: bodyText,
  });
}

const adminView = (r, ordered) => {
  if (r.body === undefined) return { status: r.status, raw: r.raw };
  if (r.status !== 200) {
    // legacy's tracing span link, as every other layer drops it
    const hint = r.body?.hint && typeof r.body.hint === "object" && !Array.isArray(r.body.hint) ? { ...r.body.hint } : (r.body?.hint ?? null);
    if (hint && typeof hint === "object") delete hint["debug-uri"];
    return {
      status: r.status,
      error: { type: r.body?.type ?? null, message: r.body?.message ?? null, hint: proj(hint) },
    };
  }
  return { status: 200, body: ordered === undefined ? proj(r.body?.["tx-id"] === undefined ? r.body : { ...r.body, "tx-id": "<tx>" }) : projectAdminBody(r.body, ordered) };
};

async function openSession(server, name) {
  const conn = connect(server.url, server.appId, name, undefined, { keepRaw: true });
  await conn.open;
  conn.send({ "client-event-id": uuid(), op: "init", "app-id": server.appId, versions: { "@instantdb/core": "v0.21.0" } });
  await conn.waitFor((m) => m.op === "init-ok");
  conn.legacy = server.legacy === true;
  return conn;
}

const sendRaw = (conn, text) => conn.ws.send(text);
const txFrame = (ceid, steps) => `{"client-event-id":${JSON.stringify(ceid)},"op":"transact","tx-steps":${rawStringify(steps)}}`;
const qFrame = (ceid, op, q) => `{"client-event-id":${JSON.stringify(ceid)},"op":${JSON.stringify(op)},"q":${rawStringify(q)}}`;

async function socketTx(conn, steps, timeout = 8000) {
  conn.takeNewFrames();
  const ceid = uuid();
  sendRaw(conn, txFrame(ceid, steps));
  try {
    const m = await conn.waitFor((f) => ["transact-ok", "error"].includes(f.op) && f["client-event-id"] === ceid, timeout);
    if (m.op === "transact-ok") conn.barrier?.wrote(m["tx-id"]);
    return m.op === "transact-ok" ? { tx: "ok" } : errorView(m);
  } catch {
    return { noReply: true };
  }
}

// Read barrier: every socket read must see the writes the battery saw
// committed before it. Legacy's /admin/transact answers as soon as Postgres
// commits (admin/routes.clj transact-post), before its invalidator has
// evicted the shared datalog cache, so an add-query asked right after it can
// return the cached pre-write result of a query another session subscribes to
// (seed 4: the seeded tail's last admin update, then the final read of sub 0's
// query). Its add-query-ok carries the invalidator watermark it read before
// running the query, and the eviction and the watermark move in one store
// transaction (store.clj mark-datalog-queries-stale!), so a read whose
// `processed-tx-id` is at or past the newest tx-id the battery got back is
// no longer served from before it. A read behind it is asked again (bounded:
// past the deadline the last answer is compared as it is: legacy never
// advances the watermark for a tx storing a date string its parser refuses,
// e.g. "2024-06-15T10:00:00 PST", whose WAL record its invalidator drops,
// docs/PARITY.md; seed 42). This server's watermark is max(tx-id) at query
// time, so it never waits.
const BARRIER_DEADLINE_MS = 10000;
// Once a read waited the whole deadline and the watermark never left value W,
// the tx it stalls on is a dropped one. Later reads that still see W and wait
// for the same tx give it this much longer, not the whole deadline again: a
// walk after such a tx asks up to 25 pages, and waiting 10s on every one took
// ~250s of seed 130234 (run 50473670709). A watermark that moves at all, or a
// newer tx, gets the full deadline again.
const BARRIER_STALLED_MS = 500;
function readBarrier() {
  return {
    minTx: 0,
    // when the last write was answered (settleSubs)
    wroteAt: 0,
    reasked: 0,
    // queries legacy still held after their remove-query-ok (socketQuery)
    reregistered: 0,
    // the probe running now, and the probes whose read was still behind at
    // the deadline (compared as they are)
    label: null,
    expired: [],
    // { at, minTx } of the last read that ran into its deadline
    stalled: null,
    wrote(txId) {
      this.wroteAt = Date.now();
      const n = txId instanceof LNum ? Number(txId.src) : Number(txId);
      if (Number.isFinite(n) && n > this.minTx) this.minTx = n;
    },
  };
}

// Legacy's refresh re-registers a query that was removed while it recomputed
// it (query.clj instaql-query-reactive! -> store.clj bump-instaql-version!
// creates the query when it is missing), and a later add-query of it answers
// add-query-exists. The barrier's own add / remove / add right after an admin
// write walks into that refresh (core fuzz seed 2, run 49764685297). It is the
// race fuzz-perms, fuzz-schema and fuzz-storage handle: remove the stray query
// and ask again (bounded). Only on legacy, and only for a query this
// connection does not hold: an add-query-exists from this server, or for a
// subscription the battery keeps, is still reported.
const STRAY_QUERY_ATTEMPTS = 3;

export async function socketQuery(conn, q, { keep = false, timeout = 8000 } = {}) {
  const key = canon(clientValue(q));
  const minTx = conn.barrier?.minTx ?? 0;
  const asked = Date.now();
  const held = (conn.held ??= new Set());
  let strays = 0;
  const remove = async () => {
    conn.takeNewFrames();
    sendRaw(conn, qFrame(uuid(), "remove-query", q));
    await conn.waitFor((f) => f.op === "remove-query-ok" && canon(f.q) === key).catch(() => {});
  };
  for (;;) {
    conn.takeNewFrames();
    const ceid = uuid();
    sendRaw(conn, qFrame(ceid, "add-query", q));
    let m;
    try {
      m = await conn.waitFor(
        (f) => ((f.op === "add-query-ok" || f.op === "add-query-exists") && canon(f.q) === key) || (f.op === "error" && f["client-event-id"] === ceid),
        timeout,
      );
    } catch {
      return { noReply: true };
    }
    if (m.op === "error") return errorView(m);
    if (m.op === "add-query-exists" && conn.legacy && !held.has(key) && strays < STRAY_QUERY_ATTEMPTS) {
      strays++;
      if (conn.barrier) conn.barrier.reregistered++;
      await remove();
      await new Promise((res) => setTimeout(res, 50));
      continue;
    }
    if (m.op !== "add-query-ok") return { unexpected: m.op };
    const lagging = minTx > 0 && !(m["processed-tx-id"] >= minTx);
    const at = m["processed-tx-id"];
    const stalled = lagging && conn.barrier.stalled?.at === at && conn.barrier.stalled.minTx === minTx;
    const maxMs = stalled ? BARRIER_STALLED_MS : BARRIER_DEADLINE_MS;
    const behind = lagging && Date.now() - asked < maxMs;
    if (lagging && !behind) {
      conn.barrier.stalled = { at, minTx };
      conn.barrier.expired.push(`${conn.barrier.label} (processed-tx-id ${at} < ${minTx}) still behind after ${maxMs}ms`);
    }
    if (!keep || behind) await remove();
    else held.add(key);
    if (behind) {
      conn.barrier.reasked++;
      await new Promise((res) => setTimeout(res, 50));
      continue;
    }
    return { result: projectSocketResult(rawOf(m).result) };
  }
}

// Wait until the held subscriptions reflect every write the battery saw
// committed. The writes run on another session (or over HTTP), so a silent
// subscription socket alone says nothing: with no write for a while it has
// been quiet long before the last one commits, and its refresh is still on
// the way (core fuzz seed 137220, scheduled run 52034379717: the last two
// writes came 880ms after the socket's last frame, so the 700ms quiet window
// had passed already and the subscriptions were read 40ms before the refresh
// was sent). The window therefore counts from the last write or the last
// frame, whichever is later.
//
// A refresh-ok at or past the last write's tx says the write was handled, and
// the short window then covers a refresh still under way. It need not come: a
// refresh for the write before can start after the last one committed and
// carry its data already, so the last tx's own refresh changes nothing and
// neither server sends a frame for it. Without it the window is the longer
// one. A refresh that was lost, or is later than that, leaves the session
// behind its server's own fresh read, which fails the battery.
export async function settleSubs(conn, { quietMs = 700, unseenMs = 3000, maxMs = 15000 } = {}) {
  const { minTx, wroteAt } = conn.barrier;
  const start = Date.now();
  while (Date.now() - start <= maxMs) {
    const quiet = Math.min(conn.quietSince(), Date.now() - wroteAt);
    const seen = conn.frames.some((f) => f.op === "refresh-ok" && f["processed-tx-id"] >= minTx);
    if (quiet >= (seen ? quietMs : unseenMs)) return;
    await new Promise((r) => setTimeout(r, Math.min(50, quietMs)));
  }
}

// The last result a live subscription received: its add-query-ok or the
// latest refresh-ok computation for the same query.
function settledResult(conn, q) {
  const key = canon(clientValue(q));
  for (let i = conn.frames.length - 1; i >= 0; i--) {
    const f = conn.frames[i];
    if (f.op === "refresh-ok") {
      const ix = (f.computations ?? []).findIndex((c) => canon(c["instaql-query"]) === key);
      if (ix >= 0) return projectSocketResult(rawOf(f).computations[ix]["instaql-result"]);
    } else if (f.op === "add-query-ok" && canon(f.q) === key) {
      return projectSocketResult(rawOf(f).result);
    }
  }
  return null;
}

// a walk stops after this many pages
const WALK_MAX_PAGES = 25;
async function walk(conn, ns, { key, dir, size }) {
  const pages = [];
  let cursor = null;
  for (let p = 0; p < WALK_MAX_PAGES; p++) {
    const $ = { order: { [key]: dir }, first: size };
    if (cursor) $.after = cursor;
    const r = await socketQuery(conn, { [ns]: { $ } });
    if (!r.result) {
      pages.push(r);
      break;
    }
    const info = r.result.pageInfo?.[ns] ?? null;
    // string orders: legacy's has-next / has-previous flags are the
    // documented string-order exception (lib.mjs stringOrderFlagBranches),
    // so walks follow cursors, not flags, and leave the flags out
    if (info) {
      delete info["has-next-page?"];
      delete info["has-previous-page?"];
    }
    pages.push(r);
    const ents = new Set(r.result.triples.map(([e]) => e));
    if (ents.size < size) break;
    // the cursor as a JS client holds it, sent back as JSON.stringify would
    const rawEnd = conn.lastQueryFrame?.result?.[0]?.data?.["page-info"]?.[ns]?.["end-cursor"];
    if (!rawEnd) break;
    cursor = rawEnd;
  }
  return { pages };
}

export async function runValueEdges(serverName, target, adminToken, plan) {
  const started = Date.now();
  const server = { ...target, legacy: serverName === "legacy" };
  const conn = await openSession(server, `${serverName}-vedge`);
  // live subscriptions get their own session: the main one asks the same
  // queries again (add-query-exists there would not return a result)
  const subConn = await openSession(server, `${serverName}-vedge-subs`);
  const barrier = readBarrier();
  conn.barrier = barrier;
  subConn.barrier = barrier;
  // keep the parsed add-query-ok of the last query for walks
  const origWait = conn.waitFor;
  conn.waitFor = async (...args) => {
    const m = await origWait(...args);
    if (m?.op === "add-query-ok") conn.lastQueryFrame = m;
    return m;
  };
  const out = [];
  const hostile = [];
  for (const [i, st] of plan.steps.entries()) {
    barrier.label = `probe ${i} (${st.label})`;
    if (st.k === "tx") out[i] = await socketTx(conn, st.steps);
    else if (st.k === "atx") {
      const r = await adminRaw(server, adminToken, "/admin/transact", `{"steps":${rawStringify(st.steps)}}`);
      if (r.status === 200) barrier.wrote(r.body?.["tx-id"]);
      out[i] = adminView(r);
    }
    else if (st.k === "q") out[i] = await socketQuery(conn, st.q);
    else if (st.k === "aq") {
      const ordered = JSON.stringify(st.q).includes('"order"');
      out[i] = adminView(await adminRaw(server, adminToken, "/admin/query", `{"query":${rawStringify(st.q)},"inference?":false}`), ordered);
    } else if (st.k === "walk") out[i] = await walk(conn, plan.ns, st);
    else if (st.k === "sub-open") out[i] = await socketQuery(subConn, st.q, { keep: true });
    else if (st.k === "hostile") hostile.push(i);
    else if (st.k === "sub-final") {
      await settleSubs(subConn);
      const settled = settledResult(subConn, st.q);
      out[i] = { settled };
    }
    // fire the hostile inputs together once the writes before them ran
    if (st.k === "hostile" && plan.steps[i + 1]?.k !== "hostile") {
      const batch = hostile.splice(0);
      await Promise.all(
        batch.map(async (j) => {
          const h = plan.steps[j];
          let c;
          try {
            c = await openSession(server, `${serverName}-hostile-${j}`);
            c.barrier = barrier;
          } catch (err) {
            out[j] = { connectFailed: String(err.message ?? err) };
            return;
          }
          let closed = false;
          c.ws.addEventListener("close", () => (closed = true));
          const r = h.q ? await socketQuery(c, h.q, { timeout: 4000 }) : await socketTx(c, h.steps, 4000);
          out[j] = r.noReply && closed ? { closed: true } : r;
          c.close();
        }),
      );
    }
  }
  // self-consistency: each settled subscription equals a fresh query of it
  for (const [i, st] of plan.steps.entries()) {
    if (st.k !== "sub-final") continue;
    barrier.label = `probe ${i} (${st.label}, fresh / uncached read)`;
    const fresh = await socketQuery(conn, st.q);
    out[i].freshMatches = canon(fresh.result ?? fresh) === canon(out[i].settled);
    Object.defineProperty(out[i], "fresh", { value: fresh.result ?? fresh, enumerable: false });
    // the same page one row longer: a query no session asked before, so it
    // can't come from a server's query cache (the stale-page-cache rule)
    const limit = pageLimit(st, plan);
    if (limit !== undefined) {
      const cold = await socketQuery(conn, { [plan.ns]: { $: { ...st.q[plan.ns].$, limit: limit + 1 } } });
      Object.defineProperty(out[i], "cold", { value: cold.result ?? cold, enumerable: false });
    }
  }
  conn.close();
  subConn.close();
  console.log(`[${serverName}] value-edge battery: ${plan.steps.length} probes in ${Date.now() - started}ms`);
  for (const e of barrier.expired) console.log(`[${serverName}] value-edge read barrier: ${e}, compared as is`);
  if (barrier.reasked) console.log(`[${serverName}] value-edge read barrier: ${barrier.reasked} read(s) asked again behind the tx watermark (informational)`);
  if (barrier.reregistered) console.log(`[${serverName}] value-edge reads: ${barrier.reregistered} removed quer(ies) legacy's refresh had registered again, removed and asked again (informational)`);
  return out;
}

// ---------------------------------------------------------------------------
// compare

// Named, narrowly scoped exceptions (documented in docs/PARITY.md): each
// matches probe labels and must allow exactly the pinned legacy / rust
// outcomes; a fixed-probe exception that allows nothing fails the seed.
// a projected object's member (proj keeps objects as ["#obj", [k, v]...])
const member = (p, key) => (Array.isArray(p) && p[0] === "#obj" ? p.slice(1).find(([k]) => k === key)?.[1] : undefined);
const sameExcept = (a, b, drop) => canon(drop(structuredClone(a))) === canon(drop(structuredClone(b)));
// rows of a result per entity: socket triples grouped by entity id, admin
// entities keyed by id
function entityRows(out, ns) {
  const m = new Map();
  if (out?.result?.triples) {
    for (const t of out.result.triples) m.set(t[0], [...(m.get(t[0]) ?? []), t]);
  } else if (out?.body?.[ns]) {
    for (const ent of out.body[ns]) m.set(ent.id, ent);
  } else return null;
  return m;
}
// whether two reads differ only in entities `ok(legacyRows, rustRows)` allows
function onlyEntitiesDiffer(l, r, ns, ok) {
  const lm = entityRows(l, ns);
  const rm = entityRows(r, ns);
  if (!lm || !rm) return false;
  let differ = 0;
  for (const id of new Set([...lm.keys(), ...rm.keys()])) {
    if (canon(lm.get(id) ?? null) === canon(rm.get(id) ?? null)) continue;
    if (!ok(lm.get(id) ?? null, rm.get(id) ?? null)) return false;
    differ++;
  }
  return differ > 0;
}
// the stored value of an entity's attr `label` (socket rows, whose attrs are
// ids, or an admin entity)
const rowValue = (rows, label, plan) =>
  Array.isArray(rows) ? rows.find((t) => plan.labelOf[t[1]] === label)?.[2] : rows?.[label.replace(/^x/, "")];
const depth = (p) => (Array.isArray(p) && p[0] !== "#obj" ? 1 + Math.max(0, ...p.map(depth)) : 0);
const errIs = (o, type, message) => o?.error?.type === type && (message === undefined || (message instanceof RegExp ? message.test(o.error.message) : o.error.message === message));
const NESTING = "The message is nested too deeply to read (JSON nesting is limited to 128 levels).";
const GREGORIAN_START_MS = -12219292800000; // 1582-10-15T00:00:00Z
// epoch ms of a stored / queried date value as JS reads it (null: unknown)
function dateMs(v) {
  if (v && typeof v === "object" && "#num" in v) {
    // its source text, or (once copied, without the non-enumerable src) its
    // token: "d:1.5" for a double, "-621355968e5" for an integer
    const tok = String(v["#num"]);
    return Number(v.src ?? (tok.startsWith("d:") ? tok.slice(2) : tok));
  }
  if (typeof v === "number") return v;
  if (v instanceof Raw) return Number(v.text);
  if (typeof v === "string") {
    const t = Date.parse(v);
    return Number.isNaN(t) ? null : t;
  }
  return null;
}
const preGregorian = (v) => {
  const t = dateMs(v);
  return t !== null && t < GREGORIAN_START_MS;
};
// the date bound of a `where date ...` probe
function dateBound(st) {
  const w = st.q?.[VALUE_NS]?.$?.where?.date;
  if (w === undefined) return undefined;
  if (w !== null && typeof w === "object" && !(w instanceof Raw)) return Object.values(w)[0];
  return w;
}

// stored date strings Postgres reads but legacy's java.time chain refuses
// (crates/instant-core/src/legacy_dates.rs tests pin the same split)
const LEGACY_UNREADABLE_DATES = new Set([
  "2024-06-15T10:00:00.1234567891Z", "2024-06-15T10:00:00,5Z", "2016-12-31T23:59:60Z", "2024-06-15T10:00:00+19:00",
  "1718445600000", "1718445600", "2024-W24-6", "2024-167", "20240615T100000Z", "Jun 15 2024", "2024-6-5T1:2:3Z",
  "2024-06-15T10Z", "2024-06-15T10:00:00 PST",
]);
// a page's entities, each with its triples (socket result), keyed by id
function pageEntities(res) {
  const rows = new Map();
  for (const t of res?.triples ?? []) rows.set(t[0], [...(rows.get(t[0]) ?? []), canon(t)]);
  for (const [e, ts] of rows) rows.set(e, canon(ts.sort()));
  return rows;
}
// whether `page` (limit n) is the first n rows of `longer` (limit n + 1):
// each of its entities is there with the same triples, and the one row
// `longer` may add is its last (its end-cursor's entity); triples arrive in
// join order, so the row order itself comes from the cursor. A page holding
// fewer than its `limit` rows had no next row, so `longer` may add none
// (core fuzz seeds 128362 / 128522 / 128530: legacy's live and fresh page 25
// held 8 of the 9 rows its uncached page 26 returned, the 9th stored by a tx
// whose date string legacy's invalidator could not parse)
function prefixOf(page, longer, ns, limit) {
  const a = pageEntities(page);
  const b = pageEntities(longer);
  if (![...a].every(([e, ts]) => b.get(e) === ts)) return false;
  const extra = [...b.keys()].filter((e) => !a.has(e));
  if (extra.length === 0) return true;
  if (limit !== undefined && a.size < limit) return false;
  return extra.length === 1 && longer?.pageInfo?.[ns]?.["end-cursor"]?.[0] === extra[0];
}
// Legacy sends a live query's refresh only when `(hash result)` moved
// (query.clj, store.clj add-instaql-query!), and Clojure 1.12 hashes nil, 0,
// 0.0, -0.0 and "" all to 0 (Murmur3 leaves a zero as it is): a session keeps
// `null` where the write stored a zero or an empty string. Of the pools' other
// strings only "\u0000" hashes to 0, which Postgres can't store; booleans
// don't. Whether that is all that separates `session` from `fresh` (the same
// query read again), and it happened at least once.
const hashesLikeNull = (v) => v === "" || (v !== null && typeof v === "object" && "#num" in v && /^(d:)?-?0$/.test(String(v["#num"])));
function onlyUnsentNullHashes(session, fresh) {
  if (!session?.triples || !fresh?.triples || session.triples.length !== fresh.triples.length) return false;
  if (canon(session.pageInfo) !== canon(fresh.pageInfo)) return false;
  const inFresh = new Set(fresh.triples.map(canon));
  const inSession = new Set(session.triples.map(canon));
  const kept = session.triples.filter((t) => !inFresh.has(canon(t)));
  const read = fresh.triples.filter((t) => !inSession.has(canon(t)));
  return (
    kept.length > 0 &&
    kept.length === read.length &&
    kept.every(([e, a, v]) => v === null && read.filter((t) => t[0] === e && t[1] === a && hashesLikeNull(t[2])).length === 1)
  );
}
// Whether `page` is `truth` as it was before writes of date strings legacy's
// parser refuses (its invalidator drops that tx's WAL record, so a cached page
// never learns of it), at least one, and nothing else: such a write's entity
// is missing from the page, or is on it with only its `date` differing. With
// no entity missing the page-info must agree too.
function staleOnlyByUnreadableDates(page, truth, dateAttr) {
  const a = pageEntities(page);
  const b = pageEntities(truth);
  if (![...a.keys()].every((e) => b.has(e))) return false;
  const stale = [...b.keys()].filter((e) => a.get(e) !== b.get(e));
  const missing = stale.filter((e) => !a.has(e));
  const date = new Map((truth?.triples ?? []).filter((t) => t[1] === dateAttr).map((t) => [t[0], t[2]]));
  const rest = (res, e) => canon(res.triples.filter((t) => t[0] === e && t[1] !== dateAttr).map(canon).sort());
  const dates = (res, e) => res.triples.filter((t) => t[0] === e && t[1] === dateAttr).length;
  return (
    stale.length > 0 &&
    stale.every((e) => LEGACY_UNREADABLE_DATES.has(date.get(e))) &&
    stale.every((e) => !a.has(e) || (dates(page, e) === 1 && rest(page, e) === rest(truth, e))) &&
    (missing.length > 0 || canon(page.pageInfo) === canon(truth.pageInfo))
  );
}
const YIKES = "Yikes, something broke on our end! Sorry about that.";
const WHERE_OPS = new Set(["in", "$in", "$not", "$ne", "$isNull", "$gt", "$gte", "$lt", "$lte", "$like", "$ilike", "$entityIdStartsWith"]);
// a where probe whose args map holds a key that is no operator; a raw JSON
// object (duplicate keys, odd whitespace: core fuzz seeds 128180 / 128200 /
// 128368 / 128532 / 128559 / 128588) is read the way both servers' parsers
// read it, the last duplicate winning
function hasUnknownOperator(st) {
  const where = st.q?.[VALUE_NS]?.$?.where;
  if (!where || typeof where !== "object") return false;
  return Object.values(where).some((v) => {
    if (v instanceof Raw) {
      try {
        v = JSON.parse(v.text);
      } catch {
        return false;
      }
    }
    return v !== null && typeof v === "object" && !Array.isArray(v) && Object.keys(v).some((k) => !WHERE_OPS.has(k));
  });
}
// the where args map of a probe's `date` leaf (undefined: none)
function dateArgs(st) {
  const w = st.q?.[VALUE_NS]?.$?.where?.date;
  return w !== null && typeof w === "object" && !Array.isArray(w) && !(w instanceof Raw) ? w : undefined;
}
// days since the epoch of a proleptic Gregorian date (H. Hinnant)
function daysFromCivil(y, m, d) {
  const yy = m <= 2 ? y - 1 : y;
  const era = Math.floor(yy / 400);
  const yoe = yy - era * 400;
  const doy = Math.floor((153 * (m > 2 ? m - 3 : m + 9) + 2) / 5) + d - 1;
  return era * 146097 + yoe * 365 + Math.floor(yoe / 4) - Math.floor(yoe / 100) + doy - 719468;
}
// the proleptic Gregorian year of an epoch ms (any magnitude)
function civilYear(ms) {
  const z = Math.floor(ms / 86400000) + 719468;
  const era = Math.floor(z / 146097);
  const doe = z - era * 146097;
  const yoe = Math.floor((doe - Math.floor(doe / 1460) + Math.floor(doe / 36524) - Math.floor(doe / 146096)) / 365);
  const doy = doe - (365 * yoe + Math.floor(yoe / 4) - Math.floor(yoe / 100));
  const mp = Math.floor((5 * doy + 2) / 153);
  return yoe + era * 400 + (mp >= 10 ? 1 : 0);
}
// Postgres' timestamptz range (4714-11-24 BC to 294276-12-31 AD), epoch ms
const PG_MIN_MS = -210866803200000;
const PG_MAX_MS = 9224318016000000;
// legacy's special date words (triple.clj special-str->instant): "infinity"
// is pgjdbc's DATE_POSITIVE_INFINITY millis, the relative words the clock
const SPECIAL_MS = { epoch: 0n, infinity: 9223372036825200000n, "-infinity": -9223372036832400000n };
const LONG_MIN = -(2n ** 63n);
const LONG_MAX = 2n ** 63n - 1n;
// the epoch ms (a BigInt) legacy reads from a JSON number token: Clojure's
// RT.longCast for Instant/ofEpochMilli. An integer token is exact and must
// be a long; any other token is a double, truncated toward zero, from -2^63
// up to and including 2^63 (Java's `(long) x` saturates that one to
// Long.MAX). null when the cast throws
function legacyLongMs(text) {
  if (/^-?\d+$/.test(text)) {
    const n = BigInt(text);
    return n >= LONG_MIN && n <= LONG_MAX ? n : null;
  }
  const d = Number(text);
  if (!(Math.abs(d) <= 2 ** 63)) return null;
  const n = BigInt(Math.trunc(d));
  return n > LONG_MAX ? LONG_MAX : n;
}
// one key per instant, whichever form named it
const instantKey = (ms) => String(Number.isInteger(ms) ? BigInt(ms) : ms);
// milliseconds into the UTC day of an ISO time of day with its offset
// (`10:00`, `10:00:00.5`, `24:00:00`, zone `Z` / `+05` / `+0530` /
// `+05:30` / `+05:30:15`; none: UTC, as legacy's LocalDateTime); null for
// any other form
function isoTimeOfDayMs(time) {
  const m = /^(\d\d):(\d\d)(?::(\d\d)(?:[.,](\d{1,9}))?)?(Z|[+-]\d\d(?::?\d\d){0,2})?$/.exec(time);
  if (!m) return null;
  const [, hh, mi, ss = "0", frac = "", zone = "Z"] = m;
  let off = 0;
  if (zone !== "Z") {
    const [oh, om = "0", os = "0"] = zone.slice(1).replace(/:/g, "").match(/\d\d/g);
    off = (zone[0] === "-" ? -1 : 1) * (Number(oh) * 3600 + Number(om) * 60 + Number(os)) * 1000;
  }
  return ((Number(hh) * 60 + Number(mi)) * 60 + Number(ss)) * 1000 + Math.floor(Number(`0.${frac || "0"}`) * 1000) - off;
}
// the instant legacy's parse-date-value gives a date where value, as epoch
// ms (approximate past 2^53) and a key telling distinct instants apart, or
// null when legacy can't read it or its long cast throws; `special` marks a
// special word, which this server hands to Postgres as is. Strings: the
// ISO forms with any year width, `T` / `Z` in any case, a JSON-quoted or
// padded string (instaql legacy_dates.rs has the full chain; the other
// forms only name years 1-9999 here, so Date.parse is enough for them). An
// ISO date whose time of day isn't read here keeps its day for the year
// and its text as its key
function legacyDateInstant(v) {
  if (v instanceof Raw || typeof v === "number") {
    const n = legacyLongMs(rawStringify(v));
    return n === null ? null : { ms: Number(n), key: instantKey(n), special: false };
  }
  if (typeof v !== "string") return null;
  if (v in SPECIAL_MS) return { ms: Number(SPECIAL_MS[v]), key: instantKey(SPECIAL_MS[v]), special: true };
  if (["now", "today", "tomorrow", "yesterday"].includes(v)) return { ms: Date.now(), key: v, special: true };
  let t = v.trim();
  if (/^".*"$/.test(t)) {
    try {
      t = JSON.parse(t).trim();
    } catch {
      return null;
    }
  }
  t = t.toUpperCase();
  const iso = /^([+-]?\d{4,})-(\d\d)-(\d\d)(?:T(.*))?$/.exec(t);
  if (iso) {
    const [, y, m, d, time] = iso;
    const day = daysFromCivil(Number(y), Number(m), Number(d)) * 86400000;
    const tod = time === undefined ? 0 : isoTimeOfDayMs(time);
    return tod === null ? { ms: day, key: `text ${t}`, special: false } : { ms: day + tod, key: instantKey(day + tod), special: false };
  }
  const ms = Date.parse(t);
  return Number.isNaN(ms) ? null : { ms, key: instantKey(ms), special: false };
}
// a date `$in` list legacy renders as an ISO-8601 timestamptz[] literal
// Postgres can't read: two or more distinct instants, one outside years
// 1-9999 (`0000-...`, `+275760-...`, `+10000-...`, `-271821-...`, the ends of
// the long range `+292278994-...` / `-292275055-...`, and "infinity" as
// pgjdbc's millis). Returns the list's instants, or null.
function legacyUnreadableDateList(st) {
  const list = dateArgs(st)?.$in;
  if (!Array.isArray(list)) return null;
  const instants = list.map(legacyDateInstant).filter((x) => x !== null);
  if (new Set(instants.map((x) => x.key)).size < 2) return null;
  return instants.some((x) => {
    const y = civilYear(x.ms);
    return !(y >= 1 && y <= 9999);
  })
    ? instants
    : null;
}
// a where-spec problem's `in` from its first operator key on: legacy's
// starts inside its internal coerced form, this server's at the query's
// where path; the tail into the where value is the same
const opTail = (at) => {
  if (!Array.isArray(at)) return null;
  const i = at.findIndex((x) => typeof x === "string" && WHERE_OPS.has(x));
  return i < 0 ? [] : at.slice(i);
};
// the number of a float token's lossless projection ({"#num": "d:1.5",
// "#int": false}), null for anything else
const floatToken = (v) => {
  const num = v !== null && typeof v === "object" && v["#int"] === false ? v["#num"] : undefined;
  const n = typeof num === "string" && num.startsWith("d:") ? Number(num.slice(2)) : NaN;
  return Number.isFinite(n) ? n : null;
};
// entity ids of a walk's pages, in walk order
const walkEntities = (w) => (w?.pages ?? []).flatMap((p) => [...pageEntities(p?.result).keys()]);

// Named, narrowly scoped exceptions (documented in docs/PARITY.md): each
// matches probe labels and must allow exactly the pinned legacy / rust
// outcomes; a fixed-probe exception that allows nothing fails the seed.
export const VALUE_EXCEPTIONS = [
  {
    // legacy's sort-entries breaks a tie by id only when `(= a b)`, which
    // is false for a Long and a Double of one value (0 / 0.0) while
    // `compare` says 0: such a pair keeps the iteration order of the hash map
    // the entries were collected in, and the comparator stops being
    // transitive, so TimSort can also move the int / int and float / float
    // ties of that run. This server breaks every tie by id. Allowed only
    // when each run of equal values holds the same entities, and only a run
    // mixing integer and float tokens may differ in order.
    name: "admin-order-int-float-tie",
    fixed: false,
    matches: (st) => /^admin order num (asc|desc)$/.test(st.label),
    allows: (l, r, _st, plan) => {
      const la = l?.body?.[plan.ns];
      const ra = r?.body?.[plan.ns];
      if (l?.status !== 200 || r?.status !== 200 || !Array.isArray(la) || !Array.isArray(ra) || la.length !== ra.length) return false;
      const val = (ent) => (ent.num && typeof ent.num === "object" && "#num" in ent.num ? Number(ent.num.src) : ent.num);
      const isInt = (ent) => ent.num?.["#int"] === true;
      let mixed = false;
      for (let i = 0; i < la.length; ) {
        let j = i;
        while (j < la.length && val(la[j]) === val(la[i])) j++;
        const lr = la.slice(i, j);
        const rr = ra.slice(i, j);
        if (rr.some((x) => val(x) !== val(la[i]))) return false;
        if (canon(lr) !== canon(rr)) {
          if (!(lr.some(isInt) && lr.some((x) => !isInt(x)))) return false;
          if (canon([...lr].sort((a, b) => (a.id < b.id ? -1 : 1))) !== canon([...rr].sort((a, b) => (a.id < b.id ? -1 : 1)))) return false;
          mixed = true;
        }
        i = j;
      }
      return mixed;
    },
  },
  {
    // a page walk over a date order whose cursor holds a stored date string
    // legacy's parser can't read: legacy's cursor comparison throws (an
    // untyped 500); this server pages on past it. Every page before is
    // compared whole.
    name: "legacy-date-cursor-unparsed",
    fixed: false,
    matches: (st) => st.k === "walk" && st.key === "date",
    allows: (l, r, _st, plan) => {
      const k = l?.pages?.length - 1;
      if (!(k >= 1) || !r?.pages || r.pages.length <= k) return false;
      const err = l.pages[k];
      if (!(err?.error?.type === null && err.error.status === 500 && err.error.message === YIKES)) return false;
      if (canon(l.pages.slice(0, k)) !== canon(r.pages.slice(0, k))) return false;
      const end = l.pages[k - 1]?.result?.pageInfo?.[plan.ns]?.["end-cursor"];
      return Array.isArray(end) && LEGACY_UNREADABLE_DATES.has(end[2]) && Boolean(r.pages[k]?.result);
    },
  },
  {
    // legacy binds a client's date cursor through parse-date-value like a
    // where bound: a pre-1582 instant as a Julian java.sql.Timestamp (days
    // off the instant Postgres stores, pre-gregorian-date-bound) and `now`
    // as the JVM's clock, not the statement's, where a stored "now" reads as
    // Postgres' now(). Past such a cursor legacy's walk skips or repeats the
    // rows tied with it; this server ties them and pages on by id. Every
    // page up to that cursor is compared whole, and this server's walk must
    // reach every entity legacy's did, except that when both walks stop at
    // the page cap, the rows legacy skipped leave this server's walk as many
    // rows short of legacy's end (core fuzz seed 128258: a size-3 date walk
    // whose page 21 ended on one of two year-1 rows; legacy skipped the
    // other and reached one row further by page 25): only rows of legacy's
    // last page, no more of them than legacy skipped, may be missing. Rows
    // this server skipped because a page of its own walk ended on a
    // fractional ms, which legacy truncates the same way, aren't counted
    // either (skippedByTruncatedCursor, nightly seed 132259).
    name: "legacy-date-cursor-bound",
    fixed: false,
    matches: (st) => st.k === "walk" && st.key === "date",
    allows: (l, r, st, plan) => {
      if (!l?.pages || !r?.pages || !r.pages.every((p) => p?.result)) return false;
      let k = 0;
      while (k < Math.min(l.pages.length, r.pages.length) && canon(l.pages[k]) === canon(r.pages[k])) k++;
      if (k === 0 || k === Math.max(l.pages.length, r.pages.length)) return false;
      const end = l.pages[k - 1]?.result?.pageInfo?.[plan.ns]?.["end-cursor"];
      if (!Array.isArray(end) || !(preGregorian(end[2]) || end[2] === "now")) return false;
      const lw = walkEntities(l);
      const rw = walkEntities(r);
      const reached = new Set(rw);
      const endDate = (p) => floatToken(p?.result?.pageInfo?.[plan.ns]?.["end-cursor"]?.[2]);
      const dates = new Map();
      for (const p of l.pages) for (const [e, a, v] of p?.result?.triples ?? []) if (a === plan.attrs.date) dates.set(e, floatToken(v));
      const unreached = lw.filter((e) => !reached.has(e)).map((e) => [e, dates.get(e)]);
      // the pages after the shift; the last one's cursor was never sent
      const truncated = new Set(skippedByTruncatedCursor(r.pages.slice(k, -1).map(endDate), unreached, st.dir));
      const missing = unreached.map(([e]) => e).filter((e) => !truncated.has(e));
      if (missing.length === 0) return true;
      const capped = l.pages.length === WALK_MAX_PAGES && r.pages.length === WALK_MAX_PAGES;
      const legacyReached = new Set(lw);
      // rows legacy skipped, plus rows this server's walk repeated right
      // after a page ending on a fractional-millisecond number date: both
      // servers read such a cursor as legacy's Instant/ofEpochMilli does
      // (truncated), so the rows tied with it come again on either; with
      // the pages shifted, only this server's walk landed on one (seed
      // 128258: page 22 ended on a `1.5` row and page 23 repeated two rows)
      let repeated = 0;
      const seen = new Set();
      for (let k = 0; k < r.pages.length; k++) {
        const ents = [...pageEntities(r.pages[k]?.result).keys()];
        const again = ents.filter((e) => seen.has(e)).length;
        if (again) {
          const ms = endDate(r.pages[k - 1]);
          if (ms === null || Number.isInteger(ms)) return false;
          repeated += again;
        }
        for (const e of ents) seen.add(e);
      }
      const skipped = new Set(rw.filter((e) => !legacyReached.has(e))).size + repeated;
      // a page's entities come in triple order, not cursor order: the
      // missing rows must lie on legacy's last page
      const lastPage = pageEntities(l.pages[l.pages.length - 1]?.result);
      return capped && missing.length <= skipped && missing.every((e) => lastPage.has(e));
    },
  },
  {
    // legacy's admin sort parses each entity's stored "now" on the JVM
    // clock as it reaches it (util/instaql.clj sort-entries ->
    // parse-date-value), so stored "now"s sort in legacy's processing
    // order; this server reads them as one instant and orders the tie by
    // id. Only the order within a run of "now"s may differ.
    name: "admin-date-order-now",
    fixed: false,
    matches: (st) => /^admin order date (asc|desc)$/.test(st.label),
    allows: (l, r, _st, plan) => {
      const la = l?.body?.[plan.ns];
      const ra = r?.body?.[plan.ns];
      if (l?.status !== 200 || r?.status !== 200 || !Array.isArray(la) || !Array.isArray(ra) || la.length !== ra.length) return false;
      const byId = (xs) => canon([...xs].sort((a, b) => (a.id < b.id ? -1 : 1)));
      let differ = false;
      for (let i = 0; i < la.length; ) {
        if (la[i].date !== "now") {
          if (canon(la[i]) !== canon(ra[i])) return false;
          i++;
          continue;
        }
        let j = i;
        while (j < la.length && la[j].date === "now") j++;
        const lr = la.slice(i, j);
        const rr = ra.slice(i, j);
        if (rr.some((x) => x.date !== "now") || byId(lr) !== byId(rr)) return false;
        differ ||= canon(lr) !== canon(rr);
        i = j;
      }
      return differ;
    },
  },
  {
    // legacy's live result can keep a value its own fresh read of the same
    // query no longer returns (a socket add-triple onto an entity an admin
    // update created: the session kept `num: null` where the write stored
    // 0). This server's session equals its own fresh read and legacy's.
    name: "legacy-live-result-stale",
    fixed: false,
    matches: (st) => st.k === "sub-final",
    allows: (l, r, st, plan) => {
      if (l?.freshMatches !== false || !r?.freshMatches || !l.fresh) return false;
      if (canon(r.settled) !== canon(l.fresh)) return false;
      return pageLimit(st, plan) === undefined || Boolean(r.cold && prefixOf(r.settled, r.cold, plan.ns, pageLimit(st, plan)));
    },
  },
  {
    // both defects around this entry on one page (core fuzz seed 132410,
    // run 49764685297): the session kept `num: null` where an admin update
    // stored -0.0, and a later tx's `2024-167` date, which legacy's parser
    // refuses, never reached its cached page, so its fresh read of the page
    // misses that entity too. Core fuzz seed 138745 (run 52880954968) has the
    // same two defects in their other forms: the unsent values are `""` and
    // `1e-400` (stored as 0.0), and the `20240615T100000Z` date went onto an
    // entity already on a str-ordered page, so the fresh read has the entity
    // with its old date. Legacy's own uncached page has every write and must
    // hold every row of this server's session.
    name: "legacy-unsent-zero-on-stale-page",
    fixed: false,
    matches: (st) => st.k === "sub-final",
    allows: (l, r, st, plan) => {
      const limit = pageLimit(st, plan);
      if (limit === undefined || l?.freshMatches !== false || !r?.freshMatches || !l.cold || !r.cold) return false;
      return (
        onlyUnsentNullHashes(l.settled, l.fresh) &&
        staleOnlyByUnreadableDates(l.fresh, r.settled, plan.attrs.date) &&
        prefixOf(r.settled, l.cold, plan.ns, limit) &&
        prefixOf(r.settled, r.cold, plan.ns, limit)
      );
    },
  },
  {
    // a boolean comparison bound on a date attr: legacy's
    // coerced-type-comparison-value! has no `:boolean` branch for a date
    // and throws (a typeless 500); this server refuses it as a 400 like any
    // other non-date value (the main fuzz's date-comparison-with-boolean)
    name: "date-comparison-with-boolean",
    fixed: false,
    matches: (st) => (st.k === "q" || st.k === "aq") && ["$gt", "$gte", "$lt", "$lte"].some((op) => typeof dateArgs(st)?.[op] === "boolean"),
    allows: (l, r) =>
      (l?.status ?? l?.error?.status) === 500 &&
      (errIs(l, null, YIKES) || errIs(l, "unknown", "Something went wrong. Sorry about this!")) &&
      (r?.status ?? r?.error?.status) === 400 &&
      errIs(r, "validation-failed", /is `date`, but the query got value `(true|false)` of type `boolean`\.$/),
  },
  {
    // a date `$in` of two or more instants: legacy binds them as one
    // timestamptz[] written with Instant.toString, which Postgres can't read
    // for a year before 1 (`0000-01-01T00:00:00Z`: datetime-field-overflow;
    // a four-digit negative year, `-0001-01-01T00:00:00Z`:
    // invalid-datetime-format, core fuzz seed 128393) or past 9999
    // (`+10000-...`, `-271821-...`: invalid-time-zone-displacement-value,
    // the sign read as a zone), while one such instant alone binds fine;
    // this server binds each instant exactly: an answer, or Postgres' own
    // datetime-field-overflow when an instant is past Postgres' range, as
    // for a single bound
    name: "legacy-date-in-list-iso",
    fixed: false,
    matches: (st) => (st.k === "q" || st.k === "aq") && legacyUnreadableDateList(st) !== null,
    allows: (l, r, st) =>
      (l?.status ?? l?.error?.status) === 500 &&
      (errIs(l, "sql-exception", /^SQL Exception: (datetime-field-overflow|invalid-time-zone-displacement-value)$/) ||
        (errIs(l, "sql-exception", "SQL Exception: invalid-datetime-format") &&
          legacyUnreadableDateList(st).some((x) => {
            const y = civilYear(x.ms);
            return y >= -9999 && y <= -1;
          }))) &&
      (r?.status === 200 ||
        Boolean(r?.result) ||
        ((r?.status ?? r?.error?.status) === 500 &&
          errIs(r, "sql-exception", "SQL Exception: datetime-field-overflow") &&
          legacyUnreadableDateList(st).some((x) => !x.special && (x.ms < PG_MIN_MS || x.ms > PG_MAX_MS)))),
  },
  {
    // legacy's shared datalog cache can miss an invalidation (docs/PARITY.md,
    // view-rule refresh row): its live page and a fresh probe of the same
    // query both keep the old page while the same page asked one row longer
    // (a query no session asked before) shows the write. This server's
    // session equals its own fresh and uncached reads.
    name: "legacy-stale-page-cache",
    fixed: false,
    matches: (st) => st.k === "sub-final",
    allows: (l, r, st, plan) => {
      if (pageLimit(st, plan) === undefined || !l?.freshMatches || !r?.freshMatches || !l.cold || !r.cold) return false;
      const limit = pageLimit(st, plan);
      return prefixOf(r.settled, r.cold, plan.ns, limit) && prefixOf(r.settled, l.cold, plan.ns, limit) && !prefixOf(l.settled, l.cold, plan.ns, limit);
    },
  },
  {
    // legacy reads JSON with Jackson's 1000-level nesting limit, this server
    // with serde_json's 128 (a deeper value can't be decoded back from
    // Postgres either). Legacy stores a 126 / 200 level value and drops a
    // 1100 level socket frame without an answer; this server answers both
    // with a 400 (HTTP: its malformed-JSON 400).
    name: "nesting-past-128",
    fixed: true,
    matches: (st) => /^(hostile|admin) depth (126|200|1100)$/.test(st.label),
    allows: (l, r, st) =>
      st.k === "atx"
        ? l?.status === 200 && r?.status === 400 && r?.raw === "Malformed JSON in request body."
        : (l?.tx === "ok" || l?.noReply === true) && errIs(r, "validation-failed", NESTING) && r.error.status === 400,
  },
  {
    // `1e400` for a typed number: legacy reads it as a double Infinity,
    // writes the string "Infinity" and refuses that ("... the provided value
    // type is string", hint value "Infinity"); this server refuses the
    // number itself with the same error type, naming its range.
    name: "past-double-range-typed-number",
    fixed: true,
    matches: (st) => /^(hostile|admin) 1e400$/.test(st.label),
    allows: (l, r) =>
      l?.error?.type === "validation-failed" &&
      /provided value type is string\.$/.test(l.error.message) &&
      r?.error?.type === "validation-failed" &&
      /provided value is outside the range of a double\.$/.test(r.error.message) &&
      (l.status ?? l.error.status) === (r.status ?? r.error.status) &&
      (l.error.hint === undefined ||
        (canon(member(l.error.hint, "value")) === canon("Infinity") &&
          sameExcept(l.error.hint, r.error.hint, (h) => h.filter((x) => !Array.isArray(x) || x[0] !== "value")))),
  },
  {
    // the namespace the hostile inputs wrote: legacy kept the values nested
    // past 128 levels this server refused, and turned an untyped `-1e400`
    // into the string "-Infinity" where this server keeps the number
    name: "hostile-namespace-read",
    fixed: true,
    matches: (st) => st.label === "hostile read" || st.label === "admin hostile read",
    allows: (l, r, _st, plan) =>
      onlyEntitiesDiffer(l, r, `${VALUE_NS}x`, (lr, rr) => {
        const lv = rowValue(lr, "xany", plan);
        if (rr === null) return depth(lv) >= 126;
        const rv = rowValue(rr, "xany", plan);
        return lv === "-Infinity" && rv?.["#num"] === "-1e400" && rv?.["#int"] === true;
      }),
  },
  {
    // a stored date string Postgres accepted on write (`2024-167`,
    // `20240615T100000Z`) that legacy's java.time parser can't read crashes
    // legacy's admin sort (sort-entries -> parse-date-value: a 500); this
    // server sorts such strings after every instant, by text
    name: "admin-date-order-unparsed",
    fixed: false,
    matches: (st) => /^admin order date (asc|desc)$/.test(st.label),
    allows: (l, r) => l?.status === 500 && errIs(l, "unknown", "Something went wrong. Sorry about this!") && r?.status === 200,
  },
  {
    // legacy binds a date bound as java.sql.Timestamp/from(Instant), which
    // renders dates before 1582-10-15 in the Julian calendar (days off the
    // proleptic Gregorian instant Postgres stores); this server binds the
    // exact instant. Only entities dated before 1582 can land on different
    // sides of such a bound.
    name: "pre-gregorian-date-bound",
    fixed: false,
    matches: (st) => (st.k === "q" || st.k === "aq") && preGregorian(dateBound(st)),
    allows: (l, r, _st, plan) => onlyEntitiesDiffer(l, r, VALUE_NS, (lr, rr) => preGregorian(rowValue(lr ?? rr, "date", plan))),
  },
  {
    // a where value legacy's `::where-v` spec refuses fails its coerced
    // forms: the hint's input is legacy's internal form ({k etype
    // option-map child-forms}) and `in` starts with its path into it, where
    // this server's hint has the query and the where path (docs/PARITY.md).
    // The errors must still agree: the same `expected` predicate and the
    // same `in` from the operator on (`"$in", 1`: the second element)
    name: "coerced-query-hint",
    fixed: false,
    matches: (st) => st.k === "aq",
    allows: (l, r) => {
      if (!(l?.status === 400 && errIs(l, "validation-failed", "Validation failed for coerced-query"))) return false;
      if (!(r?.status === 400 && errIs(r, "validation-failed", "Validation failed for coerced-query"))) return false;
      const shape = (h) => [
        member(h, "data-type"),
        (member(h, "errors") ?? []).map((e) => [member(e, "expected"), opTail(member(e, "in"))]),
      ];
      return canon(shape(l.error.hint)) === canon(shape(r.error.hint));
    },
  },
  {
    // an args map with a key that is no operator (`{any: {b: 1, a: 2}}`):
    // the documented unknown-where-operator divergence (errors-allowed.json
    // query-bad-op)
    name: "unknown-where-operator",
    fixed: true,
    matches: (st) => (st.k === "q" || st.k === "aq") && hasUnknownOperator(st),
    allows: (l, r) =>
      errIs(l, "validation-failed", "Validation failed for coerced-query") &&
      errIs(r, "validation-failed", /^Validation failed for query: Unsupported where operator `[^`]*`\.$/),
  },
];

export function compareValueEdges(plan, legacyOut, rustOut, log = console.error) {
  let mismatches = 0;
  const hits = {};
  // attr ids as @label; number projections keep their source text
  const relabel = (v) => {
    if (typeof v === "string") return plan.labelOf[v] ? `@${plan.labelOf[v]}` : v;
    if (Array.isArray(v)) return v.map(relabel);
    if (v !== null && typeof v === "object" && !("#num" in v)) {
      return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, relabel(x)]));
    }
    return v;
  };
  const readable = (o) => show(relabel(o ?? null), 1500);
  for (const [i, st] of plan.steps.entries()) {
    const l = legacyOut[i];
    const r = rustOut[i];
    // a settled subscription must also equal this server's uncached page
    const rustColdOk = st.k !== "sub-final" || pageLimit(st, plan) === undefined || (r?.cold && prefixOf(r.settled, r.cold, plan.ns, pageLimit(st, plan)));
    if (canon(l) === canon(r) && rustColdOk && (st.k !== "sub-final" || (l?.freshMatches && r?.freshMatches))) continue;
    const ex = VALUE_EXCEPTIONS.find((x) => x.matches(st) && x.allows(l, r, st, plan));
    if (ex) {
      hits[ex.name] = (hits[ex.name] ?? 0) + 1;
      continue;
    }
    mismatches++;
    log(`\nVALUE-EDGE MISMATCH at probe ${i} (${st.label}, ${st.k})`);
    if (st.k === "sub-final") {
      const coldSame = (o) => (!o?.cold ? "n/a" : prefixOf(o.settled, o.cold, plan.ns, pageLimit(st, plan)));
      log(`  settled == fresh query: legacy ${l?.freshMatches} / rust ${r?.freshMatches}; settled == uncached page: legacy ${coldSame(l)} / rust ${coldSame(r)}`);
      for (const [name, o] of [["legacy", l], ["rust", r]]) {
        log(`  ${name}: settled ${pageEntities(o?.settled).size} entities, uncached ${pageEntities(o?.cold).size}; uncached page-info ${readable(o?.cold?.pageInfo ?? null)}`);
      }
      // which of legacy's own reads agree with this server's session, so a
      // report shows whether legacy's session, its query cache or both lag
      for (const [name, o] of [["fresh", l?.fresh], ["uncached", l?.cold]]) {
        if (!o?.triples || !r?.settled?.triples) continue;
        const mine = new Set(r.settled.triples.map(canon));
        const theirs = new Set(o.triples.map(canon));
        for (const t of o.triples.filter((t) => !mine.has(canon(t))).slice(0, 6)) log(`  legacy ${name} read, not in rust's session: ${readable(t)}`);
        for (const t of r.settled.triples.filter((t) => !theirs.has(canon(t))).slice(0, 6)) log(`  rust's session, not in legacy ${name} read: ${readable(t)}`);
      }
    }
    const lt = l?.result?.triples ?? l?.settled?.triples;
    const rt = r?.result?.triples ?? r?.settled?.triples;
    if (lt && rt) {
      const ls = new Set(lt.map(canon));
      const rs = new Set(rt.map(canon));
      const onlyL = lt.filter((t) => !rs.has(canon(t)));
      const onlyR = rt.filter((t) => !ls.has(canon(t)));
      for (const t of onlyL.slice(0, 12)) log(`  legacy only: ${readable(t)}`);
      for (const t of onlyR.slice(0, 12)) log(`  rust only:   ${readable(t)}`);
      const lpi = l?.result?.pageInfo ?? l?.settled?.pageInfo;
      const rpi = r?.result?.pageInfo ?? r?.settled?.pageInfo;
      if (canon(lpi) !== canon(rpi)) log(`  page-info legacy: ${readable(lpi)}\n  page-info rust:   ${readable(rpi)}`);
    } else if (l?.pages && r?.pages) {
      const n = Math.max(l.pages.length, r.pages.length);
      const p = [...Array(n).keys()].find((k) => canon(l.pages[k] ?? null) !== canon(r.pages[k] ?? null));
      log(`  ${l.pages.length} legacy / ${r.pages.length} rust pages; first difference on page ${p}`);
      // each walk's pages as entity-id tails, to see where they part
      const tails = (w) => (w.pages ?? []).map((pg) => [...pageEntities(pg?.result).keys()].map((e) => String(e).slice(-3)).join(",")).join(" | ");
      log(`  legacy walk: ${tails(l)}\n  rust walk:   ${tails(r)}`);
      const lt2 = l.pages[p]?.result?.triples;
      const rt2 = r.pages[p]?.result?.triples;
      if (lt2 && rt2) {
        const ls = new Set(lt2.map(canon));
        const rs = new Set(rt2.map(canon));
        for (const t of lt2.filter((t) => !rs.has(canon(t))).slice(0, 12)) log(`  legacy only: ${readable(t)}`);
        for (const t of rt2.filter((t) => !ls.has(canon(t))).slice(0, 12)) log(`  rust only:   ${readable(t)}`);
        log(`  page-info legacy: ${readable(l.pages[p].result.pageInfo)}\n  page-info rust:   ${readable(r.pages[p].result.pageInfo)}`);
      } else {
        log(`  legacy page: ${readable(l.pages[p] ?? null)}`);
        log(`  rust page:   ${readable(r.pages[p] ?? null)}`);
      }
    } else if (l?.body?.[plan.ns] && r?.body?.[plan.ns]) {
      const la = l.body[plan.ns];
      const ra = r.body[plan.ns];
      const k = [...Array(Math.max(la.length, ra.length)).keys()].find((x) => canon(la[x] ?? null) !== canon(ra[x] ?? null));
      log(`  ${la.length} legacy / ${ra.length} rust entities; first difference at ${k}`);
      log(`  legacy[${k}]: ${readable(la[k] ?? null)}`);
      log(`  rust[${k}]:   ${readable(ra[k] ?? null)}`);
      const ls = new Set(la.map(canon));
      const rs = new Set(ra.map(canon));
      for (const e of la.filter((e) => !rs.has(canon(e))).slice(0, 6)) log(`  legacy only: ${readable(e)}`);
      for (const e of ra.filter((e) => !ls.has(canon(e))).slice(0, 6)) log(`  rust only:   ${readable(e)}`);
    } else {
      log(`  legacy: ${readable(l)}`);
      log(`  rust:   ${readable(r)}`);
    }
  }
  let unhit = 0;
  for (const ex of VALUE_EXCEPTIONS) {
    // probes are sharded (mine()): only a plan that holds the fixed
    // probe can show it no longer diverges
    if (ex.fixed && !hits[ex.name] && plan.steps.some((st) => ex.matches(st))) {
      log(`VALUE-EDGE EXCEPTION ${ex.name} allowed nothing (its fixed probe no longer diverges: drop it)`);
      unhit++;
    }
  }
  // the battery must have compared real data, not only errors
  const final = plan.steps.findIndex((s) => s.label === "final read");
  const rows = (o) => o?.result?.triples?.length ?? 0;
  const floor = Math.min(rows(legacyOut[final]), rows(rustOut[final]));
  if (floor < 100) {
    log(`VALUE-EDGE FLOOR NOT MET: final read has ${rows(legacyOut[final])} legacy / ${rows(rustOut[final])} rust triples`);
    unhit++;
  }
  for (const [name, n] of Object.entries(hits)) console.log(`value-edge exception ${name}: ${n} probe(s) allowed`);
  return { mismatches, failed: mismatches + unhit };
}
