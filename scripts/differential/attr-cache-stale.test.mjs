// Regression test for fuzz-schema seed 42 on main push run 46432478425:
// legacy's attr cache kept `sch.complete` not required after "required on now
// complete namespace" committed (a cache load in the gap between the commit's
// WAL eviction and its visibility re-cached the old rows), so "retract
// required (must fail)" committed on legacy only. After every schema transact
// the layer compares each server's cached catalog (a fresh init-ok) with its
// own attrs rows; this pins what counts as drift.
import assert from "node:assert/strict";
import { attrCacheDrift, catalogFromAttrs, catalogFromDb } from "./lib.mjs";

const ID = "0500c984-0000-4000-8000-000000000001";
const COMPLETE = "0500c984-0000-4000-8000-000000000007";
const OWNER = "0500c984-0000-4000-8000-000000000020";
const attr = (id, etype, label, extra = {}) => ({
  id,
  "value-type": "blob",
  cardinality: "one",
  "forward-identity": [`fwd-${id}`, etype, label],
  "unique?": false,
  "index?": false,
  "required?": false,
  "inferred-types": ["string"],
  catalog: "user",
  ...extra,
});
const link = attr(OWNER, "sch", "owner", {
  "value-type": "ref",
  "reverse-identity": [`rev-${OWNER}`, "schowner", "items"],
  "on-delete": "cascade",
});
const system = attr("00000000-0000-0000-0000-00000000aaaa", "$users", "email", { catalog: "system", "unique?": true });
// psql -At rows of ATTR_CATALOG_SQL
const row = (id, etype, label, { rev = ["", ""], vt = "blob", uniq = "f", idx = "f", req = "f", cdt = "", onDel = "", onDelRev = "" } = {}) =>
  [id, etype, label, ...rev, vt, "one", uniq, idx, req, cdt, onDel, onDelRev];
const dbRows = (req) => [
  row(ID, "sch", "id", { uniq: "t", idx: "t" }),
  row(COMPLETE, "sch", "complete", { req }),
  row(OWNER, "sch", "owner", { rev: ["schowner", "items"], vt: "ref", onDel: "cascade" }),
];
const cache = (completeExtra = {}, more = []) =>
  catalogFromAttrs([attr(ID, "sch", "id", { "unique?": true, "index?": true }), attr(COMPLETE, "sch", "complete", completeExtra), link, system, ...more]);

// seed 42: db says required, the cached catalog does not
assert.deepEqual(attrCacheDrift(cache(), catalogFromDb(dbRows("t"))), [
  { id: COMPLETE, field: "required?", cache: "f", db: "t" },
]);
// a cached attr the db no longer has, and a db attr the cache lacks
assert.deepEqual(attrCacheDrift(cache({ "required?": true }, [attr("0500c984-0000-4000-8000-000000000030", "sch", "gone")]), catalogFromDb(dbRows("t"))), [
  { id: "0500c984-0000-4000-8000-000000000030", field: null, cache: "present", db: "missing" },
]);
assert.deepEqual(attrCacheDrift(cache({ "required?": true }), catalogFromDb([...dbRows("t"), row("0500c984-0000-4000-8000-000000000031", "sch", "new")])), [
  { id: "0500c984-0000-4000-8000-000000000031", field: null, cache: "missing", db: "present" },
]);
// a rename, an index flip and a checked type are drift too
assert.equal(attrCacheDrift(cache({ "required?": true, "forward-identity": ["f", "sch", "done"] }), catalogFromDb(dbRows("t")))[0].field, "label");
assert.equal(attrCacheDrift(cache({ "required?": true, "index?": true }), catalogFromDb(dbRows("t")))[0].field, "index?");
assert.equal(attrCacheDrift(cache({ "required?": true, "checked-data-type": "string" }), catalogFromDb(dbRows("t")))[0].field, "checked-data-type");
console.log("attr-cache-stale: a cached catalog behind its database is drift");

// in sync: identical flags, link identity and on-delete; inferred-types and
// system-catalog attrs are not compared
assert.deepEqual(attrCacheDrift(cache({ "required?": true }), catalogFromDb(dbRows("t"))), []);
assert.deepEqual(attrCacheDrift(cache({ "inferred-types": ["number", "string"] }), catalogFromDb(dbRows("f"))), []);
assert.deepEqual(attrCacheDrift(catalogFromAttrs([]), catalogFromDb([])), []);
console.log("attr-cache-stale: a cached catalog that matches its database is not drift");
