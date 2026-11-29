// Regression test for fuzz-schema-push seed 607 (nightly run 46142329924):
// legacy's schema pull read its attr cache before the WAL feed evicted it,
// so a write's new inferred type was missing on legacy only. The layer
// re-pulls legacy while legacyInferredTypesLag holds; this pins what does and
// does not count as that lag.
import assert from "node:assert/strict";
import { legacyInferredTypesLag } from "./lib.mjs";

const attr = (types, extra = {}) => ({
  id: "attr:events.with space",
  "value-type": "blob",
  cardinality: "one",
  "forward-identity": ["fwd:events.with space", "events", "with space"],
  "unique?": false,
  "index?": false,
  "required?": false,
  "inferred-types": types,
  catalog: "user",
  ...extra,
});
// the shape of pullView: schema blobs / refs plus the attrs map
const pull = (types, extra) => ({
  status: 200,
  keys: ["app-title", "attrs", "schema"],
  schema: { blobs: { events: { "with space": attr(types, extra), id: attr(["string"]) } }, refs: {} },
  attrs: { "events.with space": attr(types, extra), "events.id": attr(["string"]) },
  "app-title": "fuzz",
});

// seed 607 round 91: legacy ["number"], rust ["number", "string"]
assert.equal(legacyInferredTypesLag(pull(["number"]), pull(["number", "string"])), true);
// an attr's first inferred type: legacy still null
assert.equal(legacyInferredTypesLag(pull(null), pull(["string"])), true);
assert.equal(legacyInferredTypesLag(pull(["number"]), pull(["number", "string", "json"])), true);
console.log("attr-cache-lag: legacy behind an inferred-types write is lag");

// nothing to wait for
assert.equal(legacyInferredTypesLag(pull(["number"]), pull(["number"])), false);
assert.equal(legacyInferredTypesLag(pull(null), pull(null)), false);
// rust behind legacy: never legacy's cache
assert.equal(legacyInferredTypesLag(pull(["number", "string"]), pull(["number"])), false);
assert.equal(legacyInferredTypesLag(pull(["string"]), pull(null)), false);
// a different type, not a missing one
assert.equal(legacyInferredTypesLag(pull(["number"]), pull(["string"])), false);
assert.equal(legacyInferredTypesLag(pull(["json"]), pull(["number", "string"])), false);
// lag next to any other difference still fails at once
assert.equal(legacyInferredTypesLag(pull(["number"]), pull(["number", "string"], { "unique?": true })), false);
assert.equal(legacyInferredTypesLag(pull(["number"], { "index?": true }), pull(["number", "string"])), false);
// a missing key is not a lagging value
const noKey = pull(["number"]);
delete noKey.attrs["events.with space"]["inferred-types"];
assert.equal(legacyInferredTypesLag(noKey, pull(["number", "string"])), false);
// an extra attr on rust is not lag either
const extraAttr = pull(["number", "string"]);
extraAttr.attrs["events.slug"] = attr(["string"]);
assert.equal(legacyInferredTypesLag(pull(["number"]), extraAttr), false);
// an error view on either side
assert.equal(legacyInferredTypesLag({ status: 500, type: "x" }, pull(["string"])), false);
assert.equal(legacyInferredTypesLag(pull(null), { status: 500, type: "x" }), false);
console.log("attr-cache-lag: every other difference is not lag");
