// Self-test of the exception `lookup-id-inferred-json` (docs/PARITY.md):
// legacy infers "json" for an `id` attr from the lookup pair an admin write
// sends as its value. Only that "json" is dropped, from legacy's side only.
import assert from "node:assert/strict";
import { withoutLookupJson } from "./lib.mjs";

const ids = new Set(["reqDst.id"]);
const attr = (etype, label, types) => ({
  id: `attr:${etype}.${label}`,
  "forward-identity": [`fwd:${etype}.${label}`, etype, label],
  "value-type": "blob",
  "unique?": true,
  "inferred-types": types,
});

const legacy = attr("reqDst", "id", ["string", "json"]);
assert.deepEqual(withoutLookupJson(legacy, ids), attr("reqDst", "id", ["string"]));
assert.deepEqual(legacy["inferred-types"], ["string", "json"], "the input is not changed");

// everything else comes back untouched
for (const a of [
  attr("reqDst", "id", ["string"]),
  attr("reqDst", "id", ["json"]),
  attr("reqDst", "id", ["number", "string", "json"]),
  attr("reqDst", "id", null),
  attr("reqDst", "tag", ["string", "json"]),
  attr("reqPeer", "id", ["string", "json"]),
  { "inferred-types": ["string", "json"] },
  {},
]) {
  assert.equal(withoutLookupJson(a, ids), a, JSON.stringify(a));
}
assert.equal(withoutLookupJson(legacy, new Set()), legacy);
console.log("lookup-id-types.test.mjs PASSED");
