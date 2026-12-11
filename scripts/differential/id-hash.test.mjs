// Self-test for lib.mjs makeIdFactory's `mixed` ids. Legacy keys its shared
// datalog cache on a datascript tuple, and datascript orders two sets inside
// a tuple by their Clojure hash alone, so two datalog queries differing only
// in hash-equal id sets share one cache entry. A Clojure set's hash is
// mixCollHash(sum of its elements' hasheq, count), and a java.util.UUID's
// hasheq is UUID.hashCode: (int)(hilo >>> 32) ^ (int) hilo, hilo = msb ^ lsb.
// Fuzz-perms seed 108500: with zero-padded ids, `fields: ["tnum", "tstr"]`
// ({id, tnum, tstr} = {..01, ..05, ..06}) and `fields: ["p3", "owner"]`
// ({..01, ..04, ..07}) hash alike and legacy answered one with the other.
import assert from "node:assert/strict";
import { makeIdFactory } from "./lib.mjs";

const javaUuidHash = (id) => {
  const hex = id.replaceAll("-", "");
  const hilo = BigInt(`0x${hex.slice(0, 16)}`) ^ BigInt(`0x${hex.slice(16)}`);
  return Number(BigInt.asIntN(32, (hilo >> 32n) ^ hilo));
};
// the element-hash sum hashUnordered mixes (equal sums and counts collide)
const setSum = (ids) => ids.reduce((acc, id) => (acc + javaUuidHash(id)) | 0, 0);

const APP = "21d38429-aaaa-4bbb-8ccc-000000000000";
const ids = (opts) => {
  const mk = makeIdFactory(APP, opts);
  return Array.from({ length: 13 }, () => mk());
};
// fuzz-perms' attrs in mk order: id p1 p2 p3 tnum tstr owner ...
const [id, , , p3, tnum, tstr, owner] = ids();
assert.equal(setSum([id, tnum, tstr]), setSum([id, p3, owner]), "zero-padded ids collide (the seed 108500 shape)");

// every `fields` projection legacy can build over the mixed attr ids
// ({id} plus any subset of the 12 others, sizes 1-4) has its own hash
const mixed = ids({ mixed: true });
for (const m of mixed) assert.match(m, /^21d38429-0000-4000-8000-[0-9a-f]{10}\d{2}$/);
assert.equal(new Set(mixed).size, mixed.length);
const seen = new Map();
const others = mixed.slice(1);
const walk = (start, picked) => {
  if (picked.length) {
    const key = `${picked.length}|${setSum([mixed[0], ...picked])}`;
    assert.ok(!seen.has(key), `mixed ids collide: ${seen.get(key)} vs ${picked.join(",")}`);
    seen.set(key, picked.join(","));
  }
  if (picked.length === 4) return;
  for (let k = start; k < others.length; k++) walk(k + 1, [...picked, others[k]]);
};
walk(0, []);
// the readable suffix and the fixed-id marker stay
assert.ok(mixed[4].endsWith("05") && mixed[12].endsWith("13"));

console.log(`id-hash: zero-padded ids collide, ${seen.size} mixed-id field sets all hash apart`);
