// Regression test for the presence seed 110 harness race: waiting for a
// re-join's full snapshot must ignore matching frames from before the join.
import assert from "node:assert/strict";
import {
  annotateSyncChanges,
  canonicalSyncChanges,
  dateInstant,
  firstFrameAfter,
  foldSyncTx,
  pinSameInstantDates,
  sortFramesByKey,
  syncTargets,
} from "./lib.mjs";

const oldSnapshot = { op: "refresh-presence", "room-id": "" };
const other = { op: "join-room-ok", "room-id": "" };
const newSnapshot = { op: "refresh-presence", "room-id": "" };
const frames = [oldSnapshot, other, newSnapshot];
const isSnapshot = (m) => m.op === "refresh-presence" && m["room-id"] === "";

assert.equal(firstFrameAfter(frames, 0, isSnapshot), oldSnapshot);
assert.equal(firstFrameAfter(frames, 1, isSnapshot), newSnapshot);
assert.equal(firstFrameAfter(frames, 3, isSnapshot), undefined);
assert.equal(firstFrameAfter(frames, 99, isSnapshot), undefined);
console.log("wait-frames: fresh frame selection passed");

// Sync frames for different subscriptions are independent; their relative
// order is not client-visible. Canonicalizing by subscription must keep each
// subscription's own frame order (seed 308 had two live subs with different
// frozen attr sets, so frame 1 could be either sub on either server).
const syncFrames = [
  { sub: "b", seq: 1 },
  { sub: "a", seq: 1 },
  { sub: "b", seq: 2 },
  { sub: "a", seq: 2 },
];
assert.deepEqual(
  sortFramesByKey(syncFrames, (f) => f.sub),
  [
    { sub: "a", seq: 1 },
    { sub: "a", seq: 2 },
    { sub: "b", seq: 1 },
    { sub: "b", seq: 2 },
  ],
);
assert.deepEqual(sortFramesByKey([], () => "x"), []);
console.log("wait-frames: per-subscription frame grouping passed");

// Committed sync tx entries carry an `etypes` array. The old target filter
// read `c.etype` (always undefined), so the burst never waited for its docs
// subscriptions and compared whatever happened to arrive within 180ms.
const committed = [
  { txId: 1, etypes: ["docs"] },
  { txId: 2, etypes: ["notes"] },
  { txId: 3, etypes: ["docs", "notes"] },
  { txId: 4, etypes: [] },
];
const docsSub = { active: true, etype: "docs", txId: 0 };
const notesSub = { active: true, etype: "notes", txId: 2 };
const otherSub = { active: true, etype: "other", txId: 0 };
const inactiveDocs = { active: false, etype: "docs", txId: 0 };
assert.deepEqual(
  syncTargets(committed, [docsSub, notesSub, otherSub, inactiveDocs], ["docs"]),
  [{ sub: docsSub, target: 3 }],
);
assert.deepEqual(
  syncTargets(committed, [docsSub, notesSub, otherSub]),
  [
    { sub: docsSub, target: 3 },
    { sub: notesSub, target: 3 },
  ],
);
const burstCommitted = Array.from({ length: 130 }, (_, i) => ({ txId: i + 1, etypes: ["docs"] }));
assert.deepEqual(syncTargets(burstCommitted, [docsSub], ["docs"]), [{ sub: docsSub, target: 130 }]);
console.log("wait-frames: sync target namespace matching passed");

// A no-op tx and a tx that only changes a many attr outside the sync topic
// produce no frame, so neither may become a wait target. The title change
// after them does.
const syncedDocsSub = { active: true, etype: "docs", txId: 0, syncAttrs: ["id", "title"] };
const attrCommitted = [
  { txId: 5, etypes: ["docs"], attrs: ["tags"] },
  { txId: 6, etypes: ["docs"], attrs: [] },
  { txId: 7, etypes: ["docs"], attrs: ["title"] },
];
assert.deepEqual(syncTargets(attrCommitted, [syncedDocsSub], ["docs"]), [
  { sub: syncedDocsSub, target: 7 },
]);

// Seed 308 tx-51-type shape: after the first retraction, repeating it and
// setting the same title/rank changes nothing.
const plan = [
  {
    kind: "tx",
    etypes: ["docs"],
    steps: [
      ["add-attr", { id: "id" }],
      ["add-attr", { id: "title" }],
      ["add-attr", { id: "tags" }],
      ["add-triple", "e", "id", "e"],
      ["add-triple", "e", "title", "Zed"],
      ["add-triple", "e", "rank", -3],
      ["add-triple", "e", "due", 1704067200000],
    ],
  },
  { kind: "start", session: "S1" },
  {
    kind: "tx",
    etypes: ["docs"],
    steps: [
      ["add-triple", "e", "title", "Zed"],
      ["add-triple", "e", "rank", -3],
      ["retract-triple", "e", "due", 1704067200000],
    ],
  },
  {
    kind: "tx",
    etypes: ["docs"],
    steps: [
      ["add-triple", "e", "title", "Zed"],
      ["add-triple", "e", "rank", -3],
      ["retract-triple", "e", "due", 1704067200000],
    ],
  },
  { kind: "tx", etypes: ["docs"], steps: [["add-triple", "e", "tags", "tag-1"]] },
];
annotateSyncChanges(plan, ["tags"]);
assert.deepEqual(plan[1].syncAttrs.sort(), ["id", "title"]);
assert.deepEqual(plan[2].changedAttrs.sort(), ["due"]);
assert.deepEqual(plan[3].changedAttrs, []);
assert.deepEqual(plan[4].changedAttrs, ["tags"]);
console.log("wait-frames: no-op sync targets passed");

// Both servers run a tx's steps grouped by op kind in first-appearance order,
// one card-one write per (entity, attr) (the last), so a step-by-step model
// waits on frames neither sends. Fresh nightly seeds: 104943 tx-20/tx-24
// (retract + re-add of a link, then retracting it again), 104940 / 104965 /
// 104994 (several writes of one link in a tx ending on the held value).
{
  const tx = (steps) => ({ kind: "tx", etypes: ["docs"], steps });
  const plan = [
    tx([["add-triple", "e", "id", "e"], ["add-triple", "e", "owner", "o1"]]),
    // add (o1 already held: no row) then retract: the link is gone
    tx([["add-triple", "e", "title", "Zed"], ["retract-triple", "e", "owner", "o1"], ["add-triple", "e", "owner", "o1"]]),
    // so retracting it again writes nothing (seed 104943 tx-24)
    tx([["retract-triple", "e", "owner", "o1"]]),
    tx([["add-triple", "e", "owner", "o2"]]),
    // o3 then o2 while o2 is held: one write of o2, no row (seed 104965 tx-65)
    tx([["add-triple", "e", "owner", "o3"], ["add-triple", "e", "owner", "o2"]]),
    // a card-many attr keeps each value: add then retract one is two rows
    tx([["add-triple", "e", "tags", "t1"], ["retract-triple", "e", "tags", "t1"]]),
    // a card-one value added and retracted in one tx is still written
    tx([["add-triple", "e", "rank", 1], ["retract-triple", "e", "rank", 1]]),
    tx([["delete-entity", "e", "docs"]]),
    tx([["delete-entity", "e", "docs"]]),
    // a merge whose patch replaces the value (fuzz-sync probe-null-merge),
    // next to a repeated id
    tx([["add-triple", "m", "id", "m"], ["add-triple", "m", "title", "a"]]),
    tx([["add-triple", "m", "id", "m"], ["deep-merge-triple", "m", "title", "b"]]),
    tx([["add-triple", "m", "title", "b"]]),
  ];
  annotateSyncChanges(plan, ["tags"]);
  assert.deepEqual(plan[0].changedAttrs.sort(), ["id", "owner"]);
  assert.deepEqual(plan[1].changedAttrs.sort(), ["owner", "title"]);
  assert.deepEqual(plan[2].changedAttrs, []);
  assert.deepEqual(plan[3].changedAttrs, ["owner"]);
  assert.deepEqual(plan[4].changedAttrs, []);
  assert.deepEqual(plan[5].changedAttrs, ["tags"]);
  assert.deepEqual(plan[6].changedAttrs, ["rank"]);
  assert.deepEqual(plan[7].changedAttrs.sort(), ["id", "owner", "title"]);
  assert.deepEqual(plan[8].changedAttrs, []);
  assert.deepEqual(plan[10].changedAttrs, ["title"]);
  assert.deepEqual(plan[11].changedAttrs, []);
  console.log("wait-frames: grouped tx-step semantics passed");
}

// Legacy sends no sync change for a checked date rewritten to another
// encoding of the same instant (topics.clj topics-for-triple-update), so the
// random rounds pin such a write to the held encoding (seeds 104911 104944
// 104968 104969 104987); only the fixed probe (`pinnedDates`) keeps it.
{
  const tx = (steps, extra = {}) => ({ kind: "tx", etypes: ["docs"], steps, ...extra });
  const plan = [
    tx([["add-triple", "e", "due", "2024-01-01T00:00:00Z"], ["add-triple", "n", "due", 1704067200000]]),
    tx([["add-triple", "e", "due", 1704067200000], ["add-triple", "e", "due", 1704067200000], ["add-triple", "e", "title", "one"]]),
    tx([["add-triple", "n", "due", "2024-01-01T00:00:00Z"]]),
    // a different instant is a real write and stays
    tx([["add-triple", "e", "due", "2024-02-29T00:00:00Z"]]),
    tx([["add-triple", "n", "due", "2024-01-01T00:00:00Z"]], { pinnedDates: true }),
    // a new entity (deleted in the same tx first) has nothing held
    tx([["delete-entity", "e", "docs"], ["add-triple", "e", "due", 1709164800000]]),
  ];
  assert.equal(pinSameInstantDates(plan, ["due"], ["tags"]), 3);
  assert.deepEqual(plan[1].steps.map((s) => s[3]), ["2024-01-01T00:00:00Z", "2024-01-01T00:00:00Z", "one"]);
  assert.equal(plan[2].steps[0][3], 1704067200000);
  assert.equal(plan[3].steps[0][3], "2024-02-29T00:00:00Z");
  assert.equal(plan[4].steps[0][3], "2024-01-01T00:00:00Z");
  assert.equal(plan[5].steps[1][3], 1709164800000);
  annotateSyncChanges(plan, ["tags"]);
  assert.deepEqual(plan[1].changedAttrs, ["title"]);
  assert.deepEqual(plan[2].changedAttrs, []);
  assert.deepEqual(plan[4].changedAttrs, ["due"]);
  // date order keys (fuzz-sync sortEntities, seed 301 burst-125): a number
  // and an ISO string compare as instants
  assert.ok(dateInstant(0) < dateInstant("2022-05-05T05:05:05Z"));
  assert.equal(dateInstant(1704067200000), dateInstant("2024-01-01T00:00:00Z"));
  assert.equal(dateInstant(null), null);
  console.log("wait-frames: same-instant date pinning passed");
}

// fuzz-sync seed 302 (run 46260817186): under the >100-tx burst legacy's
// invalidator merged WAL records 104..130 into one record (combine-wal-records:
// changes concatenated, tx-id = 130), so one sync-update tx carried a chain of
// updates to the same card-one attrs. SyncTable.ts applies a tx's changes in
// server order and ends at the last write; folding the canonicalized
// (removed-first) view instead left burst-104..burst-130 all in the store.
{
  const [e, idA, titleA, rankA] = ["e-burst", "a-id", "a-title", "a-rank"];
  const seed = () => [
    { eid: e, triples: [[e, idA, e, 1], [e, titleA, "burst-103", 1], [e, rankA, 103, 1]], serverCreatedAt: 1 },
  ];
  const changes = [];
  for (let i = 104; i <= 130; i++) {
    changes.push(
      { action: "removed", triple: [e, titleA, `burst-${i - 1}`, 1] },
      { action: "added", triple: [e, titleA, `burst-${i}`, 1] },
      { action: "removed", triple: [e, rankA, i - 1, 1] },
      { action: "added", triple: [e, rankA, i, 1] },
    );
  }
  const values = (entities, attr) => entities[0].triples.filter((t) => t[1] === attr).map((t) => t[2]);

  const served = seed();
  foldSyncTx(served, { "tx-id": 130, changes });
  assert.deepEqual(values(served, titleA), ["burst-130"]);
  assert.deepEqual(values(served, rankA), [130]);

  const canonical = seed();
  foldSyncTx(canonical, { "tx-id": 130, changes: canonicalSyncChanges(changes) });
  assert.equal(values(canonical, titleA).length, 27, "the canonical view must never be folded");
  assert.equal(values(canonical, titleA).sort()[0], "burst-104"); // the CI divergence

  // A single real tx (one update per triple) folds the same whatever the
  // cross-triple row order, which is all the canonical view is for.
  const one = [
    { action: "added", triple: [e, rankA, 104, 1] },
    { action: "removed", triple: [e, titleA, "burst-103", 1] },
    { action: "removed", triple: [e, rankA, 103, 1] },
    { action: "added", triple: [e, titleA, "burst-104", 1] },
  ];
  const a = seed();
  const b = seed();
  foldSyncTx(a, { "tx-id": 104, changes: one });
  foldSyncTx(b, { "tx-id": 104, changes: canonicalSyncChanges(one) });
  assert.deepEqual(a[0].triples.sort(), b[0].triples.sort());
  assert.deepEqual(values(a, titleA), ["burst-104"]);

  // Retracting the id triple drops the entity; a new entity's changes build it.
  const gone = seed();
  foldSyncTx(gone, {
    "tx-id": 131,
    changes: [
      { action: "removed", triple: [e, titleA, "burst-103", 1] },
      { action: "removed", triple: [e, rankA, 103, 1] },
      { action: "removed", triple: [e, idA, e, 1] },
      { action: "added", triple: ["e-new", idA, "e-new", 7] },
    ],
  });
  assert.deepEqual(gone.map((x) => [x.eid, x.serverCreatedAt]), [["e-new", 7]]);
}
console.log("wait-frames: combined-WAL sync tx folds in server order passed");
