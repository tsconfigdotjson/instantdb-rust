// Self-test for lib.mjs awaitWebhookBarrier (fuzz-webhooks, nightly run
// 48919476557, seed 103775). Legacy answers `transact-ok` before its
// save-history queue writes the transaction's `webhook_events` rows; under
// load that took longer than the layer's 650ms quiet window, so the
// create-cascade-child event this server queued in-transaction looked
// missing on legacy. The layer now sends a sentinel transaction after each
// step and waits for the barrier hook's event: legacy's queue writes events in
// WAL order, so the step's own events are visible once the sentinel's is.
import assert from "node:assert/strict";
import { awaitWebhookBarrier } from "./lib.mjs";

// A legacy pipeline that is still busy for the first polls, then commits the
// step's event and the sentinel's event together, in WAL order.
{
  const compared = [];
  const barrier = [];
  let polls = 0;
  const listIsns = async () => {
    polls++;
    if (polls === 5) {
      compared.push("0/100");
      barrier.push("0/101");
    }
    return barrier.slice();
  };
  const seen = new Set();
  await awaitWebhookBarrier(listIsns, seen, { pollMs: 1 });
  assert.equal(polls, 5, "waited for the late sentinel event");
  assert.deepEqual(compared, ["0/100"], "the step's late event is visible after the barrier");
  assert.deepEqual([...seen], ["0/101"]);
}

// Earlier barrier events stay in `seen`; only a new ISN releases the wait.
{
  const seen = new Set(["0/7"]);
  const lists = [["0/7"], ["0/7"], ["0/9", "0/7"]];
  let i = 0;
  const waited = await awaitWebhookBarrier(async () => lists[Math.min(i++, lists.length - 1)], seen, { pollMs: 1 });
  assert.equal(i, 3);
  assert.ok(waited >= 0);
  assert.deepEqual([...seen].sort(), ["0/7", "0/9"]);
}

// No barrier event at all is a hard failure, never a pass.
await assert.rejects(
  awaitWebhookBarrier(async () => [], new Set(), { maxMs: 30, pollMs: 5, label: "legacy barrier" }),
  /legacy barrier: no barrier webhook event within 30ms/,
);

// Two new barrier events for one sentinel transaction mean an earlier barrier
// was attributed to the wrong step.
await assert.rejects(
  awaitWebhookBarrier(async () => ["0/1", "0/2"], new Set(), { pollMs: 1 }),
  /2 new barrier events for one sentinel transaction/,
);

console.log("webhook-barrier: sentinel barrier waits for legacy's late event rows");
