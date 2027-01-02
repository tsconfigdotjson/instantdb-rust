// Shared machinery for the differential harness: ws capture clients,
// client-visible normalization, and diffing.
//
// Normalization philosophy: two servers are wire-equivalent when a client
// computes identical state from their frames. Frames are normalized down to
// exactly what the client reads (per the client source's Reactor.js et al.),
// with volatile server-chosen values (ids, timestamps, isns, hashes,
// trace ids) replaced by placeholders. Anything left must match byte-for-byte
// unless an entry in allowed-divergences.json (with a client-code citation)
// says otherwise.

import { execSync } from "node:child_process";
import { createHash } from "node:crypto";
import fs from "node:fs";
import { noteHttp, noteCel, noteWsFrame, noteWsMessage } from "./coverage-hook.mjs";

export const uuid = () => crypto.randomUUID();

// Named harness exception for the rust-only contention checks (tx-conflicts,
// fuzz-race), which otherwise fail on any 5xx transact reply. A transact that
// waits on row locks past the 5s handle-receive timeout gets a 500
// operation-timed-out from both servers: legacy session.clj:58
// handle-receive-timeout-ms and :1160-1178 (it cancels the in-progress
// statements and answers with the 500), rust ws.rs handle_receive_timeout_ms.
// That is legacy behavior, not a bug, so these checks count and report it
// but don't fail on it. Only that exact reply matches: a deadlock /
// sql-exception, an internal-error or any other 5xx still fails.
export const HANDLER_TIMEOUT_EXCEPTION = "handler-timeout";
export const isHandlerTimeout = (reply) =>
  reply?.op === "error" &&
  reply.status === 500 &&
  reply.type === "operation-timed-out" &&
  reply.message === "Operation timed out: handle-receive";

// Deterministic uuids so both servers receive byte-identical client input.
// Derived from the app id (attr ids are globally unique in the legacy schema,
// so ids must be fresh per provisioned app) — but identical between the two
// servers, which share the app id.
let fixedPrefix = "00000000";
//
// `mixed`: the last 12 hex digits are 10 well-mixed ones and then the
// sequence number's last two decimal digits (still readable in logs), instead
// of the zero-padded number. Legacy keys its shared datalog cache on the
// datascript tuple [app-id datalog-query] (reactive/store.clj
// swap-datalog-cache!), and datascript orders two sets in a tuple by their
// hash alone (db.cljc value-compare at legacy's pinned sha: not Comparable,
// same class -> (int-compare (ihash x) (ihash y))), so two datalog queries
// that differ only in a set of ids with equal Clojure hashes are one cache
// key: the second is served the first one's result. java.util.UUID's hash of
// a zero-padded id is a constant xor its last byte, so sets like
// {..01 ..05 ..06} and {..01 ..04 ..07} always collide (fuzz-perms seed
// 108500: `fields: ["tnum", "tstr"]` answered with the attrs of
// `fields: ["p3", "owner"]`). Random uuids collide with odds of ~2^-32, so a
// real client never sees it; mixed ids keep the harness from manufacturing
// that legacy bug.
export function makeIdFactory(appId, { mixed = false } = {}) {
  if (appId) fixedPrefix = appId.replaceAll("-", "").slice(0, 8);
  let n = 0;
  return () => {
    n++;
    const tail = mixed
      ? `${createHash("sha256").update(`fixed-id-${n}`).digest("hex").slice(0, 10)}${String(n % 100).padStart(2, "0")}`
      : String(n).padStart(12, "0");
    return `${fixedPrefix}-0000-4000-8000-${tail}`;
  };
}

export const isFixedId = (s) =>
  typeof s === "string" && s.includes("-0000-4000-8000-") && s.startsWith(fixedPrefix);

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

export function psql(url, sql) {
  noteCel(sql);
  execSync(`psql "${url}" -q -v ON_ERROR_STOP=1 -f -`, { input: sql });
}

// tab-separated rows of a read-only query
export function psqlRows(url, sql) {
  const out = execSync(`psql "${url}" -At -F '\t' -v ON_ERROR_STOP=1 -f -`, { input: sql, encoding: "utf8" });
  return out.split("\n").filter(Boolean).map((l) => l.split("\t"));
}

// Latest committed tx a sync subscription still needs to receive. Committed
// entries carry an `etypes` array (one transaction can touch several
// namespaces) and the attr ids its steps actually changed. A transaction that
// changed nothing, or only attrs outside the subscription's frozen sync attr
// set, produces no frame for that sub and must not be waited on.
export function syncTargets(committed, subs, etypes = null) {
  const out = [];
  for (const sub of subs) {
    if (!sub.active) continue;
    if (etypes && !etypes.includes(sub.etype)) continue;
    const target = committed
      .filter((c) => {
        if (c.txId <= (sub.txId ?? -1)) return false;
        if (etypes ? !etypes.some((etype) => c.etypes.includes(etype)) : !c.etypes.includes(sub.etype)) {
          return false;
        }
        if (c.attrs && c.attrs.length === 0) return false;
        if (c.attrs && sub.syncAttrs) {
          return c.attrs.some((attrId) => sub.syncAttrs.includes(attrId));
        }
        return true;
      })
      .reduce((max, c) => Math.max(max, c.txId), 0);
    if (target) out.push({ sub, target });
  }
  return out;
}

// One transaction's triple steps applied to a simple store the way both
// servers run them: steps grouped by op kind in first-appearance order
// (legacy transaction.clj transact-without-tx-conn-impl! group-by first;
// crates/instant-core/src/tx.rs groups the same way), and inside the
// add-triple group one write per card-one (entity, attr), the last one
// (triple.clj ea-triples-distinct; triple.rs dedupes keeping the last).
// `store`: "e|a" -> Map(canon(v) -> v), updated in place. Returns the attr
// ids of the rows the tx actually wrote (a new or replaced value, a deleted
// one): a write of the value already held is no row. So
// `[retract owner o] [add owner o]` deletes the link (the add runs first and
// is a no-op), and `[add owner a] [add owner b]` holding b writes nothing.
// A deep-merge is modelled only where its patch replaces the value outright
// (either side is no object).
export function applyTxSteps(store, steps, many) {
  const groups = new Map();
  for (const step of steps) {
    if (!["add-triple", "deep-merge-triple", "retract-triple", "delete-entity"].includes(step[0])) continue;
    if (!groups.has(step[0])) groups.set(step[0], []);
    groups.get(step[0]).push(step);
  }
  const changed = new Set();
  for (const [kind, group] of groups) {
    if (kind === "add-triple") {
      const writes = new Map();
      for (const [, e, a, v] of group) writes.set(many.has(a) ? `${e}|${a}|${canon(v)}` : `${e}|${a}`, [e, a, v]);
      for (const [e, a, v] of writes.values()) {
        const ea = `${e}|${a}`;
        const cur = store.get(ea) ?? new Map();
        const key = canon(v);
        if (cur.has(key) && (many.has(a) || cur.size === 1)) continue;
        if (!many.has(a)) cur.clear();
        cur.set(key, v);
        store.set(ea, cur);
        changed.add(a);
      }
    } else if (kind === "retract-triple") {
      for (const [, e, a, v] of group) {
        if (store.get(`${e}|${a}`)?.delete(canon(v))) changed.add(a);
      }
    } else if (kind === "deep-merge-triple") {
      const isMap = (v) => v !== null && typeof v === "object" && !Array.isArray(v);
      for (const [, e, a, v] of group) {
        const cur = store.get(`${e}|${a}`) ?? new Map();
        if (isMap(v) && [...cur.values()].some(isMap)) throw new Error("applyTxSteps: a merge of two objects is not modelled");
        if (!(cur.size === 1 && cur.has(canon(v)))) changed.add(a);
        store.set(`${e}|${a}`, new Map([[canon(v), v]]));
      }
    } else {
      for (const [, e] of group) {
        for (const [ea, cur] of [...store]) {
          if (!ea.startsWith(`${e}|`)) continue;
          if (cur.size) changed.add(ea.slice(ea.indexOf("|") + 1));
          store.delete(ea);
        }
      }
    }
  }
  return changed;
}

// Annotate a fuzz plan with the attr ids each transaction actually changes
// (applyTxSteps). Start ops get the card-one attrs available at that point,
// matching the sync-table topic freeze. This lets the harness wait only for
// txs that can produce a sync frame: seed 308 tx-51 repeated a retraction
// that was already gone and set the same title/rank, so it emitted no frame
// at all. Fresh nightly seeds 104940 / 104965 / 104994 wrote a card-one link
// twice in one tx ending on the value it already held, and 104943 tx-20 ran
// `[retract owner o] [add owner o]`, which both servers apply as add (no-op)
// then retract, so tx-24's retraction of o was a no-op: a step-by-step model
// waited on frames neither server sends (20 s timeout on legacy).
export function annotateSyncChanges(script, manyAttrs = []) {
  const many = new Set(manyAttrs);
  const store = new Map();
  const available = new Set();
  for (const op of script) {
    if (op.kind === "start") {
      op.syncAttrs = [...available].filter((attrId) => !many.has(attrId));
      continue;
    }
    if (op.kind !== "tx") continue;
    for (const step of op.steps) if (step[0] === "add-attr") available.add(step[1].id);
    op.changedAttrs = op.etypes.length > 0 ? [...applyTxSteps(store, op.steps, many)] : [];
  }
}

// The instant a checked date value names: an ISO string or epoch millis
// (legacy triple-model/parse-date-value; SyncTable's comparableDate).
export const dateInstant = (v) => (v == null ? v : new Date(v).getTime());

// Legacy drops a sync change for a checked date rewritten to another encoding
// of the same instant (topics.clj topics-for-triple-update: parse-v turns both
// values into instants and `(= v old-v)` yields no topic, so
// store.clj sync-query-changes-for-wal-record skips the update), while the
// row itself is rewritten; rust sends the removed/added pair. That is the
// fixed `same-instant-date-sync` probe's exception, not random-round
// material: this rewrites a random add-triple of a card-one date attr whose
// value is a different encoding of the instant the store holds at the start
// of its tx to the held encoding (a no-op write on both servers). Ops with
// `pinnedDates` are left as they are. Returns the number of steps rewritten.
export function pinSameInstantDates(script, dateAttrs, manyAttrs = []) {
  const many = new Set(manyAttrs);
  const dates = new Set(dateAttrs);
  const store = new Map();
  let rewritten = 0;
  for (const op of script) {
    if (op.kind !== "tx" || !op.etypes.length) continue;
    const deleted = new Set(op.steps.filter((s) => s[0] === "delete-entity").map((s) => s[1]));
    if (!op.pinnedDates) {
      for (const step of op.steps) {
        const [kind, e, a, v] = step;
        if (kind !== "add-triple" || !dates.has(a) || many.has(a) || deleted.has(e)) continue;
        const held = [...(store.get(`${e}|${a}`)?.values() ?? [])];
        if (held.length !== 1 || canon(held[0]) === canon(v)) continue;
        if (dateInstant(held[0]) === dateInstant(v)) {
          step[3] = held[0];
          rewritten++;
        }
      }
    }
    applyTxSteps(store, op.steps, many);
  }
  return rewritten;
}

// Frames for independent client objects (one sync/stream subscription each)
// may arrive in any order. Only a single key's own frame sequence is
// client-visible, so canonicalize across keys while keeping each key's
// arrival order stable.
export function sortFramesByKey(frames, keyOf) {
  return frames
    .map((frame, i) => ({ frame, key: String(keyOf(frame)), i }))
    .sort((a, b) => (a.key < b.key ? -1 : a.key > b.key ? 1 : a.i - b.i))
    .map((x) => x.frame);
}

// ---------------------------------------------------------------------------
// sync-table client fold (SyncTable.ts)

export function hasEntityTriple(store, eid) {
  return store.some((t) => t[0] === eid);
}

export function applySyncChange(triples, change) {
  const t = change.triple;
  const key = canon(t);
  if (change.action === "added") {
    if (!triples.some((x) => canon(x) === key)) triples.push(t);
  } else {
    const i = triples.findIndex((x) => canon(x) === key);
    if (i >= 0) triples.splice(i, 1);
  }
}

export function syncIdOf(store) {
  for (const t of store) if (t[1] && t[2] === t[0]) return t[3];
  return undefined;
}

// Fold one sync-update-triples tx into a subscription's entity list the way
// SyncTable.ts onSyncUpdateTriples does: group the changes by entity and
// apply each entity's changes in the order the server sent them
// (applyChangesToStore), dropping an entity whose id triple went away.
//
// Server order matters and must not be canonicalized before folding: legacy's
// invalidator merges WAL records that queue up behind each other
// (invalidator.clj combine-wal-records: changes concatenated, tx-id advanced
// to the latest), so under a burst one legacy "tx" can carry a chain of
// updates to the same attr (removed burst-103, added burst-104, removed
// burst-104, ... added burst-130). Sorting that chain removed-first leaves
// every intermediate value behind (fuzz-sync seed 302, run 46260817186).
export function foldSyncTx(entities, tx) {
  const byEid = new Map();
  for (const change of tx.changes ?? []) {
    const eid = change.triple[0];
    if (!byEid.has(eid)) byEid.set(eid, []);
    byEid.get(eid).push(change);
  }
  for (const [eid, changes] of byEid) {
    const idx = entities.findIndex((e) => hasEntityTriple(e.triples, eid));
    if (idx >= 0) {
      for (const c of changes) applySyncChange(entities[idx].triples, c);
      if (!hasEntityTriple(entities[idx].triples, eid)) entities.splice(idx, 1);
    } else {
      const triples = [];
      for (const c of changes) applySyncChange(triples, c);
      if (!triples.length) continue;
      entities.push({ eid, triples, serverCreatedAt: syncIdOf(triples) });
    }
  }
}

// Comparison-only view of a tx's changes: Postgres transition-table / WAL row
// order across different triples is not stable, so the compared frame sorts
// a tx's changes per entity/attr (removed before added). Never fold this
// view; see foldSyncTx.
export function canonicalSyncChanges(changes) {
  return [...(changes ?? [])].sort((a, b) => {
    const ka = `${a.triple[0]}|${a.triple[1]}|${a.action === "removed" ? "0" : "1"}|${canon(a.triple)}`;
    const kb = `${b.triple[0]}|${b.triple[1]}|${b.action === "removed" ? "0" : "1"}|${canon(b.triple)}`;
    return ka < kb ? -1 : ka > kb ? 1 : 0;
  });
}

// ---------------------------------------------------------------------------
// capture client

// First frame at or after `from` that matches `pred`. Waiting from a frame
// mark (rather than from the connection's cursor) is what lets a caller wait
// for a *new* frame: a room-presence refresh from before a leave/re-join must
// not satisfy the wait for that join's snapshot.
export function firstFrameAfter(frames, from, pred) {
  for (let i = Math.max(0, from); i < frames.length; i++) {
    if (pred(frames[i])) return frames[i];
  }
  return undefined;
}

// `headers` (Origin, X-Forwarded-For) ride on the upgrade request like a
// browser's would; both servers read them into request.origin / request.ip
// for rule evaluation (node's WebSocket accepts them as an undici option).
// With `keepRaw`, every frame carries its websocket message text under
// RAW_FRAME ({text, idx}: idx is its index in a batched array, -1 when the
// message is the frame itself), for wire-level checks (value-edges.mjs).
export const RAW_FRAME = Symbol("raw-frame");
export function connect(serverUrl, appId, name, headers, { keepRaw = false } = {}) {
  noteHttp("GET", `${serverUrl}/runtime/session`);
  const ws = new WebSocket(
    `${serverUrl.replace(/^http/, "ws")}/runtime/session?app_id=${appId}`,
    headers ? { headers } : undefined,
  );
  const frames = []; // all frames ever, in arrival order
  let cursorMark = 0; // frames before this index belong to earlier steps
  const waiters = [];
  let lastFrameAt = Date.now();
  ws.onmessage = (e) => {
    const msg = JSON.parse(e.data);
    for (const [idx, m] of (Array.isArray(msg) ? msg : [msg]).entries()) {
      if (keepRaw && m !== null && typeof m === "object") {
        Object.defineProperty(m, RAW_FRAME, { value: { text: e.data, idx: Array.isArray(msg) ? idx : -1 } });
      }
      frames.push(m);
      noteWsFrame(m);
      lastFrameAt = Date.now();
      for (let i = waiters.length - 1; i >= 0; i--) {
        const [pred, resolve] = waiters[i];
        if (pred(m)) {
          waiters.splice(i, 1);
          resolve(m);
        }
      }
    }
  };
  const send = (msg) => {
    noteWsMessage(msg);
    ws.send(JSON.stringify(msg));
    return msg["client-event-id"];
  };
  const waitFor = (pred, timeout = 15000, from = cursorMark) =>
    new Promise((resolve, reject) => {
      const existing = firstFrameAfter(frames, from, pred);
      if (existing) return resolve(existing);
      const t = setTimeout(
        () => reject(new Error(`timeout waiting on ${name}`)),
        timeout,
      );
      waiters.push([pred, (m) => { clearTimeout(t); resolve(m); }]);
    });
  return {
    name,
    ws,
    send,
    waitFor,
    frames,
    open: new Promise((r, j) => {
      ws.onopen = r;
      ws.onerror = (e) => j(new Error(`ws error on ${name}: ${e.message ?? e}`));
    }),
    close: () => ws.close(),
    takeNewFrames() {
      const out = frames.slice(cursorMark);
      cursorMark = frames.length;
      return out;
    },
    quietSince: () => Date.now() - lastFrameAt,
  };
}

// SSE capture client with the same surface as `connect`: the admin SDK's
// transports (admin/src/subscribe.ts subscribe(), core/src/Connection.ts
// SSEConnection). `path` is opened with a POST carrying `headers` + JSON
// `body`; the stream is open once `sse-init` arrives, and `send` POSTs the
// message envelope (machine_id / session_id / sse_token / messages) to
// `pushPath` like SSEConnection.postMessages.
export function connectSse(serverUrl, appId, name, { path, pushPath, headers = {}, body, method = "POST" }) {
  const frames = [];
  let cursorMark = 0;
  const waiters = [];
  let lastFrameAt = Date.now();
  let init = null;
  let httpStatus = null;
  const deliver = (m) => {
    frames.push(m);
    noteWsFrame(m);
    lastFrameAt = Date.now();
    if (m.op === "sse-init") init = m;
    for (let i = waiters.length - 1; i >= 0; i--) {
      const [pred, resolve] = waiters[i];
      if (pred(m)) {
        waiters.splice(i, 1);
        resolve(m);
      }
    }
  };
  const controller = new AbortController();
  const open = (async () => {
    // the browser transport opens with GET (core/src/Connection.ts
    // SSEConnection), the admin SDK's with a POST body
    const res = await fetch(serverUrl + path, {
      method,
      headers: method === "GET" ? { accept: "text/event-stream", ...headers } : { "content-type": "application/json", accept: "text/event-stream", ...headers },
      body: method === "GET" ? undefined : JSON.stringify(body ?? {}),
      signal: controller.signal,
    });
    httpStatus = res.status;
    if (!res.ok) throw new Error(`sse open failed on ${name}: ${res.status} ${(await res.text()).slice(0, 300)}`);
    const reader = res.body.getReader();
    const decoder = new TextDecoder();
    (async () => {
      let buf = "";
      try {
        for (;;) {
          const { done, value } = await reader.read();
          if (done) break;
          buf += decoder.decode(value, { stream: true });
          let idx;
          while ((idx = buf.indexOf("\n\n")) >= 0) {
            const chunk = buf.slice(0, idx);
            buf = buf.slice(idx + 2);
            const data = chunk
              .split("\n")
              .filter((l) => l.startsWith("data:"))
              .map((l) => l.slice(5).trim())
              .join("\n");
            if (!data) continue;
            let parsed;
            try {
              parsed = JSON.parse(data);
            } catch {
              continue;
            }
            for (const m of Array.isArray(parsed) ? parsed : [parsed]) deliver(m);
          }
        }
      } catch {
        // stream closed
      }
    })();
    await new Promise((resolve, reject) => {
      if (init) return resolve();
      const t = setTimeout(() => reject(new Error(`timeout waiting for sse-init on ${name}`)), 15000);
      waiters.push([(m) => m.op === "sse-init", () => { clearTimeout(t); resolve(); }]);
    });
  })();
  const send = (msg) => {
    if (!init) throw new Error(`sse ${name} not open`);
    noteWsMessage(msg);
    const envelope = {
      machine_id: init["machine-id"],
      session_id: init["session-id"],
      sse_token: init["sse-token"],
      messages: [msg],
    };
    fetch(serverUrl + (pushPath ?? `/admin/sse/push?app_id=${appId}`), {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(envelope),
    }).then(async (r) => {
      if (!r.ok) console.error(`push failed on ${name}: ${r.status} ${(await r.text()).slice(0, 300)}`);
    });
    return msg["client-event-id"];
  };
  const waitFor = (pred, timeout = 15000, from = cursorMark) =>
    new Promise((resolve, reject) => {
      const existing = firstFrameAfter(frames, from, pred);
      if (existing) return resolve(existing);
      const t = setTimeout(() => reject(new Error(`timeout waiting on ${name}`)), timeout);
      waiters.push([pred, (m) => { clearTimeout(t); resolve(m); }]);
    });
  return {
    name,
    send,
    waitFor,
    frames,
    open,
    get httpStatus() { return httpStatus; },
    get init() { return init; },
    close: () => controller.abort(),
    takeNewFrames() {
      const out = frames.slice(cursorMark);
      cursorMark = frames.length;
      return out;
    },
    quietSince: () => Date.now() - lastFrameAt,
  };
}

// wait until every connection has been frame-silent for quietMs
// A pseudo-connection for HTTP calls: `record(frame)` queues a frame that
// folds like any other (normalized whole), so a step can diff HTTP
// responses (status + the fields a client reads) next to socket frames.
export function httpConn(name) {
  const frames = [];
  let cursorMark = 0;
  return {
    name,
    frames,
    record(frame) {
      frames.push({ op: "http", ...frame });
    },
    takeNewFrames() {
      const out = frames.slice(cursorMark);
      cursorMark = frames.length;
      return out;
    },
    quietSince: () => Number.MAX_SAFE_INTEGER,
    close() {},
  };
}

export async function settle(conns, quietMs = 700, maxMs = 15000) {
  const start = Date.now();
  for (;;) {
    if (conns.every((c) => c.quietSince() >= quietMs)) return;
    if (Date.now() - start > maxMs) return;
    await new Promise((r) => setTimeout(r, 50));
  }
}

// Webhook event barrier (fuzz-webhooks, nightly seed 103775). Legacy answers
// `transact-ok` as soon as its WAL reader sees the record (wal.clj
// deliver-isn); the `webhook_events` rows are written later, by the
// invalidator's single-threaded save-history queue, in WAL order. After a
// sentinel transaction that only a dedicated barrier webhook matches, this
// waits until that hook lists one event ISN not yet in `seen`: every earlier
// transaction's events are committed by then. It records the ISN in `seen`
// and returns how long the wait took. More than one new ISN means a barrier
// event was attributed to the wrong transaction, which is an error.
export async function awaitWebhookBarrier(listIsns, seen, { maxMs = 20000, pollMs = 40, label = "barrier" } = {}) {
  const started = Date.now();
  for (;;) {
    const fresh = [...new Set(await listIsns())].filter((isn) => !seen.has(isn));
    if (fresh.length > 1) {
      throw new Error(`${label}: ${fresh.length} new barrier events for one sentinel transaction`);
    }
    if (fresh.length === 1) {
      seen.add(fresh[0]);
      return Date.now() - started;
    }
    if (Date.now() - started > maxMs) {
      throw new Error(`${label}: no barrier webhook event within ${maxMs}ms of the sentinel transaction`);
    }
    await new Promise((r) => setTimeout(r, pollMs));
  }
}

// ---------------------------------------------------------------------------
// client-visible projection + volatile-value normalization

const VOLATILE_KEYS = {
  "trace-id": "<trace>",
  "duration-ms": "<ms>",
  isn: "<isn>",
  "processed-isn": "<isn>",
  "instaql-query-hash": "<hash>",
  "tx-id": "<tx>",
  "processed-tx-id": "<tx>",
  token: "<uuid>",
  "session-id": "<uuid>",
  "subscription-id": "<uuid>",
  "stream-id": "<uuid>",
  "machine-id": "<uuid>",
  "sse-token": "<uuid>",
  "client-event-id": "<ceid>", // fixed ids stay recognizable below
};

export function normalize(value, key = null) {
  if (typeof value === "string") {
    if (isFixedId(value)) return value; // scenario-chosen id: identical on both
    if (UUID_RE.test(value)) return "<uuid>";
    return value;
  }
  if (typeof value === "number") {
    // epoch-ms timestamps (triple t values, created)
    if (value > 1e12) return "<ts>";
    return value;
  }
  if (Array.isArray(value)) return value.map((v) => normalize(v));
  if (value !== null && typeof value === "object") {
    const out = {};
    for (const [k, v] of Object.entries(value)) {
      if (k in VOLATILE_KEYS) {
        out[k] = isFixedId(v) ? v : VOLATILE_KEYS[k];
      } else {
        out[k] = normalize(v, k);
      }
    }
    return out;
  }
  return value;
}

export const canon = (v) => JSON.stringify(sortDeep(v));
function sortDeep(v) {
  if (Array.isArray(v)) return v.map(sortDeep);
  if (v !== null && typeof v === "object") {
    const out = {};
    for (const k of Object.keys(v).sort()) out[k] = sortDeep(v[k]);
    return out;
  }
  return v;
}

// The client's only consumption of an instaql-result tree: flatten all
// join-rows to triples (model/instaqlResult.js:1-25) and read
// page-info/aggregate off result[0].data (Reactor.js:671-672).
export function projectResult(result) {
  const triples = [];
  const walk = (nodes) => {
    for (const node of nodes ?? []) {
      for (const rows of node?.data?.["datalog-result"]?.["join-rows"] ?? []) {
        for (const t of rows) triples.push(t);
      }
      walk(node?.["child-nodes"]);
    }
  };
  walk(result);
  const norm = triples.map((t) => normalize(t));
  norm.sort((x, y) => (canon(x) < canon(y) ? -1 : 1));
  // dedupe: grouping differences can repeat triples; the client's store dedupes
  const deduped = [...new Map(norm.map((t) => [canon(t), t])).values()];
  return {
    triples: deduped,
    "page-info": normalize(result?.[0]?.data?.["page-info"] ?? null),
    aggregate: normalize(result?.[0]?.data?.aggregate ?? null),
  };
}

// Tree-shaped results (admin SSE `return-type: tree`): the admin SDK hands
// the object tree to the app as-is (subscribe.ts:305-320), so compare it
// whole. Top-level order is what the query asked for; nested link arrays
// are sorted by id (both servers order them by server-created-at with an
// id tie-break, and entities seeded in one tx share a timestamp).
export const isTreeResult = (result) => result !== null && typeof result === "object" && !Array.isArray(result);
export function projectTree(result, top = true) {
  if (Array.isArray(result)) {
    const items = result.map((v) => projectTree(v, false));
    if (!top) items.sort((x, y) => (canon(x) < canon(y) ? -1 : 1));
    return items;
  }
  if (result !== null && typeof result === "object") {
    const out = {};
    for (const [k, v] of Object.entries(result)) out[k] = projectTree(v, false);
    return out;
  }
  return normalize(result);
}
export const projectAnyResult = (result) =>
  isTreeResult(result) ? { tree: projectTree(result) } : projectResult(result);

// Fold a step's frames into (a) directly comparable normalized frames,
// (b) per-query latest results, (c) per-room presence state — mirroring
// client state application. Async because stream readers fetch `files` URLs
// exactly like the client does (Stream.ts:1077-1084).
export async function foldFrames(frames, state) {
  const direct = [];
  for (const m of frames) {
    switch (m.op) {
      case "refresh-presence": {
        if (state.leftRooms?.has(m["room-id"])) break; // straggler after leave
        // client keeps only entry.data per session (Reactor.js:2699-2710)
        state.rooms[m["room-id"]] = Object.fromEntries(
          Object.entries(m.data).map(([sid, v]) => [sid, v.data]),
        );
        break;
      }
      case "patch-presence": {
        if (state.leftRooms?.has(m["room-id"])) break; // straggler after leave
        // Reactor.js:2672-2697 applies editscript edits generically: a path
        // is [sid] (whole entry), [sid, "data"] (whole data) or deeper
        // (legacy diffs inside data, e.g. [sid, "data", "x"] "+" 1)
        const room = (state.rooms[m["room-id"]] ??= {});
        for (const [path, op, val] of m.edits) {
          const [sid, ...rest] = path;
          if (rest.length === 0) {
            if (op === "-") delete room[sid];
            else room[sid] = val.data;
          } else if (rest[0] === "data") {
            const inner = rest.slice(1);
            if (inner.length === 0) {
              if (op === "-") delete room[sid];
              else room[sid] = val;
            } else {
              let node = (room[sid] ??= {});
              for (const k of inner.slice(0, -1)) node = node[k] ??= {};
              if (op === "-") delete node[inner[inner.length - 1]];
              else node[inner[inner.length - 1]] = val;
            }
          }
        }
        break;
      }
      case "leave-room-ok": {
        // the client drops a room's presence state on leave (Reactor.js:894-898
        // marks the room disconnected); anything a server pushes for that room
        // around the leave is not client-visible, and delivery timing of a
        // final straggler frame legitimately differs between servers
        delete state.rooms[m["room-id"]];
        state.leftRooms = state.leftRooms ?? new Set();
        state.leftRooms.add(m["room-id"]);
        direct.push(normalize(m));
        break;
      }
      case "refresh-ok": {
        for (const comp of m.computations ?? []) {
          const key = canon(normalize(comp["instaql-query"]));
          state.queries[key] = projectAnyResult(comp["instaql-result"]);
          // admin SSE reads result-meta.page-info per computation (subscribe.ts:322-327)
          if (isTreeResult(comp["instaql-result"])) {
            state.queries[key]["result-meta"] = normalize(comp["result-meta"] ?? null);
          }
        }
        if (m.attrs) state.attrs = projectAttrs(m.attrs);
        break;
      }
      case "add-query-ok": {
        const projected = projectAnyResult(m.result);
        if (isTreeResult(m.result)) projected["result-meta"] = normalize(m["result-meta"] ?? null);
        state.queries[canon(normalize(m.q))] = projected;
        direct.push({
          op: m.op,
          q: normalize(m.q),
          result: projected,
          "processed-tx-id": "<tx>",
        });
        break;
      }
      case "error": {
        // client-read projection: type/status/message drive app-visible
        // errors (Reactor.js:513-548); original-event routing reads only
        // op/q/subscription-id/stream-id (Reactor.js:1009-1046); of hint,
        // only record-type is pattern-matched (Reactor.js:1020-1029) and
        // data-type names the failing input — the rest is debugging detail
        // whose shape differs (documented in docs/PARITY.md).
        const oe = m["original-event"] ?? {};
        direct.push({
          op: "error",
          status: m.status,
          type: m.type,
          message: m.message,
          "original-event": normalize(
            Object.fromEntries(
              ["op", "q", "subscription-id", "stream-id", "tx-steps", "client-event-id"]
                .filter((k) => k in oe)
                .map((k) => [k, oe[k]]),
            ),
          ),
          hint: m.hint
            ? normalize(
                Object.fromEntries(
                  ["data-type", "record-type"]
                    .filter((k) => k in m.hint)
                    .map((k) => [k, m.hint[k]]),
                ),
              )
            : null,
        });
        break;
      }
      case "app-status-changed": {
        // the client handler is idempotent (Reactor.js:899-920 sets the
        // status; the disabled branch fires only on a transition), and
        // legacy delivers every flip twice because both of its WAL consumers
        // run cache eviction (jdbc/wal.clj:692 and :766 -> cache_evict.clj
        // notify-app-status-changed), so fold repeats of the same status
        if (state.appStatus === m.status) break;
        state.appStatus = m.status;
        direct.push(normalize(m));
        break;
      }
      case "init-ok": {
        state.attrs = projectAttrs(m.attrs);
        state.selfSid = m["session-id"];
        direct.push({
          op: m.op,
          "app-status": m["app-status"],
          // auth contents are unread by the client (Reactor.js:644-660)
        });
        break;
      }
      case "sync-load-batch": {
        const sub = (state.sync ??= { entities: {} });
        for (const rows of m["join-rows"]) {
          for (const t of rows) {
            (sub.entities[t[0]] ??= []).push(normalize(t));
          }
        }
        break;
      }
      case "sync-update-triples": {
        const sub = (state.sync ??= { entities: {} });
        for (const tx of m.txes) {
          for (const c of tx.changes) {
            const t = normalize(c.triple);
            const list = (sub.entities[c.triple[0]] ??= []);
            if (c.action === "added") list.push(t);
            else {
              const i = list.findIndex((x) => canon(x) === canon(t));
              if (i >= 0) list.splice(i, 1);
            }
          }
        }
        break;
      }
      case "stream-append": {
        // reader applies files then content at offset (Stream.ts:1077-1090)
        const st = (state.streams ??= {});
        const s = (st[m["client-id"] ?? "?"] ??= { content: "", done: false });
        if (typeof m.offset === "number") {
          let payload = "";
          for (const f of m.files ?? []) {
            try {
              payload += await (await fetch(f.url)).text();
            } catch {
              payload += `<unfetchable:${f.size}>`;
            }
          }
          if (typeof m.content === "string") payload += m.content;
          s.content = s.content.slice(0, m.offset) + payload;
        }
        if (m.done) s.done = true;
        if (m["abort-reason"]) s.abortReason = m["abort-reason"];
        break;
      }
      case "stream-flushed": {
        // writer only trims its buffer on flush (Stream.ts:994 onFlush);
        // flush timing/chunking is server-internal, so fold to high-water mark
        const wf = (state.writerFlushed ??= { offset: 0, done: false });
        wf.offset = Math.max(wf.offset, m.offset ?? 0);
        if (m.done) wf.done = true;
        break;
      }
      default:
        direct.push(normalize(m));
    }
  }
  direct.sort((x, y) => (canon(x) < canon(y) ? -1 : 1));
  return direct;
}

// attrs array → stable client-visible projection, keyed by etype.label
export function projectAttrs(attrs) {
  const out = {};
  for (const at of attrs) {
    const key = `${at["forward-identity"]?.[1]}.${at["forward-identity"]?.[2]}`;
    out[key] = normalize(at);
  }
  return out;
}

export function newState() {
  return { rooms: {}, queries: {}, attrs: null, selfSid: null };
}

// Comparable projection of a connection's folded state: presence rooms become
// sorted multisets of peer presence data (the client strips its own session
// and peers' session ids are server-chosen).
export function projectState(state) {
  const rooms = {};
  for (const [roomId, peers] of Object.entries(state.rooms)) {
    rooms[roomId] = Object.entries(peers)
      .filter(([sid]) => sid !== state.selfSid)
      .map(([, data]) => normalize(data))
      .sort((x, y) => (canon(x) < canon(y) ? -1 : 1));
  }
  const out = { rooms, queries: state.queries, attrs: state.attrs };
  if (state.writerFlushed) out.writerFlushed = state.writerFlushed;
  if (state.sync) {
    const entities = {};
    for (const [eid, triples] of Object.entries(state.sync.entities)) {
      const sorted = [...triples].sort((x, y) => (canon(x) < canon(y) ? -1 : 1));
      if (sorted.length) entities[eid] = sorted;
    }
    out.sync = entities;
  }
  if (state.streams) out.streams = state.streams;
  return out;
}

// ---------------------------------------------------------------------------
// Strict allowlists (issue #45, blind spot 5).
//
// An allowlist entry names exactly what it allows, so a new difference that
// happens to land on an allowlisted path still fails:
//
//   {
//     "path":    "^dash:38-platform/transferRevoke$",   ("probe" in errors-allowed.json)
//     "differs": ["^\\.(status|type|message|hint|keys|body)$"],
//     "legacy":  { "status": 500, "type": "unknown" },  (optional pins)
//     "rust":    { "status": 200, "body": { "count": 1 } },
//     "reason":  "...", "citation": "...",
//     "flaky": true, "flakyReason": "..."               (optional)
//   }
//
// `differs` is a list of anchored regexes over sub-paths of the compared
// value: `.status`, `.hint.debug-uri`, `.0.status` (array index), or the
// empty string (`^$`: the whole value, for scalars such as keyset
// "present"/"absent"). Every sub-path matching one of them is masked on both
// sides (present on one side only counts as a difference there too); what is
// left must be identical. `legacy` / `rust` pin each side's documented
// behavior as a deep subset (see matchPin), so the entry stops applying when
// either server changes. An owned entry that allowed nothing in a run fails
// its layer unless it is `flaky` (with a `flakyReason`).

const ALLOW_MASK = "<allowed-divergence>";

// Every compared-path prefix of allowed-divergences.json and the layer that
// owns it: each layer stale-checks exactly its own entries, and an entry no
// layer owns is rejected on load.
export const DIVERGENCE_PREFIXES = {
  replay: ["step:", "final/", "keyset/"],
  dash: ["dash:"],
  storage: ["storage:"],
  storagefuzz: ["storagefuzz:"],
  rulewheres: ["rulewheres:"],
  reftopics: ["reftopics:"],
  fuzzperms: ["fuzzperms:"],
  fuzzschema: ["fuzzschema:"],
  presence: ["presence:"],
  syncfuzz: ["syncfuzz:"],
  streamfuzz: ["streamfuzz:"],
  authfuzz: ["authfuzz:"],
  schemapush: ["schemapush:"],
};

function anchoredRegex(src, what) {
  if (typeof src !== "string" || !src.startsWith("^") || !src.endsWith("$") || src.endsWith("\\$")) {
    throw new Error(`${what}: ${JSON.stringify(src)} must be an anchored regex (^...$)`);
  }
  return new RegExp(src);
}

// Validate and compile one raw entry. `keyField` is "path" (allowed-
// divergences.json) or "probe" (errors-allowed.json).
export function compileAllowEntry(raw, keyField = "path") {
  const label = raw?.[keyField];
  const where = `allowlist entry ${JSON.stringify(label)}`;
  const key = anchoredRegex(label, where);
  if (!Array.isArray(raw.differs) || raw.differs.length === 0) {
    throw new Error(`${where}: needs a non-empty "differs" list of sub-path regexes`);
  }
  const differs = raw.differs.map((d) => anchoredRegex(d, `${where} differs`));
  if (typeof raw.reason !== "string" || !raw.reason) throw new Error(`${where}: needs a "reason"`);
  if (raw.flaky !== undefined && raw.flaky !== true) throw new Error(`${where}: "flaky" must be true when set`);
  if (raw.flaky && (typeof raw.flakyReason !== "string" || !raw.flakyReason)) {
    throw new Error(`${where}: a flaky entry needs a "flakyReason"`);
  }
  const known = new Set([keyField, "differs", "legacy", "rust", "reason", "citation", "flaky", "flakyReason"]);
  for (const k of Object.keys(raw)) if (!known.has(k)) throw new Error(`${where}: unknown field ${JSON.stringify(k)}`);
  return { raw, label, key, differs, used: 0 };
}

const isPlainObj = (v) => v !== null && typeof v === "object" && !Array.isArray(v);
const typeName = (v) => (v === null ? "null" : Array.isArray(v) ? "array" : typeof v);

// Deep-subset match of `value` against a pin. A pin object's keys must match
// the value's (extra keys in the value are fine); a pin array must match an
// array of the same length element-wise; scalars compare exactly. Operators:
// {"$regex": "..."} (a string matching it), {"$type": "string" | "number" |
// "boolean" | "null" | "array" | "object"}, {"$absent": true} (key not
// present). Returns null on a match, else a description of the first mismatch.
export function matchPin(pin, value, p = "") {
  const at = p || "(whole value)";
  if (isPlainObj(pin)) {
    if ("$regex" in pin) {
      return typeof value === "string" && new RegExp(pin.$regex).test(value)
        ? null
        : `${at}: ${JSON.stringify(value)} does not match /${pin.$regex}/`;
    }
    if ("$type" in pin) {
      return typeName(value) === pin.$type ? null : `${at}: expected a ${pin.$type}, got ${JSON.stringify(value)}`;
    }
    if ("$absent" in pin) return value === undefined ? null : `${at}: expected absent, got ${JSON.stringify(value)}`;
    if (!isPlainObj(value)) return `${at}: expected an object, got ${JSON.stringify(value)}`;
    for (const [k, sub] of Object.entries(pin)) {
      const m = matchPin(sub, value[k], `${p}.${k}`);
      if (m) return m;
    }
    return null;
  }
  if (Array.isArray(pin)) {
    if (!Array.isArray(value) || value.length !== pin.length) {
      return `${at}: expected an array of ${pin.length}, got ${JSON.stringify(value)}`;
    }
    for (let i = 0; i < pin.length; i++) {
      const m = matchPin(pin[i], value[i], `${p}.${i}`);
      if (m) return m;
    }
    return null;
  }
  return canon(pin) === canon(value) ? null : `${at}: expected ${JSON.stringify(pin)}, got ${JSON.stringify(value)}`;
}

// Mask every sub-path matching `differs` on both sides; collect the masked
// sub-paths whose values actually differed.
function maskAllowed(a, b, differs, p, hits) {
  if (differs.some((re) => re.test(p))) {
    if (canon(a) !== canon(b)) hits.push(p);
    return [ALLOW_MASK, ALLOW_MASK];
  }
  const isObj = (v) => v !== null && typeof v === "object";
  if (!isObj(a) || !isObj(b) || Array.isArray(a) !== Array.isArray(b)) return [a, b];
  if (Array.isArray(a)) {
    const oa = [];
    const ob = [];
    for (let i = 0; i < Math.max(a.length, b.length); i++) {
      const [x, y] = maskAllowed(a[i], b[i], differs, `${p}.${i}`, hits);
      if (x === ALLOW_MASK && y === ALLOW_MASK) {
        oa.push(x);
        ob.push(y);
      } else {
        if (i < a.length) oa.push(x);
        if (i < b.length) ob.push(y);
      }
    }
    return [oa, ob];
  }
  const oa = {};
  const ob = {};
  for (const k of new Set([...Object.keys(a), ...Object.keys(b)])) {
    const [x, y] = maskAllowed(a[k], b[k], differs, `${p}.${k}`, hits);
    if (x === ALLOW_MASK && y === ALLOW_MASK) {
      oa[k] = x;
      ob[k] = y;
    } else {
      if (k in a) oa[k] = x;
      if (k in b) ob[k] = y;
    }
  }
  return [oa, ob];
}

// The first sub-path (`.a.0.b`; the empty string is the whole value) where
// two values differ.
export function firstDifference(a, b, p = "") {
  if (canon(a) === canon(b)) return null;
  const isObj = (v) => v !== null && typeof v === "object";
  if (isObj(a) && isObj(b) && Array.isArray(a) === Array.isArray(b)) {
    for (const k of new Set([...Object.keys(a), ...Object.keys(b)])) {
      const d = firstDifference(a[k], b[k], `${p}.${k}`);
      if (d) return d;
    }
  }
  return { p, a, b };
}

// Legacy reads attrs (schema/pull, schema/push plans, transactions) from a
// per-app cache (attr.clj `attr-cache`, `get-by-app-id`). A write whose value
// type is new for an attr grows `attrs.inferred_types` inside the write's own
// statement (triple.clj `insert-attr-inferred-types-cte`), but nothing evicts
// the cache synchronously for that: only the WAL feed does, later
// (jdbc/cache_evict.clj, "attrs"). So a read right after the write can still
// see the attr's previous list, while this server's catalog already has the
// type (fuzz-schema-push seed 607 round 91, run 46142329924: legacy pulled
// `["number"]`, rust `["number", "string"]`).
//
// True when the two views differ and every difference is an `inferred-types`
// field whose legacy value is null or a strict subset of rust's list: the one
// shape legacy's lagging cache can produce. The caller re-reads legacy until
// the cache catches up and then compares exactly; any other difference
// (rust behind, a different type, a missing key, any other field) is not lag.
export function legacyInferredTypesLag(legacy, rust) {
  let lagging = false;
  const isObj = (v) => v !== null && typeof v === "object";
  const walk = (a, b, key) => {
    if (canon(a) === canon(b)) return true;
    if (key === "inferred-types") {
      if (!Array.isArray(b) || !(a === null || Array.isArray(a))) return false;
      const la = a ?? [];
      if (new Set(la).size !== la.length || la.length >= b.length || !la.every((t) => b.includes(t))) return false;
      lagging = true;
      return true;
    }
    if (!isObj(a) || !isObj(b) || Array.isArray(a) !== Array.isArray(b)) return false;
    if (Array.isArray(a) && a.length !== b.length) return false;
    for (const k of new Set([...Object.keys(a), ...Object.keys(b)])) {
      if (!(k in a) || !(k in b) || !walk(a[k], b[k], k)) return false;
    }
    return true;
  };
  return walk(legacy, rust, null) && lagging;
}

// Exception `lookup-id-inferred-json` (docs/PARITY.md): an admin write that
// addresses its entity by lookup sends the lookup as the `id` value too
// (`[id-triple [slug "s"] = [slug "s"]]`, admin/model.clj expand-update).
// Legacy resolves it in SQL but infers the type from the step's raw value
// (triple.clj insert-attr-inferred-types-cte), so the `id` attr gains "json"
// though every stored value is a uuid string. Returns legacy's attr without
// that "json"; only for the `id` attrs in `ids` ("etype.id") the caller wrote
// through a lookup, and only for exactly ["string", "json"]. Anything else
// comes back as it is, the same object.
export function withoutLookupJson(attr, ids) {
  const fwd = attr?.["forward-identity"];
  if (!Array.isArray(fwd) || fwd[2] !== "id" || !ids.has(`${fwd[1]}.id`)) return attr;
  if (canon(attr["inferred-types"]) !== canon(["string", "json"])) return attr;
  return { ...attr, "inferred-types": ["string"] };
}

// Indexing jobs of different serial keys on one attr run at the same time on
// legacy's 32 workers, and their triple batches lock the attr's rows in
// different orders (indexing_jobs.clj:642-697, 919-939, 1067-1087), so
// Postgres can abort one batch as a deadlock victim. Legacy doesn't retry:
// handle-process's catch-all marks the job errored with `unexpected-error` and
// stores the exception's message in `indexing_jobs.error_detail`
// (indexing_jobs.clj:1280-1302), a column no client response carries
// (job->client-format). Only that recorded message proves the deadlock; a
// timeout, a crash or any other `unexpected-error` has another one (or none).
// The job types are those whose batches reach that catch-all; an `index` /
// `unique` batch has its own catch, which undoes the flag and records no
// detail, so such a victim is not recognized here and still fails.
export const LEGACY_DEADLOCK_DETAIL = "[instant-exception] SQL Exception: deadlock-detected";
const LEGACY_DEADLOCK_JOB_TYPES = ["check-data-type", "remove-data-type", "remove-index", "remove-unique"];

// The jobs of one settled legacy group (client format) that lost a deadlock.
// details: job id -> error_detail, read from legacy's own database.
export function legacyDeadlockVictims(jobs, details) {
  return jobs.filter(
    (j) =>
      j.job_status === "errored" &&
      j.error === "unexpected-error" &&
      j.job_stage === "update-triples" &&
      LEGACY_DEADLOCK_JOB_TYPES.includes(j.job_type) &&
      details[j.id] === LEGACY_DEADLOCK_DETAIL,
  );
}

// The job to compare in a victim's place: what legacy's own second run of the
// same job came to. The id and group are the victim's (a job posted on its own
// has no group); everything else is the second run's, so an outcome that
// differs from rust's still fails. Throws when `rerun` is another job.
export function rerunInPlaceOf(victim, rerun) {
  for (const k of ["app_id", "attr_id", "attr_name", "job_type", "checked_data_type"]) {
    if (canon(victim[k] ?? null) !== canon(rerun?.[k] ?? null)) {
      throw new Error(`legacy's second run of job ${victim.id} is another job: ${k} is ${canon(rerun?.[k] ?? null)}, not ${canon(victim[k] ?? null)}`);
    }
  }
  return { ...rerun, id: victim.id, group_id: victim.group_id };
}

// Exception `unique-job-cut-value` (docs/PARITY.md). Legacy reads the value a
// `unique` job collided on out of Postgres' violation detail,
// `Key (app_id, attr_id, json_null_to_null(value))=(…, …, [1, 2]) already
// exists.`, with parse-unique-detail-column! (util/exception.clj:143-187),
// which ends a value at the first comma outside quotes and parentheses and
// knows no brackets: `[1, 2]` is read as `[1`. A transact only shows that text
// in its error message; the job casts it to jsonb to record it
// (mark-error-from-ex-info!, indexing_jobs.clj:428-441), Postgres refuses the
// cast, and handle-process's catch-all errors the job with `unexpected-error`
// instead of `triple-not-unique-error`, naming no value (indexing_jobs.clj:
// 1280-1302). This is that parser on one value of the detail.
export function legacyDetailValue(text) {
  const s = `${text}) already exists.`;
  let out = "";
  let parens = 0;
  let quoted = false;
  for (let i = 0; i < s.length; i++) {
    const c = s[i];
    if (c === "," && !quoted) return out;
    if (c === ")" && parens === 0) return out;
    if (c === ")") parens--;
    if (c === "(") parens++;
    if (c === '"' && s[i - 1] !== "\\") quoted = !quoted;
    out += c;
  }
  return out;
}

// Whether legacy cuts this duplicated value: an array or object whose text
// the parser above ends early. One element or one key has no such comma, and
// legacy names those values. Scalars are never excused: a string's commas are
// inside its quotes.
export function legacyCutsUniqueValue(value) {
  if (value === null || typeof value !== "object") return false;
  const text = JSON.stringify(value);
  const read = legacyDetailValue(text);
  return read !== text && read.length < text.length;
}

export const LEGACY_BAD_CAST_DETAIL = "[instant-exception] SQL Exception: invalid-text-representation";

// The legacy jobs of one settled group (client format) that failed on that
// cast. details: job id -> error_detail, read from legacy's own database. The
// failed cast alone does not say which value it was, so uncutUniqueJob
// decides whether the job is excused.
export function legacyBadCastUniqueJobs(jobs, details) {
  return jobs.filter(
    (j) =>
      j.job_status === "errored" &&
      j.error === "unexpected-error" &&
      j.job_stage === "update-triples" &&
      j.job_type === "unique" &&
      details[j.id] === LEGACY_BAD_CAST_DETAIL,
  );
}

// The job to compare in such a job's place: what legacy would have reported
// had it read the whole value. `collision` is `{value, sample}` read from
// legacy's own rows: the first value its ordered batch collides on, and that
// value's holders. rust must then report exactly that value and sample, and
// everything else is legacy's own answer. Returns the job unchanged, so it
// still differs from rust's, unless the value is one legacy cuts and really
// is duplicated.
export function uncutUniqueJob(job, collision) {
  if (!collision || !legacyCutsUniqueValue(collision.value) || !(collision.sample?.length > 1)) return job;
  return { ...job, error: "triple-not-unique-error", invalid_unique_value: collision.value, invalid_triples_sample: collision.sample };
}

// An attr's first inferred type reaches a session only through a refresh
// that reads the catalog after the first write landed. Legacy refreshes every
// session for the attr insert (schema-changes-require-refreshing-sessions?),
// but the later inferred-types attrs-row update is a `[_ #{attr} _]` topic
// that only matches queries whose topics name the attr. For these attrs no
// subscription the layer holds ever does, so whether a session shows null or
// the type depends on whether the insert's refresh was computed before or
// after the next write committed, on either server:
//   - the attrs the seed-link-target transact writes right after the schema
//     transact, `id` and one more on each of `schowner`, `schtag` and
//     `schprofile`: no held query reads those namespaces. One transact types
//     all six, so a refresh on its far side misses them together (seed 33
//     under #80 and seed 34 nightly, recorded as `schowner.id`; seed 42 in
//     PR run 50454767507: rust null, legacy ["string"] on `schowner.id` and
//     `schowner.name`);
//   - `sch.dynMany`: cardinality many, so it is not in the `{sch: {}}` entity
//     fetch (legacy ea-ids-for-etype is card-one only), and its first numbers
//     follow "add many attr" immediately (seed 42 nightly: rust null, legacy
//     ["number"]; seed 35: legacy null, rust ["number"]). Its "many index
//     off" flip is an attrs-row update with the same reach, so the session
//     keeps whatever the insert refresh delivered.
// Mask only that field, only when exactly one side is null and the other an
// observed type list, and only when both servers recorded the type: their
// fresh-session probes at this checkpoint carry the same non-null list and it
// includes every observed type. A server that failed to record the type still
// fails; every other attr, field and session still has to match.
export const INFERRED_RACE_ATTRS = ["schowner.id", "schowner.name", "schtag.id", "schtag.label", "schprofile.id", "schprofile.handle", "sch.dynMany"];
export const INFERRED = "inferred-types";
// `fresh`: each server's fresh-session states by checkpoint index.
export function inferredTypeRaceView(op, lv, rv, fresh, sessions) {
  if (!["checkpoint", "final-state"].includes(op?.kind ?? lv?.kind)) return null;
  if (!lv || !rv || lv.i !== rv.i) return null;
  const lf = fresh.legacy[lv.i];
  const rf = fresh.rust[rv.i];
  const left = JSON.parse(JSON.stringify(lv));
  const right = JSON.parse(JSON.stringify(rv));
  const masked = [];
  for (const s of sessions) {
    const attrs = [left.state?.[s]?.attrs, right.state?.[s]?.attrs];
    for (const key of INFERRED_RACE_ATTRS) {
      const values = attrs.map((a) => a?.[key]?.[INFERRED]);
      if (values.some((v) => v === undefined)) continue;
      const [la, ra] = values;
      const observed = la === null && Array.isArray(ra) ? ra : Array.isArray(la) && ra === null ? la : null;
      if (!observed) continue;
      const fl = lf?.[s]?.attrs?.[key]?.[INFERRED];
      const fr = rf?.[s]?.attrs?.[key]?.[INFERRED];
      if (!Array.isArray(fl) || canon(fl) !== canon(fr) || !observed.every((t) => fl.includes(t))) continue;
      attrs[0][key][INFERRED] = null;
      attrs[1][key][INFERRED] = null;
      masked.push(`${s}:${key}`);
    }
  }
  return masked.length ? { left, right, masked } : null;
}

// Legacy can leave a session's folded state behind its own database until a
// later invalidation. Accept a checkpoint only when every differing part is
// stale on the legacy side: a fresh legacy session equals both what rust's
// session holds and what rust's own fresh session sees. A stale rust session,
// a different refresh-error list or any other field still fails.
//
// Attrs are judged field by field. A session's attrs can also be behind on
// both servers alike: a refresh whose recomputation throws answers `error`
// and carries no attrs (session.clj handle-refresh!; invalidator.rs
// refresh_failed), so after "score index off", which makes the held
// score-ordered query invalid, both sessions keep `sch.score` indexed while
// both catalogs say it is not. Scheduled run 51483219872, fuzz-schema seed 36:
// legacy had also lost the refresh of the flip before it (`sch.dup` unique?
// off), and comparing whole attr maps with the fresh sessions refused that
// staleness because of the held-back `score` flag. A field both sessions hold
// alike but the fresh ones don't is accepted only when both catalogs agree on
// it and the session's last refresh failed on both servers (`refreshFailed`
// in its fresh state: a refresh error since attrs last arrived).
//
// Why legacy loses a flag flip's refresh: marking a query stale retracts its
// datalog-query entity and with it the session's subscription (reactive/
// store.clj mark-datalog-queries-stale!). The refresh reads the attrs first
// (session.clj handle-refresh! get-attrs) and re-subscribes later (query.clj
// record-datalog-query-start!). A flip whose WAL record is processed between
// the two matches no query of the session, so no refresh is queued for it and
// the client keeps the attrs read before the flip.
//
// `fresh`: each server's fresh-session states by checkpoint index. `masked`
// lists the `${session}:${attr}` inferred-types fields inferredTypeRaceView
// already excused; they are nulled in the session states and both fresh
// states alike, so the two rules compose.
// Returns { stale: true, legacy: [parts], heldBack: [parts] }, or
// { stale: false, why } naming the first part that is not legacy staleness.
export function legacyStaleState(l, r, fresh, sessions, masked = []) {
  const no = (why) => ({ stale: false, why });
  if (!l || !r || l.i !== r.i || l.kind !== r.kind) return no("not the same op");
  if (!["checkpoint", "final-state"].includes(l.kind)) return no("not a checkpoint");
  const behind = [];
  const heldBack = [];
  for (const s of sessions) {
    const [ls, rs, lf, rf] = [l.state?.[s], r.state?.[s], fresh.legacy[l.i]?.[s], fresh.rust[r.i]?.[s]];
    const maps = [ls, rs, lf, rf].map((side) => side?.attrs);
    if (canon(maps[0]) !== canon(maps[1])) {
      if (maps.some((m) => !m)) return no(`${s} attrs: missing from a session or a fresh probe`);
      const field = (m, key, f) => {
        if (f === INFERRED && m[key] && masked.includes(`${s}:${key}`)) return null;
        return m[key]?.[f];
      };
      const sameField = (a, b) => canon(a) === canon(b);
      for (const key of new Set(maps.flatMap((m) => Object.keys(m)))) {
        for (const f of new Set(maps.flatMap((m) => Object.keys(m[key] ?? {})))) {
          const [lv, rv, lfv, rfv] = maps.map((m) => field(m, key, f));
          const at = `${s}.attrs.${key}.${f}`;
          const seen = `session legacy=${canon(lv)} rust=${canon(rv)}, fresh legacy=${canon(lfv)} rust=${canon(rfv)}`;
          if (!sameField(lfv, rfv)) return no(`${at}: the catalogs differ (${seen})`);
          if (!sameField(lv, rv)) {
            if (!sameField(rv, rfv)) return no(`${at}: rust's session is behind its own catalog (${seen})`);
            behind.push(at);
          } else if (!sameField(rv, rfv)) {
            if (!lf.refreshFailed || !rf.refreshFailed) return no(`${at}: both sessions are behind without a failed refresh (${seen})`);
            heldBack.push(at);
          }
        }
      }
    }
    for (const key of new Set([...Object.keys(ls?.subs ?? {}), ...Object.keys(rs?.subs ?? {})])) {
      const [lv, rv, lfv, rfv] = [ls, rs, lf, rf].map((side) => side?.subs?.[key]);
      if (canon(lv) === canon(rv)) continue;
      const at = `${s}.subs ${key}`;
      if (rv === undefined || canon(rfv) !== canon(rv)) return no(`${at}: rust's session differs from its fresh probe`);
      if (canon(lfv) !== canon(rv)) return no(`${at}: legacy's fresh probe differs from rust`);
      behind.push(at);
    }
    if (canon(ls?.refreshErrors) !== canon(rs?.refreshErrors)) return no(`${s}: different refresh errors`);
  }
  return behind.length ? { stale: true, legacy: behind, heldBack } : no("no differing session state");
}

// A server's cached attr catalog against its own database, for the fields a
// transaction acts on (identity, value type, cardinality, unique / indexed /
// required, checked type, on-delete). inferred-types is left out: data writes
// move it and legacyInferredTypesLag covers its lag.
//
// Legacy can serve a catalog older than its own committed attrs rows, and keep
// serving it. Its WAL reader evicts the app's attr cache when it decodes an
// attrs change (jdbc/wal.clj `produce` -> cache_evict.clj), before it delivers
// the tx's ISN, and transact-ok waits for that ISN. But Postgres flushes (and
// lets logical decoding send) a commit before the committing backend's
// transaction becomes visible to other snapshots. A cache load that runs in
// between (any request or refresh of the app: `attr-model/get-by-app-id`)
// reads the pre-commit rows and caches them after the eviction already
// happened. Nothing evicts that entry again until the app's attrs change
// once more. Transactions read this cache (session.clj handle-transact!
// `:attrs`), so for that whole time legacy enforces the previous flags. Main
// push run 46432478425, fuzz-schema seed 42: after "required on now complete
// namespace" committed, legacy's cache still had `sch.complete` not required,
// `validate-required!` skipped `sch`, and "retract required (must fail)"
// committed on legacy only. Rust drops its cache after COMMIT returns and a
// load that started before that drop is never installed (service.rs
// load_attrs), so it has no such window.
export const ATTR_CATALOG_SQL = (appId) => `SELECT id, etype, label, coalesce(reverse_etype, ''), coalesce(reverse_label, ''),
  value_type, cardinality, is_unique, is_indexed, coalesce(is_required, false),
  coalesce(checked_data_type::text, ''), coalesce(on_delete::text, ''), coalesce(on_delete_reverse::text, '')
  FROM attrs WHERE app_id = '${appId}' AND deletion_marked_at IS NULL ORDER BY id`;

const CATALOG_FIELDS = ["etype", "label", "reverse-etype", "reverse-label", "value-type", "cardinality", "unique?", "index?", "required?", "checked-data-type", "on-delete", "on-delete-reverse"];

// psql -At rows of ATTR_CATALOG_SQL -> { [attrId]: { field: string } }
export function catalogFromDb(rows) {
  const out = {};
  for (const [id, ...vals] of rows) out[id] = Object.fromEntries(CATALOG_FIELDS.map((f, k) => [f, vals[k]]));
  return out;
}

// init-ok / refresh-ok attrs (the server's cached catalog) -> the same shape;
// system-catalog attrs are not the app's rows and are left out.
export function catalogFromAttrs(attrs) {
  const out = {};
  const b = (v) => (v ? "t" : "f");
  for (const a of attrs ?? []) {
    if (a.catalog === "system") continue;
    const [, etype, label] = a["forward-identity"] ?? [];
    const [, revEtype, revLabel] = a["reverse-identity"] ?? [];
    out[a.id] = {
      etype,
      label,
      "reverse-etype": revEtype ?? "",
      "reverse-label": revLabel ?? "",
      "value-type": a["value-type"],
      cardinality: a.cardinality,
      "unique?": b(a["unique?"]),
      "index?": b(a["index?"]),
      "required?": b(a["required?"]),
      "checked-data-type": a["checked-data-type"] ?? "",
      "on-delete": a["on-delete"] ?? "",
      "on-delete-reverse": a["on-delete-reverse"] ?? "",
    };
  }
  return out;
}

// Every attr whose cached fields differ from the database, or that only one
// of the two has: [{ id, field, cache, db }] (field null for a missing attr).
export function attrCacheDrift(cache, db) {
  const drift = [];
  for (const id of [...new Set([...Object.keys(cache), ...Object.keys(db)])].sort()) {
    const c = cache[id];
    const d = db[id];
    if (!c || !d) {
      drift.push({ id, field: null, cache: c ? "present" : "missing", db: d ? "present" : "missing" });
      continue;
    }
    for (const f of CATALOG_FIELDS) if (c[f] !== d[f]) drift.push({ id, field: f, cache: c[f], db: d[f] });
  }
  return drift;
}

// Does `entry` (compiled) allow this legacy/rust pair? The caller has already
// matched the entry's path. Returns { ok: true, differed: [sub-paths] } or
// { ok: false, why }.
export function allowDivergence(entry, legacyVal, rustVal) {
  for (const [side, val] of [["legacy", legacyVal], ["rust", rustVal]]) {
    if (entry.raw[side] === undefined) continue;
    const m = matchPin(entry.raw[side], val);
    if (m) return { ok: false, why: `${side} no longer matches the pinned behavior: ${m}` };
  }
  const differed = [];
  const [ma, mb] = maskAllowed(legacyVal, rustVal, entry.differs, "", differed);
  if (canon(ma) !== canon(mb)) {
    const fd = firstDifference(ma, mb);
    return {
      ok: false,
      why: `differs outside the allowed sub-paths, first at ${fd.p || "(whole value)"}: legacy ${JSON.stringify(fd.a)?.slice(0, 300)} vs rust ${JSON.stringify(fd.b)?.slice(0, 300)}`,
    };
  }
  return { ok: true, differed };
}

// Load an allowlist file for one layer. `prefixes` (for allowed-
// divergences.json) keeps the entries whose path starts with `^<prefix>` for
// one of them, after rejecting entries no layer owns; null keeps every entry
// (errors-allowed.json, keyed by "probe").
export function loadAllowlist(file, { keyField = "path", prefixes = null } = {}) {
  const all = JSON.parse(fs.readFileSync(file, "utf8")).map((raw) => compileAllowEntry(raw, keyField));
  if (!prefixes) return makeAllowlist(all);
  const owned = (e, ps) => ps.some((pre) => e.label.startsWith(`^${pre}`));
  const everyPrefix = Object.values(DIVERGENCE_PREFIXES).flat();
  for (const e of all) {
    if (!owned(e, everyPrefix)) {
      throw new Error(`allowlist entry ${JSON.stringify(e.label)}: path must start with ^ and one of ${everyPrefix.join(" ")}`);
    }
  }
  return makeAllowlist(all.filter((e) => owned(e, prefixes)));
}

export function makeAllowlist(entries) {
  return {
    entries,
    // { entry, differed, rejected } when an entry allows the pair, else
    // { entry: null, rejected }; `rejected` lists the entries whose path
    // matched but whose pins or sub-paths did not, with why
    check(p, legacyVal, rustVal) {
      const rejected = [];
      for (const entry of entries) {
        if (!entry.key.test(p)) continue;
        const v = allowDivergence(entry, legacyVal, rustVal);
        if (v.ok) {
          entry.used++;
          return { entry, differed: v.differed, rejected };
        }
        rejected.push({ entry, why: v.why });
      }
      return { entry: null, rejected };
    },
    // print the entries that allowed nothing; returns how many of them are
    // not flaky (each one fails the layer)
    reportStale(log = console.log) {
      let failing = 0;
      for (const e of entries) {
        if (e.used) continue;
        if (e.raw.flaky) {
          log(`\n[STALE ALLOWLIST, flaky] ${e.label} allowed nothing this run: ${e.raw.flakyReason}`);
        } else {
          failing++;
          log(`\n[STALE ALLOWLIST] ${e.label} allowed nothing this run: drop it, fix its pins, or mark it flaky with a flakyReason`);
        }
      }
      return failing;
    },
  };
}

// Log lines for one compared difference's allowlist verdict (from check()).
export function describeAllowVerdict(verdict) {
  const lines = [];
  if (verdict.entry) {
    const subs = verdict.differed.map((d) => d || "(whole value)").join(", ");
    lines.push(`  allowed by ${verdict.entry.label}; differing sub-paths: ${subs}`);
  }
  for (const { entry, why } of verdict.rejected ?? []) lines.push(`  allowlist entry ${entry.label} does not apply: ${why}`);
  return lines;
}


// ---------------------------------------------------------------------------
// legacy refresh failures caused by another session's cancelled computation
//
// Legacy runs one datalog computation per (app, datalog query) and hands the
// same CompletableFuture to every session that asks for it while it runs
// (reactive/store.clj swap-datalog-cache!). The computation runs under the
// statement tracker and child-vfuture set of the session that started it.
// When that session goes away (on-close cancels its pending handlers) or
// times out, and it was the only registered watcher at that instant, legacy
// cancels the in-flight SQL and child futures (cancel-in-progress-datalog-
// query). A session that joined the same future meanwhile then fails its
// *refresh* although it did nothing: the cancelled statement surfaces as a
// typed `sql-exception` (connection-failure) or `timeout` (57014 query
// canceled), and a cancelled child future / interrupted thread as an untyped
// exception, which handle-uncaught-err answers with a typeless 500 "Yikes".
// instaql-query-reactive! then removes the failed query from the session
// (reactive/query.clj catch -> remove-query!), so that session never refreshes
// it again: every later checkpoint shows it stale while a fresh legacy session
// agrees with rust. Nightly fuzz-perms seed 9 op 73 (2026-11-25, run
// 45620798435) caught the typeless flavour; the typed flavours reproduce
// within a minute against the legacy image with stable subscribers and
// sessions that open, add-query and disconnect while writes land.
//
// Only these exact (type, status, message) shapes, on a *refresh* error, can
// be excused, and only by legacyCancelledRefresh below.
export const LEGACY_CANCELLED_REFRESH_ERRORS = [
  { type: null, status: 500, messagePrefix: "Yikes, something broke on our end!" },
  { type: "sql-exception", status: 500, messagePrefix: "SQL Exception: connection-failure" },
  { type: "timeout", status: 500, messagePrefix: "The query took too long to complete." },
];
export const isLegacyCancelledRefreshError = (err, message) =>
  !!err &&
  typeof message === "string" &&
  LEGACY_CANCELLED_REFRESH_ERRORS.some(
    (k) => (err.type ?? null) === k.type && err.status === k.status && message.startsWith(k.messagePrefix),
  );

// A checkpoint where the only difference is legacy refresh errors of the
// shapes above (plus subscriptions legacy left stale), and rust provably
// missed nothing. Every condition must hold:
//   - rust's refresh errors for each session equal legacy's once the
//     excusable legacy errors are dropped; rust's own errors are never
//     dropped, so a rust 5xx / timeout / deadlock reply still fails;
//   - for a session that got an excused legacy error, every one of rust's
//     subscriptions equals rust's fresh probe of it (the refresh legacy lost
//     reached the rust client);
//   - every subscription where the two sessions differ is one legacy left
//     stale: legacy's fresh probe and rust's fresh probe both equal rust's
//     session (the legacyStale rule);
//   - both sides hold the same subscriptions, and at least one excused error
//     exists (otherwise this is not the shape this rule is for).
// l / r: the checkpoint outcomes ({ i, kind, state: { [s]: { subs,
// refreshErrors } } }); lf / rf: fresh probes ({ [s]: { [key]: answer } });
// messageOf: the error frame's message for a refreshErrors entry.
//
// `excusable(err, message, sessionState)` decides which legacy refresh errors
// the rule may drop; it defaults to the cancelled-computation shapes above. A
// layer can pass another legacy race of the same consequence (the failed
// query is removed from the session), e.g. isLegacyPreloadRaceRefreshError.
export function legacyCancelledRefresh(l, r, lf, rf, messageOf, sessions, excusable = isLegacyCancelledRefreshError) {
  if (!l || !r || l.i !== r.i || l.kind !== "checkpoint" || r.kind !== "checkpoint") return false;
  const same = (a, b) => a !== undefined && b !== undefined && canon(a) === canon(b);
  let excused = 0;
  for (const s of sessions) {
    const ls = l.state?.[s], rs = r.state?.[s];
    if (!ls || !rs) return false;
    const le = ls.refreshErrors ?? [], re = rs.refreshErrors ?? [];
    const kept = le.filter((e) => !excusable(e, messageOf(e), ls));
    if (canon(kept) !== canon(re)) return false;
    const crashed = kept.length !== le.length;
    excused += le.length - kept.length;
    const lkeys = Object.keys(ls.subs ?? {}).sort(), rkeys = Object.keys(rs.subs ?? {}).sort();
    if (canon(lkeys) !== canon(rkeys)) return false;
    for (const key of rkeys) {
      const lv = ls.subs[key], rv = rs.subs[key];
      if (crashed && !same(rf?.[s]?.[key], rv)) return false;
      if (canon(lv) === canon(rv)) continue;
      if (!(same(lf?.[s]?.[key], rv) && same(rf?.[s]?.[key], rv))) return false;
    }
  }
  return excused > 0;
}

// ---------------------------------------------------------------------------
// legacy view-rule failures from its non-snapshot `fields` preload
//
// A query with a `fields` projection only fetches the projected attrs, so
// legacy's permission check re-reads every result entity in full with a
// separate datalog query (db/instaql.clj preload-entity-maps, then entity-map
// falls back to one more query per missing entity). Those reads are separate
// statements outside the query's snapshot: when a transaction deletes a result
// entity between the main query and the preload, the rule sees `data = {}` and
// a rule such as `data.path.startsWith('secret/')` throws CEL's
// OVERLOAD_NOT_FOUND (a null receiver). The refresh answers
// `permission-evaluation-failed` and instaql-query-reactive! removes the query
// from the session (reactive/query.clj catch -> remove-query!), so the client
// keeps its last result for good. Rust runs the query and its permission
// checks in one REPEATABLE READ snapshot (service.rs; docs/PARITY.md "query +
// permission checks share one snapshot"), so it never sees the half-deleted
// entity. Nightly storagefuzz seed 104830 (run 47770264863, periodic-50: an
// upload of `u/rand-...-1.txt` deleted again by the next op while the USER
// session held a `fields` subscription on `$files`).
//
// Only this exact shape is excusable: a refresh error typed
// permission-evaluation-failed / 400 for a *view* rule whose CEL error is
// OVERLOAD_NOT_FOUND, on a session that holds a subscription with a `fields`
// projection on a form keyed by that rule's etype (the only path that re-reads
// entities outside the query; a nested link form is keyed by its label, which
// this predicate can't resolve without attrs, so it is not recognised). The
// caller still requires legacyCancelledRefresh's
// conditions: rust has no such error, rust's session equals its fresh probes,
// and legacy's own fresh probe explains every subscription that differs (a
// rule that really fails on current data fails legacy's fresh probe too).
//
// The same race has a second face. The fallback read of the deleted entity
// goes through send-query-single, whose result carries no `:sql-byte-len`
// (send-query-nested's does), and outside prod (`config/prod?`, the mode of
// the harness's legacy image) the datalog cache's weigher asserts on it
// (reactive/store.clj datalog-query-byte-len). When the read is done before
// the cache has registered it, Caffeine weighs it on the caller's thread and
// the AssertionError replaces the rule's failure: handle-uncaught-err answers
// a typeless 500 "Yikes". Storagefuzz seed 104830 again (push run 52051585645,
// periodic-50). A legacy-only loop of uploads and deletes under that
// subscription (run 52070242795) gave 468 of the 400s and 7 of the 500s, and
// legacy's log has this assertion, thrown from entity-map in the view check,
// behind each of the 7.
//
// The typeless 500 names no rule, so it is excused on other evidence: the
// queries that refresh was recomputing (the frame's original-event
// `instaql-queries`, which the layer stamps as `refreshedQueries`) include one
// with a `fields` projection on a top-level form. Without the stamp, or with
// no such query among them, it is not recognised.
const LEGACY_YIKES = "Yikes, something broke on our end! Sorry about that.";
const hasTopLevelFields = (q) =>
  !!q && typeof q === "object" && !Array.isArray(q) && Object.entries(q).some(([k, form]) => !k.startsWith("$$") && Array.isArray(form?.$?.fields));
const queryHasFieldsOn = (q, etype) => {
  if (!q || typeof q !== "object" || Array.isArray(q)) return false;
  for (const [k, form] of Object.entries(q)) {
    if (k === "$" || k.startsWith("$$") || !form || typeof form !== "object") continue;
    if (k === etype && Array.isArray(form.$?.fields)) return true;
    if (queryHasFieldsOn(form, etype)) return true;
  }
  return false;
};
export function isLegacyPreloadRaceRefreshError(err, sessionState) {
  if (err && (err.type ?? null) === null && err.status === 500 && err.message === LEGACY_YIKES && (err.hint ?? null) === null) {
    return (err.refreshedQueries ?? []).some(hasTopLevelFields);
  }
  if (!err || err.type !== "permission-evaluation-failed" || err.status !== 400) return false;
  const rule = err.hint?.rule;
  if (!Array.isArray(rule) || rule.length !== 2 || rule[1] !== "view") return false;
  if (err.hint?.error?.type !== "OVERLOAD_NOT_FOUND") return false;
  // the queries held when the error arrived (a layer may stamp them as
  // `heldKeys`), not only those still held at the checkpoint: an unsubscribe
  // in between drops the very `fields` query the refresh failed on
  // (storagefuzz seed 105327)
  const keys = [...Object.keys(sessionState?.subs ?? {}), ...(err.heldKeys ?? [])];
  return keys.some((key) => {
    try {
      return queryHasFieldsOn(JSON.parse(key), rule[0]);
    } catch {
      return false;
    }
  });
}

// The page-info flags legacy computes wrongly for a string order. Its
// has-next / has-previous checks that are not the overfetch shortcut re-run
// the page query with the first / last row as cursor (datalog.clj
// add-page-info, has-next-query / has-previous-query :else), but for a
// string order `extract-value-fn` is nil, so add-cursor-comparisons takes
// the string branch and compares against `(->json :cursor-row.sym)`: the
// literal JSON string "cursor-row.sym", not the cursor row's value
// (datalog.clj:2360-2385). The flag then answers whether any row sorts past
// that literal, not past the page. Those branches: has-next when the form
// has `before` or `last`; has-previous unless the form has no after / offset
// / last (constant false) or is `last` + limit without after (overfetch).
// Rows and cursors are unaffected. Returns the flags affected for a form's
// `$` options (empty unless it orders by `stringKey`). Self-test:
// string-order-flags.test.mjs.
export function stringOrderFlagBranches($, stringKey) {
  if (!$?.order || !(stringKey in $.order)) return [];
  const out = [];
  if ($.before || $.last) out.push("has-next-page?");
  const prevConst = !$.after && !($.offset > 0) && !$.last;
  const prevOverfetch = $.last && !$.after;
  if (!prevConst && !prevOverfetch) out.push("has-previous-page?");
  return out;
}

const FLAG_MASK = "<legacy-string-order-flag>";
const maskInfo = (info, $, key) => {
  if (!info || typeof info !== "object") return info;
  const out = { ...info };
  for (const f of stringOrderFlagBranches($, key)) if (typeof out[f] === "boolean") out[f] = FLAG_MASK;
  return out;
};
export const maskStringOrderResult = (v, q, ns, key) => maskResult(v, q, ns, key);
const maskResult = (v, q, ns, key) => {
  const info = v?.["page-info"]?.[ns];
  if (!info) return v;
  return { ...v, "page-info": { ...v["page-info"], [ns]: maskInfo(info, q?.[ns]?.$, key) } };
};

// fuzz-perms `page-subscribe`: a session asks a walk's first page, then
// subscribes to the page that page's real cursor points at. When legacy's
// first page was excused as stale (its shared datalog cache hid rows rust
// served, and its uncached /admin/query of that page agreed with rust's),
// the two servers subscribed to different pages: legacy's key is the form
// its own (stale) cursor led to, rust's the one rust's cursor led to. Like a
// walk's later pages after a stale page, those two subscriptions are not
// compared with each other at later checkpoints (fuzz-perms seed 108291 op
// 94: legacy's page 0 under `size(data.ref('owner.id')) > 0` came back empty
// with no cursor, so it subscribed to page 0 again while rust subscribed to
// the page after entity 18, and 56 checkpoint mismatches followed; the same
// script on a rerun had legacy agree with rust at op 94).
//
// `diverted`: [{ i, session, legacyKey, rustKey }] from those page-subscribe
// ops (a key is null when that side added no subscription). For checkpoint
// outcomes `l` / `r` taken after op `i`, returns copies without the legacy
// key on legacy's side and the rust key on rust's side, each only when the
// other server holds no subscription under that key (a key both hold is an
// ordinary subscription and stays compared). Rust's diverted subscription
// must still equal rust's own fresh probe of it at that checkpoint
// (`rustFresh`: session -> key -> answer), else it stays and fails.
// fuzz-perms checkpoint excuses, judged one subscription at a time. Each of
// fuzz-perms' stale-legacy excuses (a fresh legacy session agreed with rust;
// legacy only omitted rows rust has; legacy's view-rule cache kept an old
// page slot; legacy's uncached /admin/query agreed with rust) is a claim
// about one subscription, but each was only accepted when it explained every
// differing subscription of the checkpoint. Legacy's shared datalog cache
// goes stale per query, so after one link write a checkpoint can hold one
// subscription whose fresh probe already agrees with rust next to another
// whose probe still misses the link (fuzz-perms seeds 108414 op 231, 108494
// op 219, 108500 op 230, 108533 op 418: 4 nightly failures with no other
// difference).
//
// Returns [{ session, key, kind }] naming the excuse of every differing
// subscription, or null when the checkpoints' refresh errors differ, a
// subscription is held by one server only, or any differing subscription has
// no excuse. `excuses`: kind -> (session, key, legacyValue, rustValue) =>
// boolean, tried in order; each one keeps its own conditions (rust's
// session must equal its own fresh probe, and so on).
export function excuseCheckpointSubs(l, r, sessions, excuses) {
  if (l?.kind !== "checkpoint" || r?.kind !== "checkpoint" || l.i !== r.i) return null;
  const out = [];
  for (const s of sessions) {
    const ls = l.state?.[s], rs = r.state?.[s];
    if (canon(ls?.refreshErrors ?? []) !== canon(rs?.refreshErrors ?? [])) return null;
    for (const key of new Set([...Object.keys(ls?.subs ?? {}), ...Object.keys(rs?.subs ?? {})])) {
      const lv = ls?.subs?.[key], rv = rs?.subs?.[key];
      if (canon(lv) === canon(rv)) continue;
      if (lv === undefined || rv === undefined) return null;
      const kind = Object.keys(excuses).find((k) => excuses[k](s, key, lv, rv));
      if (!kind) return null;
      out.push({ session: s, key, kind });
    }
  }
  return out.length ? out : null;
}

export function stripDivertedSubs(l, r, diverted, rustFresh) {
  if (l?.kind !== "checkpoint" || r?.kind !== "checkpoint" || !diverted?.length) return { l, r, stripped: 0 };
  let stripped = 0;
  const ls = structuredClone(l.state ?? {});
  const rs = structuredClone(r.state ?? {});
  for (const d of diverted) {
    if (!(d.i < l.i)) continue;
    const lsubs = ls[d.session]?.subs, rsubs = rs[d.session]?.subs;
    if (!lsubs || !rsubs) continue;
    const lHas = (k) => Object.prototype.hasOwnProperty.call(lsubs, k);
    const rHas = (k) => Object.prototype.hasOwnProperty.call(rsubs, k);
    if (d.legacyKey && lHas(d.legacyKey) && !rHas(d.legacyKey)) {
      delete lsubs[d.legacyKey];
      stripped++;
    }
    if (d.rustKey && rHas(d.rustKey) && !lHas(d.rustKey)) {
      const fresh = rustFresh?.[d.session]?.[d.rustKey];
      if (fresh !== undefined && canon(fresh) === canon(rsubs[d.rustKey])) {
        delete rsubs[d.rustKey];
        stripped++;
      }
    }
  }
  return stripped ? { l: { ...l, state: ls }, r: { ...r, state: rs }, stripped } : { l, r, stripped: 0 };
}

// A paginated form (any of order / limit / first / last / offset / before /
// after: instaql.clj page-info-of-form) keeps one where row per entity:
// legacy's page cte is a SELECT DISTINCT ON (order-val, order-eid) over its
// where ctes (datalog.clj add-page-info), and a disjunction gathers its
// branches as disjoint rows. For an entity matching several branches, which
// row survives is up to legacy's query plan (nothing orders the rows of one
// entity); this server keeps the first. A disjunction is an explicit `or`,
// or one legacy's coercion makes (instaql.clj coerce-where-cond): `$not` /
// `$ne` becomes `{or [[path {$not v}] [prefix {$isNull true}] ...]}` over
// every prefix of the path, the full path included unless its attr is
// indexed; a multi-segment `$isNull: true` one `$isNull` branch per prefix.
// So `{p2: {$not: x}}` on an unindexed p2 matches an entity whose p2 is a
// stored null through both branches: the `$not` row carries the null p2
// triple, the `$isNull` row only the id triple (fuzz-perms seed 108282 op
// 473, where legacy kept the `$isNull` row on every page of a `last` walk).
//
// Returns a triple filter that leaves out, on both servers, the triples only
// such a row carries (a disjunct path's attrs the `fields` leave out, or a
// link hop's triples when the form doesn't nest that link), or null when the
// form has nothing to leave out. A one-segment `$not` / `$ne` is narrower:
// its two branches overlap only on a stored null (a cardinality-one attr
// holding any other value has no `$isNull` match), so only that attr's null
// triple is left out. A link's target ships with the nested form, unless that
// form has a where of its own: the target is then the where row's alone
// unless it matches. Under `owner: {$: {where: {name: "cy"}}}` a name other
// than "cy" is left out (fuzz-perms seed 111770 op 165: `or: [{tnum: {$gt:
// 1}}, {"owner.name": "bob"}]` over an entity matching both, where legacy kept
// the second branch's row and with it the owner's name). Under any other
// nested where every value is. Every entity, its other triples and the
// page-info are still compared.
//   form: the top-level form ({$: {...}, <link>: {...}})
//   pathAttrs: where path -> the attr ids along it ("owner.name" -> [link, name])
//   indexedPaths: where paths whose final attr is indexed
//   link: the label of the one link a nested form can follow
export function pagedDisjunctOnly(form, pathAttrs, indexedPaths, link) {
  const $ = form?.$;
  const paginated = ["order", "limit", "first", "last", "offset", "before", "after"].some((k) => $?.[k] !== undefined);
  if (!$?.where || !paginated) return null;
  const drop = new Set();
  const dropNull = new Set();
  const dropOthers = new Map(); // attr id -> the one value the nested form ships
  const nestedWhere = form[link]?.$?.where;
  const kept = (path, k) => (k === 0 ? !$.fields || $.fields.includes(path.split(".")[0]) : !!form[link] && !nestedWhere);
  const leaveOut = (path, id, k) => {
    if (kept(path, k)) return;
    const shipped = k > 0 ? nestedWhere?.[path.split(".")[k]] : undefined;
    if (typeof shipped === "string" && Object.keys(nestedWhere).length === 1) dropOthers.set(id, shipped);
    else drop.add(id);
  };
  const visit = (where, inOr) => {
    for (const [path, v] of Object.entries(where ?? {})) {
      if (path === "or" || path === "and") {
        if (Array.isArray(v)) v.forEach((branch) => visit(branch, inOr || path === "or"));
        continue;
      }
      const op = v && typeof v === "object" && !Array.isArray(v) ? v : {};
      const not = "$not" in op || "$ne" in op;
      const multi = path.includes(".");
      if (inOr || (multi && (not || op.$isNull === true))) {
        (pathAttrs[path] ?? []).forEach((id, k) => leaveOut(path, id, k));
      } else if (not && !multi && !indexedPaths.includes(path) && !kept(path, 0)) {
        for (const id of pathAttrs[path] ?? []) dropNull.add(id);
      }
    }
  };
  visit($.where, false);
  if (!drop.size && !dropNull.size && !dropOthers.size) return null;
  return (t) =>
    !drop.has(t[1]) && !(dropNull.has(t[1]) && t[2] === null) && !(dropOthers.has(t[1]) && t[2] !== dropOthers.get(t[1]));
}

// Legacy's refresh lists the session's stale queries, then recomputes each one
// (session.clj handle-refresh! -> query.clj instaql-query-reactive! ->
// store.clj bump-instaql-version!, which creates the query when it is
// missing). Refreshes and add-query / remove-query run on different queues
// (session.clj group-key), so a query removed in between is registered again
// and the next add-query of it answers add-query-exists. The stray is a live
// registration: a later write marks it stale like any other, and a refresh
// already past its listing registers it again after the harness removed it
// too, so one removal is not always enough (fuzz-perms seed 7 op 423, run
// 51772757813: twice in a row right after a write).
//
// `first` is the answer to an add-query; while it is add-query-exists and
// `stray` holds, `remove` the query and `ask` again, at most
// STRAY_QUERY_ATTEMPTS times. An add-query-exists that outlives that is
// returned, and compared, as it is.
export const STRAY_QUERY_ATTEMPTS = 3;
export async function reaskStrayQuery(first, { stray, remove, ask }) {
  let reply = first;
  let strays = 0;
  while (stray && reply.op === "add-query-exists" && strays < STRAY_QUERY_ATTEMPTS) {
    strays++;
    await remove();
    reply = await ask();
  }
  return { reply, strays };
}

// An outcome of fuzz-perms (one-shot / walk page `query`, `admin-sse-walk`,
// `checkpoint`) with the flags of stringOrderFlagBranches replaced by a
// marker in namespace `ns`'s page-info; booleans only.
export function maskStringOrderFlags(o, ns, key) {
  if (!o || typeof o !== "object") return o;
  if (o.kind === "query" && o.result) return { ...o, result: maskResult(o.result, o.q, ns, key) };
  if (o.kind === "admin-sse-walk") {
    return {
      ...o,
      pages: o.pages.map((p) => (p["result-meta"]?.["page-info"] ? { ...p, "result-meta": maskResult(p["result-meta"], p.q, ns, key) } : p)),
    };
  }
  if (o.kind === "checkpoint") {
    const state = {};
    for (const [sess, st] of Object.entries(o.state ?? {})) {
      const subs = {};
      for (const [subKey, v] of Object.entries(st.subs ?? {})) {
        let q = null;
        try { q = JSON.parse(subKey); } catch { /* keep as is */ }
        subs[subKey] = q ? maskResult(v, q, ns, key) : v;
      }
      state[sess] = { ...st, subs };
    }
    return { ...o, state };
  }
  return o;
}
