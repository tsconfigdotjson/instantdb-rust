# Differential harness: legacy server vs rust server

Proves wire parity instead of assuming it. Boots the **official
legacy Instant server** (self-hosting images) beside this repo's rust server,
replays byte-identical op scripts against both, and diffs what a client would
compute from each server's frames.

```
./run.sh          # boots the legacy stack, provisions, replays, fuzzes, tears down
KEEP=1 ./run.sh   # keep the legacy stack running afterwards
```

Prerequisites: docker, node ≥ 20, psql, and the rust server already running on
`RUST_URL` (default `http://localhost:8888`) against `RUST_DATABASE_URL`.

### No disk waits in CI

Both Postgres servers of a leg run with `fsync=off` (the legacy stack's
`docker-compose.yml`, a step of the `differential` job for the rust server's).
They are thrown away with the runner, and a runner's disk can stall for
seconds: on scheduled run 49953898886 (webhookfuzz seed 104075) a rust COMMIT
sat past the 5s handler timeout both servers share, while legacy's own
Postgres took 3.7s over one small write in the same seconds. Commit order,
locking and visibility are what they are with fsync on; timeouts and
comparisons are unchanged.

### Parallel legs in CI

CI's `differential` job runs `run.sh` as a fourteen-leg matrix. Each leg boots
its own legacy stack and rust servers and makes its share of the runs, given in
`LAYERS`. The matrix in `ci.yml` has two shares per leg, `pr` and `nightly`,
since the layers' costs scale differently with depth; the table of measured
costs they are balanced on sits above it.

- The `replay` leg has the replay layers with the stream and auth-flow seeds,
  the `dash` leg the dashboard / storage / error routes with the dashboard
  fuzz, and the `storagefuzz` leg the `$files` and CEL-error seeds. The
  sync-table seeds are spread over those legs as filler.
- `perms`, `presence` and `fuzzschema` seeds mostly wait for streams to
  settle, so several at once (`FUZZ_PERMS_JOBS` 4, `FUZZ_PRESENCE_JOBS` 3,
  `FUZZ_SCHEMA_JOBS` 2) take as long as one. A leg gets one full wave of one
  of them (nightly schema legs also carry a presence wave).
- The core fuzz seeds (~35s each, one at a time) and the other short seeds
  fill every leg up to the same total: ~300s of harness work at PR depth,
  ~700s nightly. The fuzz slots are dealt to the legs in turn, one
  more than there are seeds, so the next pinned seed takes the free last slot
  and later ones wrap onto different legs. Deal them again
  when the list has grown enough to matter.

```
LAYERS="schema replay stress" ./run.sh   # only these layers
LAYERS="dash presence:2/4 fuzz:1,5/9" ./run.sh   # dash, every 4th presence seed from the 2nd, 2/9 of the fuzz seeds
LAYERS="fuzz presence race" SHARD=2/3 ./run.sh   # every 3rd seed of each, from the 2nd
LEG=b PINNED_RUNS="fuzz:99=b" LAYERS="storagefuzz" ./run.sh   # storagefuzz plus fuzz seed 99
```

A seeded layer makes one run per seed (`fuzz:42`, `fuzzschema:31`, `perms:7`, `race:1`, …) and
an unseeded layer makes one run, which lands in shard 1. A shard is `k/n`
(every n-th run of the layer, from the k-th) or a list of slots, `k1,k2,.../n`.
`SHARD` applies to every layer; a shard on a `LAYERS` entry, or a
`LAYER_SHARDS` entry (`layer:k/n`, space separated), overrides it for that
layer, so one leg can take, say, the first presence seed and the
third conflicts seed. A `PINNED_RUNS` entry (`<layer>[:<seed>]=<leg>`, space
separated; CI uses none now) moves one run to the leg whose `LEG` names it, whatever that leg's
`LAYERS` / `SHARD` say, and every other leg skips it; the run still counts in
its layer's shard order, so the layer's other runs keep their legs. With `RUNS_DIR` set, a leg lists every run of the full
harness in `$RUNS_DIR/planned` and the runs it made in `$RUNS_DIR/ran`. A
partial run (`LAYERS`, `SHARD`, `LAYER_SHARDS` or `PINNED_RUNS` set) skips the coverage
check. `differential-merge` (check name `differential vs legacy server`)
then runs `legs.sh inventory`, which fails unless every planned run was made
by exactly one leg. That catches a new layer that no leg lists. When every
leg passed, `legs.sh coverage` runs `coverage.mjs --check` on the union of
the legs' coverage records. Without `LAYERS` and `SHARD`, `run.sh` runs
everything and checks coverage itself, as before.

### Scheduled runs and fresh seeds

CI's `schedule` fires four times a day, at 03:17, 09:17, 15:17 and 21:17 UTC
(23:17, 05:17, 11:17 and 17:17 in America/Barbados, UTC-4). GitHub often
starts scheduled runs hours late, so each scheduled run has its own
concurrency group: a late run neither cancels nor waits on the previous one.
The 03:17 run is the full CI, as before. The other three run only
`build rust server`, the differential legs and their merge. The skipped jobs
are lint, audit, tests, SDK suites and docker. Their results don't change on
an unchanged `main`.

Every scheduled run (and a manual run with `nightly`) runs the differential
legs at nightly depth. That means the same rounds, seed counts, concurrency
and 120-minute leg timeout as the old once-a-day nightly. What changed is
which seeds run. A seeded layer runs its pinned regression seeds (the
`FUZZ_*_SEEDS` lists in ci.yml, the same lists a PR runs) plus N fresh seeds
from `FUZZ_FRESH_SEEDS`:

```
FUZZ_FRESH_SEEDS="fuzz:40 perms:12 presence:8 fuzzschema:4 storagefuzz:7 syncfuzz:7
  streamfuzz:5 webhookfuzz:5 authfuzz:7 schemapush:7 dashfuzz:9 celerrors:7
  linkperms:7 race:7"
fresh seeds of a layer = 100000 + FUZZ_SEED_ROTATION*N ... 100000 + FUZZ_SEED_ROTATION*N + N-1
```

CI sets `FUZZ_SEED_ROTATION` to the workflow run number. Each scheduled run
therefore gets seeds no earlier run used, above every pinned seed. All legs
of one run, and a re-run of it, get the same seeds. Pinned + fresh adds up to
the old nightly seed count of every layer, so leg balance and runtime stay
where they were. Outside CI the rotation defaults to the current UTC 6-hour
slot (`date +%s / 21600`). `FUZZ_EXTRA_SEEDS="perms:108115 fuzz:127044"`
appends specific seeds. Seeds already in a layer's list are skipped, so the
inventory never sees a duplicate.

`run.sh` prints the whole seed plan (rotation, every layer's seeds and rounds)
before it boots anything. Each leg's job summary lists the runs it made, with
their results, a local re-run command per run and the run's knobs (every
`FUZZ_*` / `TX_CONFLICT_*` / `LAYERS` / `SHARD` / `LAYER_SHARDS` / `PINNED_RUNS` / `LEG` variable).
The `differential vs legacy server` merge job's summary has the whole run's
seed table, the failed runs and the commands that re-run them.

To reproduce a failing seed:

```
# the exact seed set of scheduled run N (same legs, depth and concurrency)
gh workflow run CI --ref main -f nightly=true -f fuzz_only=true -f seed_rotation=N
# one seed on top of the pinned ones (no fresh seeds of its own)
gh workflow run CI --ref main -f nightly=true -f fuzz_only=true -f seeds="perms:108115"
# locally, with the rust server up (rounds as the summary shows)
LAYERS=perms FUZZ_PERMS_SEEDS=108115 FUZZ_PERMS_ROUNDS=300 ./scripts/differential/run.sh
```

`fuzz_only` skips the non-differential jobs, just like the 09:17/15:17/21:17
runs. Pin a fresh seed that found a bug by adding it to that layer's
`FUZZ_*_SEEDS` list in ci.yml. It then runs on every PR (a replay of its old
rotation doesn't run it twice).

## Pieces

- `docker-compose.yml` — legacy postgres (host :8890), minio (host :9000,
  buckets `instant-bucket` for legacy and `instant-rust-bucket` so the rust
  server can run `STORAGE_BACKEND=s3 S3_ENDPOINT=http://localhost:9000`
  against the same store), and the legacy server (host :8891) from
  `ghcr.io/instantdb`.
- `provision.sh` — creates the same app id + admin token in both servers'
  databases (both run the same legacy schema).
- `scramble-tx-changes.sql` — a test-only trigger function that moves each
  tx's `removed` rows in the rust server's change log (`rust_tx_changes`)
  physically past its `added` rows. CI's differential legs attach it for
  every app right after booting the rust server, so a reader that replays the
  log by ctid / scan order instead of `seq` (webhook `before`, sync-table
  pushes) diverges from legacy on every update instead of only on a busy
  table (issue #129). The file's header has the `psql` line to attach it to a
  local run's database.
- `replay.mjs` — 39-step scenario across init, schemaless transacts, queries
  (nested/paginated/cursor round-trip/aggregate), typed-attr query breadth
  ($gt/$lt/$like/$ilike/$in/$not/$isNull/or/and, typed ordering, offset,
  last, fields projection, dot-paths), authed sessions + permissions (real
  refresh-token init, bind rules, view-rule filtering, $users defaults,
  allowed/denied writes), the error matrix, rooms and presence, sync tables,
  streams, `app-status-changed` pushes with the
  read-only / disabled gates, linked-guest `$users` access after a magic-code
  upgrade, `delete-attr` / `restore-attr` round trips, `request.*` rule
  bindings (origin / x-forwarded-for ride on the upgrade request), `$rateLimits`
  buckets, the system-column / system-entity guards, and the admin SSE
  transports: `POST /admin/subscribe-query` sessions (admin and
  `as-token`-impersonated, object-tree `add-query-ok` / `refresh-ok` with
  `result-meta` page-info compared whole) and the generic `POST /admin/sse` +
  `/admin/sse/push` session driving join-rows queries, transacts and a stream a
  socket subscriber tails (`connectSse` in lib.mjs mirrors the SDK's
  transports); steps 29-34 the cel-java strings /
  math extensions and `getTime` / `timestamp` overloads in binds and every
  rule kind, view + field rules under a `fields` projection, `$isNull` inside
  `or`, link-rule `actions` / `linkedData.ref` / link-on-create and pre-tx
  `data.ref` in update / delete rules, `attrs.allow.create`, the `mode`
  pre-pass messages and tx-step shape specs, the admin presence route with
  re-fetched users and `instance-id`, `resync-table` mismatch checks, and the
  OAuth callback's 400 surfaces + `?test-redirect` page; step 35 the
  browser's SSE fallback transport (`GET` / `POST /runtime/sse`) and
  `POST /runtime/signout`; step 36 the triples a where clause matched under
  `fields` projections, link paths, `or` / `and` / `$not` / `$isNull` and
  view / field rules, step 37 a refresh whose view rule's
  `rateLimit` runs dry (the session's error frame, the unsubscribed query),
  step 38 `data.ref` path multiplicity on converging paths under `size()`
  view rules (repeated owners and terminal blob values, issue #97), step 39
  `debugQuery` / `debugTransact` under `rules-override` (issue #191): saved
  and overriding rules that disagree, linked and where-matched entities, field
  rules, pages, projections, `$rateLimits`, with `check-results` and `result`
  compared whole.
  `inferred-types` on
  attrs is compared for real (it used to be normalized away). Frames are folded into the
  **client-visible projection** (exactly what `Reactor.js`/`SyncTable.ts`/
  `Stream.ts` read, with volatile server-chosen values normalized) and must
  match byte-for-byte. Key sets per op are compared raw. Remaining diffs must
  be listed in `allowed-divergences.json` with a client-code citation and the
  exact sub-paths and pinned values they allow (see Allowlists below), and the
  run fails on anything unlisted. `DUMP_STEPS=<name,...>` prints the folded
  frames of a step per server; `DUMP_OPS=1` prints the raw op sequence per
  step and connection (which queries a `refresh-ok` recomputed, whether it
  carried attrs) — the quickest way to see why one server refreshed a session
  the other did not.
- `dash.mjs` — the `/dash/*` routes `instant-cli` uses: schema
  pull, `schema/steps/apply` with the exact add-attr + unique/index/required/
  check-data-type job steps `@instantdb/platform` emits, indexing-job polling
  (every job type's success and error path — too-large values,
  duplicate values, invalid / date type checks, required with nulls, the
  `remove-*` jobs — with job stages, error codes, samples and estimates
  compared, and the pulled attrs checked for lingering in-flight markers)
  (completed and errored jobs with their invalid-data samples), server-side
  `schema/push/{plan,apply}`, perms pull, rules push (valid, unchanged and
  invalid rules), the auth/param error matrix, and the HTTP side of the admin
  SSE routes (auth / query / push-envelope errors, `session-missing` and
  `member-missing` against a live session), and — with `DASH_USER_TOKEN`
  (a dashboard refresh token `provision.sh` seeds on both servers for the
  app's creator) — the CLI's app / info / claim / auth / email routes:
  `/dash/me`, `/dash`, app create / get / delete, orgs, OAuth
  providers / clients / redirect origins and the `/auth` summary, email
  templates and status, direct indexing-job creation with its validation
  matrix, ephemeral apps and `claim`. Responses are folded to
  what the CLI reads (server-chosen ids, timestamps and CEL diagnostics
  normalized) and must match. `node dash.mjs <app> <token> [<app2> <token2>]`.
- `storage.mjs` — the storage surface: every `db.storage.*`
  admin route and browser `StorageAPI` route (uploads with / without
  metadata headers, the `create`/`delete`/`view` rules for refresh-token
  and impersonated callers, single and bulk deletes, the deprecated
  signed-upload-url / consume / signed-download-url / list flows), `$files`
  over `/admin/query` (fields projections, where, order) and over the socket
  (admin + rule-filtered), path replacement, and `$files` writes through
  transact (system-column guards with legacy's vectorized `input`). Every
  download URL is fetched and compared by what a browser receives (status,
  bytes, content-type, content-disposition, cache-control). When the rust
  server runs `STORAGE_BACKEND=s3` the presigned URL shape (key layout,
  SigV4 params, day-bucketed date, 7-day expiry, `response-cache-control`)
  is compared with legacy's too; on the other backends rust proxies through
  `/storage/serve` and only the fetched content is compared.
  `node storage.mjs <app> <token>`.
- `fuzz.mjs` — seeded random tx-steps + queries over the whole client
  grammar replayed on both servers; asserts per-server invariants
  (monotonic tx-ids) and cross-server equality of every transact outcome,
  query result and error type, slot by slot. The grammar:
  - tx-steps: every op incl. `mode`, schema churn and malformed steps;
    lookup refs (`[attr-id, value]` on a unique attr) as a step's entity
    (add / deep-merge / retract / delete, a rename through the lookup, on
    the `id` attr and on others, matching an entity or not) and as a
    link's value (one that matches nothing fails the tx);
  - typed, indexed attrs of every checked data type: `number`, `string`,
    `date` (epoch ms, ISO-8601 with `Z`, an offset, no zone, a space for the
    `T`, date-only, `Date.toUTCString()`) and `boolean`, plus checked-type
    violations of each;
  - links of cardinality one (`fuzz.owner`), many (`fuzz.tags`) and
    one-to-one (`fuzz.profile`, a unique ref), linked and unlinked by id or
    lookup, their targets deleted and recreated, queried nested in both
    directions and from every namespace;
  - every where operator (on dates: comparisons with the same input shapes
    plus `Date.toLocaleString()`, `now` and strings neither server parses;
    equality, `$in` (with `null`), `$ne` / `$not`, `$isNull`; on booleans the
    same plus refused strings and `$like`), dotted link paths of one to
    three hops through every link kind, `or` / `and`;
  - generated page walks over `limit`, `offset`, `first` / `after` and
    `last` / `before`: each page's real `pageInfo` cursor is fed into the
    next request until that page says there is no next (or previous) page.
    Walks order by `serverCreatedAt` and by every indexed typed attr in both
    directions, including an extra typed attr with duplicate values, explicit
    nulls and missing triples so ties and null/missing placement are paged.
    A string-order walk stops after its first page because legacy's page flags
    there hit the result exception below; every other typed order follows its
    real cursors. The paged form also carries generated where clauses and
    nested links.
    Every page's full result and its whole page-info
    (`start-cursor`/`end-cursor`/`has-next-page?`/`has-previous-page?`) are
    compared; only the server-local timestamp in a cursor and server-chosen
    ids are normalized, while the order value itself stays raw (it can be an
    epoch-ms date). The walks also probe `afterInclusive` / `beforeInclusive`
    from a real boundary cursor, and the random queries use limit / offset /
    first / last / order / fields / nested links and `$$ruleParams`.
  The eight `fuzz` entities start out typed and linked through all three
  links. An entity a lookup creates on a non-`id` attr gets an id each server picks
  (`<uuid>` in the comparison), so those creations only happen in the
  `tag` / `profile` namespaces, which are never paged by creation time.
  Besides most transacts committing and the final read holding data, the
  success floor asks each new grammar feature (date, bool, tags, profile,
  lookup, hops) used often enough for at least one committed transact and
  one query answered with data (`grammar floor:` in the log). Random churn
  can delete or unlink every entity a generated hop path would match, so the
  script ends by re-creating one owner, tag and entity with a known chain and
  reading it through a three-segment `owner.items.tstr` path; that keeps the
  `hops` floor on a real result instead of tripping when all its queries
  happened to hit empty data (seed 31255). Page-walk
  features carry their own floor: once a seed makes enough walks, every
  modifier (`limit` / `offset` / `first` / `last`), cursor direction
  (`after` / `before`), inclusive flag, where clause, nested form, order kind
  (`serverCreatedAt`, typed, ties, nulls) and direction must have been
  requested at least twice and answered with data.
  **Named exceptions** (`EXCEPTIONS` in fuzz.mjs) each match one op shape
  and pin both servers' replies whole; hits are logged as `exception
  <name>: N`. `date-comparison-with-boolean`: a boolean bound on a `date`
  attr (`{tdate: {$gt: true}}`) crashes legacy's coercion `case`
  (attr_pat.clj:308-317) into a typeless 500, and this server answers 400
  `validation-failed`. `lookup-rename-or-unique-violation`: a tx that both
  renames an entity its lookup creates and writes a value another row of
  the same INSERT holds fails on legacy with whichever row Postgres reaches
  first (the created entity's id is random), `record-not-unique` or the
  `lookup` refusal; this server always refuses the rename first, and its
  message is pinned. `lookup-created-entity-deleted-in-same-tx`: an
  `id`-attr lookup creates an entity that a later `delete-entity` in the
  same tx removes; legacy's post-create checks fetch the lookups back after
  the writes, can no longer resolve it, and refuse the tx with
  "Could not find the entity for this lookup", while this server commits
  the create and delete (same final state). That is the post-create lookup
  bug documented in docs/PARITY.md, so the exception pins legacy's refusal
  and this server's `tx: ok` instead of copying it. Every seed appends that
  create-then-delete tx as a fixed regression and makes the run fail unless
  the exception fires; it also appends a truly missing link-value lookup
  (without a same-tx create/delete) as a negative control, which must stay
  a strict two-sided validation error and must not be covered by the
  exception. The same shape with unrelated writes (nightly seed 32063) has
  its own `lookup-created-entity-deleted-with-other-writes` exception: legacy
  rolls the whole tx back while this server commits every step. It records the
  exact entity ids the matched tx wrote or deleted by direct id or `id`-attr
  lookup; later reads are compared with only those entities' triples masked,
  so changed values and page membership/order shifts from the rollback are
  accepted while every other entity, query shape and error stays strict. A
  non-id lookup step (seed 31299's 400-round shape) names no entity
  statically, so the harness resolves it with a where query on each server
  right before the tx; its target is masked too only when both servers
  resolved it to the same scenario-chosen entity (nightly seed 32446: tx140
  deep-merged `profile[lookup('handle', 'h0')].bio`, legacy rolled it back,
  and a nested page walk at slot 177 read the bio Rust had committed). An
  unresolved lookup masks nothing and later reads stay strict. The generator
  keeps producing both the pure and mixed shapes, and every seed appends a
  fixed mixed regression with an unrelated write and a non-id lookup step,
  plus seed 32446's shape: an `id`-attr lookup that creates a fresh entity
  the tx deletes, next to a deep-merge through the helper's handle lookup,
  followed by a read of the helper. The run fails unless that tx hits the
  exception, the helper resolves and is masked, and the read still shows
  legacy without the bio and this server with it. The tx may also delete
  other entities by direct id (nightly seed 131903's tx 393 deletes fuzz
  #27): legacy keeps those rows, so they are masked like its other writes and
  count as movers of every window over their namespace. A delete takes the
  links to its entity with it, so those links are cut on both sides too, and
  a nested row only one side returned is cut when nothing but a cut link
  reaches it (`cutRolledBack`; nightly seed 132263: #22's link to the deleted
  profile #39, and tag #34 under #23). A root of the query is never cut that
  way.
  Such a write can also move a page's cursor without changing its rows:
  nightly seed 138927's tx 208 set #22's `tnum` from 1 to 7, and at slot 232
  both servers returned #22, #27 and #26, starting at #22 on legacy and at #27
  here. `rolledBackCursorShift` accepts differing cursors on a `tnum`,
  `tpage`, `tbool` or `tdate` walk only when one of the two names an entity a
  rolled-back tx wrote an order or where attr of (or deleted), and each
  server's cursor is the first or last row of its own page by its own values
  (`cutRolledBackCursors`); the rest of the walk, page flags included, must
  match under the usual mask. Every seed appends the shape as a fixed
  regression, which must start at the written row on legacy and at the row
  tied with its old value here.
  A later write can depend on what such a tx left behind: nightly seed
  134286's tx 187 also linked #23 to profile #37 through the unique `profile`
  link, so tx 249, which links #26 to #37, commits on legacy and is
  `record-not-unique` here. `unique-value-held-by-rolled-back-write` accepts
  that pair of replies only when this server's message names a value a
  recorded rolled-back tx gave to another entity and no step this server
  committed since may have released (`rolledBackClaims`); legacy's writes of
  the refused tx are then masked like the rolled-back ones. The opposite pair
  (legacy refuses, this server commits) still fails. Every seed appends the
  shape as a fixed regression, whose read must show the profile linked from
  the claimant on legacy and from the holder here.
  The shape matcher, the leaf pinning and the admin projection check below
  live in `fuzz-exceptions.mjs`, pinned by `fuzz-exceptions.test.mjs`.
  Two more fixed mixed-invalid batches cover nightly seed 31255:
  a batch with an unknown attr and a missing link-value lookup may make
  legacy raise the attr `sql-raise` instead of the lookup error, depending
  on its insert plan, while this server always answers the lookup. The
  named exception `unknown-attr-vs-missing-lookup-precedence` pins only that
  exact attr raise (naming one of the batch's unknown attrs) against the
  lookup error; the fixed controls also accept legacy choosing the lookup
  itself on both servers. A missing lookup without an unknown attr remains
  the strict negative control above. Error messages ride along
  non-enumerable: mismatch reports print them, comparisons ignore them.
  **Result exceptions** (`RESULT_EXCEPTIONS` in fuzz.mjs, plus the
  stale-retract handler below) keep documented legacy defects from failing a
  comparison without loosening it. Each matches one op shape, allows only
  named sub-paths or the stale triples described below, and requires every
  differing leaf to be one of the pinned value pairs; the rest of the page is
  still compared. `string-order-page-info-flags`: for a string order
  (`fuzz.tstr` or `tag.label`) legacy orders by the raw jsonb value without a
  `NULLS` clause, while its cursor comparisons treat a null cursor like SQL
  `NULL`; its `has-next-page?` / `has-previous-page?` then disagree with the
  page it returned. Its non-overfetch has-next / has-previous re-query
  (has-next with `before` / `last`, has-previous with `after` / offset)
  also compares string values against the literal `"cursor-row.sym"`
  (`->json` of the cursor-row keyword, datalog.clj:2360-2385). The rows and
  cursors match this server, and the exception pins the legacy/rust boolean
  pair (true/false or false/true). fuzz-perms applies the same exception to
  exactly those flags of those branches (`stringFlagBranches`). The pinned
  flags are taken out first and whatever else differs on that page goes
  through the other checks, so a page can carry this defect and a rolled-back
  entity at once (nightly seed 131915 slot 348).
  `admin-fields-hide-links` (the admin `/admin/query` mirror): legacy joins a
  nested form to its parent's `fields` rows, so an entity with no `id` triple
  and none of the projected attrs loses its nested links (nightly seed 131924
  op 330: `{owner: null}` for an entity matched through that owner). Every
  mirrored query with `fields` and nested links is also asked without the
  `fields`; the exception needs legacy's object to hold only empty links, and
  this server's links to equal an id-less entity's links in legacy's own
  answer without the projection. fuzz-perms applies the same exception to an
  admin session's socket results (see its section).
  `legacy-stale-retract-after-deep-merge`: legacy hashes `value_md5` from
  the raw client JSON on add / retract but from canonical jsonb text after
  a deep-merge, so retracting the same object value leaves the merged triple
  behind (nightly seed 32047). Repeated retracts of that value also miss, and
  later deep-merges build on the stale object (seed 32139). This server uses
  the canonical hash on every write and removes it. The exception accepts only
  result differences confined to `(entity, attr)` pairs whose latest write
  before the query is such a retract, with only repeated retracts between the
  originating deep-merge (possibly in the same tx) and it, and only
  deep-merges after it. It recomputes the expected value on both sides by
  applying those deep-merges to the stale base (legacy) or an absent triple
  (rust); every other triple, page shape, page-info and error stays strict.
  Every seed appends the shape with two identical retracts as a fixed
  regression and deletes the entity afterwards so the final tables agree.
  Not generated: a link whose value lookup names the entity an eid lookup of
  the same tx creates. Legacy refuses it ("Could not find the entity for
  this lookup", a post-create check bug listed in docs/PARITY.md) and this
  server links it, after which the two states would differ for the rest of
  the seed. The id-attr lookup + delete shape is still generated in both its
  pure and mixed forms; the exceptions above cover the lookup refusal and the
  mixed form's rolled-back entities.
  **Admin SDK HTTP coverage rides every fuzz seed** (no extra seed or CI leg,
  so the leg inventory and the coverage baseline are unchanged). With the
  plain app admin token (no impersonation) the same generated queries are
  also sent to `POST /admin/query`, with `inference?` both true and false,
  and every page of a generated page walk is re-asked over the admin route
  with that server's own socket cursor. Generated top-level `or` and
  `aggregate` queries stay on the socket route: legacy's object tree exposes
  only the plan-chosen `or` where row and loses an aggregate count, while the
  socket comparison recovers both from join-rows (the fixed admin queries
  still cover `or`, `and` and the rest of the where grammar); the existing
  `date-comparison-with-boolean` 500 shape also stays on the socket route, as
  do nested forms that walk a link back to an ancestor namespace (legacy
  returns an empty reverse form there; the fixed phase still covers one-level
  reverse links) and forms whose dotted where path is also nested (legacy's
  object tree returns the nested form empty; the fixed queries cover the path
  and the nested link separately). On a seed where
  one of the documented socket result exceptions fired, admin mirrors after
  that slot are skipped for that seed because the two databases themselves
  differ there; the fixed admin phase runs before the churn and is always
  compared. Compared: HTTP status, the error
  body fields `InstantAPIError` reads (`type`, `message`, `hint`, and the key
  set), and the admin object tree (legacy `query-post` returns
  `instaql-nodes->object-tree` verbatim; nested arrays are sorted by
  server-created-at / id (both servers' tie-break), an unordered top-level
  array is sorted because its default tie-break is not part of the contract,
  and an explicit `order` is compared raw). The first two page walks also run over
  `POST /admin/subscribe-query`, feeding each page's real
  `result-meta.page-info` cursor into the next session and comparing the
  object tree plus the whole result-meta: this is the only admin HTTP surface
  that exposes page-info (legacy `query-post` has none; the one-shot SDK
  `query()` therefore cannot walk cursors). Right after the seed data (and
  before the random churn) a seeded admin phase drives `/admin/transact` with
  the SDK's op grammar — create /
  update / merge / link / unlink / delete / ruleParams, lookup strings
  (`lookup__...`), `[attr, value]` pairs and single-key objects, links of
  every cardinality in both directions, typed date shapes / booleans /
  checked-type violations, `throw-on-missing-attrs?` true and false, a
  missing-attr auto-create whose entity is deleted again, malformed steps and
  raw client tx-steps (legacy's route takes the admin `::ops` spec, so those
  are a validation error) — then admin queries over the where grammar,
  one-to-three-hop paths, fields, order / limit / offset / first / last,
  `$isNull`, an inferred empty singular link (`null`, not a missing key), and
  an admin `$aggregate` (legacy's object tree returns `[]` for it, this
  server `{count}`; the narrow `admin-object-tree-aggregate` exception pins
  both while the socket fuzz compares the count itself).
  Only server-chosen ids, tx ids, dates-as-values (kept raw) and timestamps
  are normalized. The phase
  adds a few dozen HTTP round trips and at most two short SSE page walks per
  seed; the fuzz layer still plans one run per seed, so `legs.sh inventory`
  and the CI matrix do not change.
  **Value-edge battery** (`value-edges.mjs`, after the main script on every
  seed, on its own `vedge` / `vedgex` namespaces and its own PRNG stream, so
  the main script's trajectory is untouched): extreme values written and read
  through the socket (transact, add-query, the settled state of four live
  subscriptions, cursor page walks over every typed order) and through
  `/admin/transact` / `/admin/query`, compared **at the wire level**. Every
  frame and HTTP body is re-parsed with each number's source text (JSON.parse
  source access), so integer tokens compare exactly (2^64 + 1, 30-digit
  integers), float tokens compare as the double a client reads (`4.9E-324`
  and `5e-324` are one value) and integer vs float token kind is compared too
  (`5` vs `5.0`, what a Python / Go / Java client decodes); strings compare by
  code unit and json objects by member order (up to 8 members; past 8 by
  key set and values, since legacy's hash-map iteration order is not
  reproduced, docs/PARITY.md). Pools: numbers (`-0`, `0.1 +
  0.2`, 1e-7 / 1e21 boundaries, 2^53 +- 1, 2^63 +- 1, MAX_VALUE, subnormals,
  `5.0`, `1E2`, `1e-400`, 36-digit decimals, raw-only tokens spliced into
  the frame text), strings (empty, 5000 chars, controls, NUL, lone and paired
  surrogates, combining marks, RTL, ZWJ emoji, number / date / uuid-like
  text), `$like` / `$ilike` patterns with `%` `_` `\` and non-ASCII folding,
  dates (epoch extremes, fractional epoch ms, ISO offsets / fractions /
  extended years, the strings legacy's java.time parsers accept or refuse),
  json shapes (deep nesting, duplicate keys, 10 / 20-key objects, null vs
  missing), booleans / nulls typed and untyped, unique lookups by edge
  values, and inputs a JSON reader may refuse (lone surrogates, nesting past
  128 / 1000 levels, `+-1e400`), each on a fresh connection. The fixed
  per-value probes are split into 8 slices and a seed runs slice `seed % 8`
  (the PR seed list covers all eight; `VEDGE_SLICES=1` runs every slice), so
  a seed adds a few hundred probes. A short list of where values legacy's
  spec refuses (`$in` lists holding objects / arrays, a `$in` that is no
  array, several bad operators) and date `$in` lists legacy's array encoding
  can't bind (years 0, 10000, -271821, `infinity`, both ends of the long range)
  runs on every seed,
  unsharded, and so do overwrites that only change a number's token kind
  (`-0.0` then `-0`, `5.0` then `5`, also nested, merged and on a unique attr),
  read back by query, admin query, page cursor and a live subscription.
  Socket reads go through a read barrier:
  a read whose add-query-ok `processed-tx-id` is behind the newest tx-id a
  socket or admin transact of the battery got back is asked again (legacy's
  `/admin/transact` answers before its invalidator evicts the shared query
  cache, so a read right after it can get the cached pre-write page; this
  server's watermark is `max(tx-id)` and never lags); every seed ends with an
  admin write just before the final read of sub 0's query. The settled
  subscriptions are read a quiet window after that write, a longer one if their
  socket got no refresh at its tx (`settleSubs`; a quiet socket alone can
  predate the write, seed 137220).
  Each settled subscription must equal a
  fresh query of it and the same page asked one row longer (a query no
  session asked before, so no server cache can answer it). Named
  exceptions (`VALUE_EXCEPTIONS`, docs/PARITY.md) cover only the deliberate
  divergences: nesting past 128 levels, a typed number past the double
  range, the hostile namespace's kept / refused values, legacy's 500 on an
  admin date order or a page cursor over a stored date its parser can't
  read, pre-1582 date bounds and page cursors (legacy's Julian-calendar
  Timestamp binding), a `now` page cursor or admin order (legacy's JVM
  clock), a date `$in` holding a year outside 1-9999 (legacy's array
  encoding; this server answers, or gives a single bound's
  datetime-field-overflow for an instant past Postgres' range), a boolean
  date bound (legacy's crash), the coerced-query hint form (its errors'
  `expected` and `in` from the operator on must still agree), an unknown where operator, legacy's
  hash-order tie between `0` and `0.0` in an admin order, a legacy
  subscription page its shared query cache left stale (only when legacy's
  uncached page agrees with rust), and a legacy live result that differs
  from legacy's own fresh read (only when rust's session equals that read),
  and both at once on one page: nulls the session kept for a stored zero or
  `""` (Clojure hashes them like nil, so no refresh is sent) while the cached
  page is stale by a date string legacy can't parse (seeds 132410 and 138745);
  a fixed-probe exception that stops firing fails the seed, counted only on
  a seed whose slice holds its probe. Legacy's refresh can register a removed
  query again, so a socket read answered `add-query-exists` on legacy for a
  query its connection does not hold removes it and asks again, at most three
  times (seed 2, run 49764685297; `value-edges.test.mjs`). A mismatching
  subscription report also prints what legacy's own fresh and uncached reads
  hold.
  `node fuzz.mjs <app> <app> <token> [seed] [rounds]`. Every PR and push
  runs fifty-four seeds at 400 rounds (42, 99, the nightly's original 1-10
  and the regression seeds 31201, 31255, 31299, 31586, 31642, 32047, 32063,
  32139, 32141, 32446, the value-edge `$in` seeds 32741, 32747, 32755,
  32756, 32758 and 32759, 128235, 128258, 128362, 128465 and 129233, and the value-edge seeds 130167, 130175, 130199, 130211, 130234, 130235, 130445, 130457, 130463 and 131581, and 131903, 131915, 131924, 132259, 132263, 132410, 134286, 135073, 137220, 138745 and 138927); the nightly (`schedule` in ci.yml, or a manual run with
  the `nightly` input) runs the same seeds at 400 rounds plus 40 fresh seeds
  (`FUZZ_FRESH_SEEDS` `fuzz:40`, see "Scheduled runs and fresh seeds").
  `run.sh` runs every seed and lists the failing ones at the end.
- `fuzz-schema.mjs` — seeded **schema evolution** interleaved with data and
  subscriptions, which no other layer generates. A fixed catalog plus
  seed-chosen values drives inline `add-attr` (blob and ref, forward and
  reverse identities, cardinality one/many, unique, indexed, checked data
  types, required), data writes before and after every change, `update-attr`
  flag flips (index / unique on and off with and without existing duplicates,
  checked-type changes over existing data, required on populated and
  incomplete namespaces) and renames (blob and both link identities),
  `delete-attr` soft deletes and `restore-attr`; the 2/12 seeds and extra
  rounds add more seeded writes, flag flips, queries and subscription churn.
  A link is added, renamed, deleted and restored; an indexed attr is deleted
  and restored (restore drops the index); unknown attr ids are no-ops; a
  non-admin session adds attrs and writes data but has its update / delete /
  restore attempts compared as `permission-denied`. Every transact outcome is
  compared including the complete error envelope (status, type, message,
  hint); one-shot queries on the mutated attrs compare where / order /
  pagination (each server's own page cursors are fed back page by page) and
  full results; long-lived subscriptions are folded at settled checkpoints
  and compared with the refresh errors; attrs are folded from `init-ok` and
  `refresh-ok` and compared as the client's attr map, with a fresh `init-ok`
  probe at every checkpoint. A legacy session whose cache/refresh has not
  caught up is accepted only when a fresh legacy probe agrees with both the
  rust session and the rust fresh probe (the same stale-session rule
  fuzz-perms uses); every other difference, including a stale rust session,
  still fails. An `update-attr` `unique?` flip over several already-duplicated
  values reports whichever duplicate Postgres reaches first; that choice
  changes between runs on both servers, so for that op shape the layer keeps
  the error envelope, type, attr id, etype and label and masks only the
  chosen value (seed 34's body/label and seeds 36/41's dynIdx picks vary).
  A query removed while a legacy refresh is recomputing it can be
  re-registered by the refresh, so a later add-query answers
  `add-query-exists`; that is the same legacy race fuzz-perms handles, so
  the layer removes the stray query and asks again. An attr's first
  inferred type reaches a session only through a refresh that reads the
  catalog after the first write landed: the attr insert refreshes every
  session, but the later inferred-types attrs-row update (and any flag flip)
  only reaches sessions whose query topics name the attr. Two sets of attrs are
  never named by any subscription the layer holds and are written right after
  their add-attr: the six the seed-link-target transact types at once (`id`
  plus `schowner.name` / `schtag.label` / `schprofile.handle`; seeds 33, 34,
  42) and the cardinality-many `sch.dynMany` (not in the `{sch: {}}`
  entity fetch, which legacy limits to card-one attrs; seed 42 nightly saw
  rust `null` / legacy `["number"]`, seed 35 the reverse). Their
  inferred-types field is masked only when exactly one side is `null`, the
  other is an observed type list, and both servers' fresh-session probes at
  that checkpoint carry the same non-null list containing it (so a server
  that never recorded the type still fails); every other attr,
  field and session still has to match
  (`inferredTypeRaceView` in lib.mjs, pinned by `inferred-race.test.mjs`). Admin-gated schema
  mutations run on the admin session; inline add-attr and data transacts use
  both sessions. Raw `update-attr` checked-type changes are no-ops in legacy
  and here (they go through indexing jobs instead), and the layer pins that
  instead of applying a type unchecked.
  A `date` value rewritten to the same instant in another encoding (an ISO
  string, then the same instant in epoch ms) is "unchanged" to legacy's
  invalidator (topics.clj compares parse-v'd values), so its shared datalog
  cache keeps the old encoding for every session and one-shot read of a
  subscribed query (nightly seed 102763 i=386). A one-shot query of a query
  some session holds also records a cache-bypassing probe on each server
  (not compared itself); a difference is accepted only when both probes
  equal rust's result and every differing slot is one entity's date attr
  holding two encodings of one instant (`sameInstantDateCache`, docs/PARITY.md).
  Legacy is stale only if the previous write's refresh re-filled the cache
  entry before the rewrite committed (a lagging refresh reads the rewritten
  row: seed 103143), so the fixed rewrite waits on an `await-held` barrier
  (every session holding `{sch: {}}` shows the ISO value, up to 20s, compared
  on both servers); the `{sch: {}}` read right after it hits the exception on
  every seed, and the seed fails if it stops doing so.
  After every transact with a schema step, each server's cached catalog (a
  fresh `init-ok`, the same per-app cache its transactions read) is compared
  with its own `attrs` rows over psql (identity, value type, cardinality,
  unique / indexed / required, checked type, on-delete; not inferred-types)
  before the next op runs. Legacy can keep a pre-commit catalog cached
  indefinitely: its WAL reader evicts when it decodes the attrs change, but
  Postgres lets logical decoding see a commit before it is visible to other
  snapshots, and a load in that gap re-caches the old rows. Main push run
  46432478425, seed 42: `sch.complete` stayed not required in legacy's cache,
  so "retract required (must fail)" committed on legacy only. When legacy's
  cache drifts, the layer logs it, evicts it the way legacy's next attrs
  change would (a no-op `UPDATE attrs` row, which the WAL reader evicts on
  and the invalidator ignores) and waits until the cache matches (at most
  5 s, else the seed fails). Counted as `stale legacy attr caches evicted`.
  A drift on rust is a mismatch (`fuzzschema:attr-cache/<op>`). Helpers
  `attrCacheDrift` / `catalogFromAttrs` / `catalogFromDb` in lib.mjs, pinned
  by `attr-cache-stale.test.mjs`.
  A legacy session behind its own database at a checkpoint is accepted when
  every differing part equals rust's session in a fresh session of each
  server (`legacyStaleState` in lib.mjs, pinned by `stale-session.test.mjs`).
  Attrs are judged field by field, because a refresh that fails delivers no
  attrs on either server: "score index off" invalidates the held
  score-ordered query, so both sessions keep the old index flag there.
  Scheduled run 51483219872, seed 36: legacy had also lost the refresh of the
  `sch.dup` unique? flip before it (a race in its re-subscription, see
  docs/PARITY.md), and the whole-map comparison refused that. A field both
  sessions hold back is accepted only when both catalogs agree on it and the
  session's last refresh failed on both servers. The race can't be forced, so
  every seed also judges that checkpoint as if legacy (accepted) or rust
  (refused) had kept the old `sch.dup` flag. A checkpoint that fails prints
  which part was not legacy staleness.
  Client versions: legacy gates what a refresh-ok carries on the
  `@instantdb/core` version sent in `init` (session.clj:102-115, :500-533).
  Every seed runs one session as a skip-attrs client (core > 0.20.4: `attrs`
  only when they changed) and the other as a full-attrs client (`attrs` on
  every refresh-ok), by seed parity, with the exact init shape picked from the
  seed on its own PRNG stream (`CLIENT_VERSIONS`: `v0.21.0`, `v1.0.66`,
  `0.20.5`, `v0.20.4-dev` against no `versions` key, `{}`, a null / react-only
  / string map, `v0.20.4`, `v0.17.5`, a `v1.0.66-beta.0` prerelease tag,
  `vv1.0.66`, `1.0.66.1`; legacy's semver accepts only `v?N.N.N` with an
  optional `-dev`, which sorts above the release). So every flag flip,
  inferred-type growth and schema change reaches both client models, whose
  folded attrs are compared at each checkpoint. On top, the set of refresh-ok
  key sets each session received is compared (with / without `attrs`), and
  both servers must keep legacy's contract: a full-attrs client's refresh-ok
  always carries `attrs`, and a skip-attrs client's refresh-ok without a
  changed computation carries them (any breach fails the seed). The one
  deliberate divergence, legacy's empty attrs-unchanged refresh-ok to a
  full-attrs client whenever one of its queries is stale, changes nothing in
  the client model; it is counted per server and logged, never compared.
  `node fuzz-schema.mjs <app> <app> <token> [seed] [rounds]`; seeds 31-32 at
  200 rounds per PR plus the nightly regression seeds 33, 34, 36, 37, 41 and 42
  (`FUZZ_SCHEMA_SEEDS` / `FUZZ_SCHEMA_ROUNDS`), 12 seeds at 350 nightly,
  two at a time with `FUZZ_SCHEMA_JOBS` when a leg carries two.
- `fuzz-perms.mjs` — the same grammar under **generated permission rules**
  (view / create / update / delete per namespace, binds, field rules,
  `ruleParams`, and auth / `data.ref` / `auth.ref` / `request.*`
  expressions) driven by four concurrent sessions: a guest, two signed-in
  users and an admin. Compared: every transact outcome and one-shot query
  result per session; at settled checkpoints, each session's folded
  subscription state (what the client computes from its `add-query-ok` /
  `refresh-ok` frames) and the refresh errors it received; bursts of
  transacts from several sessions at once (disjoint entities, so the outcome
  can't depend on their order; queries don't order by `serverCreatedAt`,
  whose order across concurrent transacts is arbitrary) and transact /
  add-query / transact on one session sent without waiting (the per-session
  scheduler). The same rules and data also drive the admin SDK's
  **impersonated HTTP path** every few rounds and at the end: `/admin/query`
  and `/admin/transact` as `as-guest`, `as-email` and `as-token`, compared
  by status, error type + message, object-tree result (nested links,
  `fields`, where paths, order/limit, `$$ruleParams`) and transact outcome.
  Both transports carry the same `Origin` / `X-Forwarded-For` headers so
  `request.origin` / `request.ip` rules are exercised. Every seed carries at
  least one **field rule** (`fields.p3` / `fields.tstr` / the `owner` link
  label / `pzowner.fields.name`), queried with projections, nested links and
  where clauses on the hidden fields. **Page walks under the rules**: a walk
  feeds each page's real `pageInfo` cursor into the next request (limit +
  first-page offset / first / last, after / before, an inclusive boundary
  page; `tnum` / `tstr` / `id` orders; where, fields, nested links,
  `$$ruleParams`) and compares every page's rows and page-info on the socket
  session and again over impersonated `/admin/query`; separate walks run over
  impersonated `/admin/subscribe-query` (tree + `result-meta`); and a session
  subscribes to the page a real cursor points at, compared settled at later
  checkpoints. These ops draw from a second PRNG stream, so the original
  rules / transacts / queries of a seed keep their trajectory at PR depth. Legacy's known slips
  are told apart from mismatches:
  - a stale result that a fresh legacy session corrects. Each probe query is
    unique (an `id $ne <random uuid>` clause), so legacy's shared datalog
    cache can't answer it. When the probe still disagrees with the session,
    legacy is asked again 2 s later, because its view rules read cached
    entity maps right after a write.
  - a view-rule refresh legacy's cache misses after a `link`: a session (and
    a probe sharing the cache) keeps omitting a row whose `data.ref` link was
    just added, until another write to that entity. The row is in legacy's
    database and a later session sees it. On a paginated query the stale
    session can also hold an older page slot while its probe still hides all
    linked rows (seed 17 op 336). Only legacy omitting rows rust has, or a
    same-size page whose legacy probe is a non-empty strict subset of both
    the legacy session and rust (same start cursor / has-next, both legacy
    views sharing at least one hidden row), with rust's session equal to its
    fresh probe and a `data.ref` view rule, is accepted; a stale rust session,
    a different page shape or any other difference fails.
  - `add-query-exists` for a query the session asked before and removed
    (legacy's refresh re-registers it): the query is removed and asked again,
    at most three times, since a refresh already under way can register it
    again after that removal too (seed 7 op 423, run 51772757813; lib.mjs
    `reaskStrayQuery`, pinned by `stray-query.test.mjs`). Any
    `add-query-exists` from this server, for a held subscription, or for a
    query the session never asked still fails.
  - a legacy refresh 500 caused by another session's cancelled shared
    datalog computation (nightly seed 9 op 73; `legacyCancelledRefresh` in
    lib.mjs, pinned by `cancelled-refresh.test.mjs`, which run.sh runs
    first). Only legacy refresh errors with exactly the typeless "Yikes",
    `sql-exception` connection-failure or `timeout` query-canceled shape are
    excused, and only when rust's refresh errors equal legacy's remaining
    ones, rust's affected session equals its fresh probes, and legacy's own
    fresh probe explains every subscription that differs. Legacy then drops
    the failed query from that session, so its later checkpoints are
    ordinary stale results. Any rust refresh error still fails.
  - a stale page inside a walk: legacy re-asks a page (session and probe)
    once after 2 s when they disagree; the stale-legacy rules above apply per
    page, and the walk's later pages, which follow that page's cursor, are
    not compared. An `/admin/subscribe-query` page is excused only when
    legacy's own `/admin/query` of the same page disagrees with its SSE
    answer and equals rust's SSE page, which equals rust's `/admin/query`;
    that walk stops being compared there.
  - a stale first page of a `page-subscribe`: the two servers then subscribe
    to different pages (each follows its own first page's cursor), so the
    subscription and its later checkpoints would differ by key alone. When
    legacy's uncached `/admin/query` of that first page (asked right after
    it) equals rust's and both answered the subscription alike, the two
    diverted subscriptions are left out of later checkpoints; rust's must
    still equal its own fresh probe (seed 108291 op 94; lib.mjs
    `stripDivertedSubs`, pinned by `diverted-subs.test.mjs`).
  - a checkpoint that mixes those stale subscriptions: legacy's shared cache
    goes stale per query, so each differing subscription is judged on its
    own (fresh legacy agreed / legacy omitted rows / stale page slot, each
    with its own conditions; lib.mjs `excuseCheckpointSubs`, pinned by
    `checkpoint-subs.test.mjs`; seeds 108414, 108494, 108500, 108533). One
    more kind needs a witness: where legacy's settled session and its fresh
    probe disagree with each other, both servers also ask the subscription's
    query over impersonated `/admin/query` (legacy's plain `d/query`, outside
    the shared cache); under a `.ref(` rule, equal admin answers and a rust
    session equal to its fresh probe excuse it (seeds 108432 op 77, 108455
    op 453). The summary line counts the witnesses asked and the checkpoints
    excused this way.
  Fuzz-perms mints its fixed ids with `makeIdFactory(..., { mixed: true })`
  (`<prefix>-0000-4000-8000-<10 mixed hex><2-digit sequence>`): zero-padded
  ids make id sets with equal Clojure hashes routine, and legacy's datalog
  cache treats two queries differing only in such a set as one (seed 108500,
  docs/PARITY.md; pinned by `id-hash.test.mjs`).
  - `admin-fields-hide-links` on the admin session (one-shot queries and
    checkpointed subscriptions; seed 111460 op 148): legacy leaves out the
    nested links of an entity that has no `id` triple and none of the
    projected attrs. Legacy is also asked the query without its `fields` on a
    new connection. The exception accepts only triples this server alone sent
    that belong to such an entity's nested link, and only when they are all
    the triples that witness has for the link (fuzz-exceptions.mjs
    `hollowTriples`, pinned by `fuzz-exceptions.test.mjs`). The script's last
    op makes such an entity and queries it on every seed; the seed fails if
    that probe does not show the difference.
  - an explicit empty nested link in an impersonated admin query. Legacy's
    permission filter drops the nested form when it has no viewable rows,
    while this server answers `[]`; the probe runs for all three
    impersonation headers and allowed-divergences.json pins both complete
    results (legacy's missing key, this server's `[]`). No other admin
    result or error is allowed to differ.
  For a paginated form (any of order / limit / first / last / offset /
  before / after) whose where has a disjunction, the triples only a
  disjunct's where row carries are left out of the comparison in both fuzz
  layers. Legacy keeps one where row per entity (DISTINCT ON), and which
  branch survives for an entity matching several branches depends on its
  query plan. In fuzz-perms (lib.mjs `pagedDisjunctOnly`, pinned by
  `paged-disjunct.test.mjs`) that covers an explicit `or` and the `or`
  legacy coerces `$not` / `$ne` into (the `$not` branch plus `$isNull`
  branches): `{p2: {$not: x}}` on the unindexed p2 matches a stored-null p2
  through both, so only that null p2 triple is left out (seed 108282 op 473,
  a `last` walk with `fields: ["p1"]`). `fuzz.mjs` (`pagedWhereOnly`)
  treats a paginated where path through a link that reaches several
  entities (has-many, or a reverse link) the same way, since the entity
  then has a where row per linked entity; a has-many link's triples aren't
  among an entity's own (cardinality-one) triples, so only the where row or
  a nested form ships them.
  `node fuzz-perms.mjs <app> <app> <token> [seed] [rounds]`; seeds 7, 8, 9,
  17, 108282, 108291, 108432 and 111460 at 120 rounds per PR (`FUZZ_PERMS_SEEDS` /
  `FUZZ_PERMS_ROUNDS`), those plus 12 fresh seeds at 300 nightly,
  `FUZZ_PERMS_JOBS` at a time (4 at both depths: PR spreads its eight seeds
  over two legs, nightly runs four per leg per wave).
- `fuzz-presence.mjs` — seeded rooms / presence sequences over several
  concurrent sessions: two old clients (`@instantdb/core` 0.17.5), two modern
  clients (0.21.0 / 0.22.76, the latter also exercising array frames), two
  signed-in users and an admin, over three named rooms and room types plus
  the empty room id. Random ops cover join-room, leave-room, set-presence
  (objects, null, false, scalars and a missing `data`), client-broadcast,
  re-joins, concurrent set-presence bursts, invalid room ids (missing / null /
  false / number / object / array), set-presence and broadcast outside a room,
  and unknown ops. The concurrent burst joins its sessions first: legacy's
  coalesced room events can leave a concurrent joiner without its first
  snapshot until a later event, a legacy defect this server does not
  reproduce, so the fuzz does not make the missing snapshot the baseline. A
  new join (including a re-join after leaving) waits for a full
  `refresh-presence` that arrived after the join request before the next op:
  legacy's receive queue can combine that snapshot with a following patch and
  deliver only the patch, leaving the new client without the peers that did
  not change in between (presence seed 103's `periodic-64`). Waiting from the
  join frame mark rather than the connection cursor matters on a re-join: an
  older snapshot from before the leave must not satisfy the wait (seed 110's
  `edge` checkpoint on the empty room). The
  client versions use legacy's own feature gate: an old
  client must never receive `patch-presence` (only full
  `refresh-presence`), while a modern client must receive at least one patch
  in the run. Both frame shapes are applied to a per-session client model at
  settled checkpoints (including the client's own peer entry); every ack
  (op + key set) and every error (status, type, message, hint) is compared,
  as is each broadcast's exact recipient set and envelope (peer, user, topic,
  payload, duplicates / missing deliveries). `/admin/rooms/presence` is read
  for every room, an unpopulated room and the route's missing / blank
  parameter errors; each entry's key set, peer, instance-id shape, user
  entity (`id`, `app_id`, `email`, `isGuest`, `created_at`, extra fields) and
  data are compared. Only session ids (mapped back to their role), instance
  ids and timestamps are normalized; user ids are seeded deterministically
  on both servers and stay raw. `node fuzz-presence.mjs <app> <app> <token>
  [seed] [rounds]`; seeds 101-103 and 110 at 250 rounds per PR
  (`FUZZ_PRESENCE_SEEDS` / `FUZZ_PRESENCE_ROUNDS`), 12 seeds at 250 nightly,
  `FUZZ_PRESENCE_JOBS` (3) at a time per leg.
- `fuzz-storage.mjs` — seeded storage / `$files` sequences: admin and client
  uploads, the deprecated signed-upload-url + consume flow, overwrites of the
  same path, odd / unicode / nested / whitespace-padded paths, missing and
  blank path / filename parameters, content-type and content-disposition
  variants, single / bulk / missing-file deletes, signed download URLs fetched
  and compared by status, bytes, content-type, content-disposition and
  cache-control, and `$files` queries over the socket and `/admin/query`
  (where, order, fields projections, limit/offset, cursor pagination and
  page-info) plus a custom entity linked to `$files`. Generated `$files`
  create / view / delete rules run against client routes, socket
  subscriptions and impersonated admin calls (`as-guest` / `as-email` /
  `as-token`). Every response envelope, query result and settled folded
  subscription is compared; only server-chosen ids, timestamps and the
  documented download-URL text (legacy presigns S3, rust proxies through
  `/storage/serve` unless `STORAGE_BACKEND=s3`) are normalized. File ids are
  mapped to their path so link triples stay comparable, and a legacy session
  whose cache lags is accepted only when a fresh legacy probe agrees with
  rust (and rust's fresh probe). A tx that writes a `$files` entity forces
  every registered `$files` query stale, not just the ones whose derived
  topics matched, so file subscriptions always see lookup-created path/id
  rows. The query and its permission checks share one repeatable-read
  snapshot, so a file delete racing a refresh cannot turn a result row into a
  missing entity and fail the view rule. Legacy has no such snapshot: a
  `fields` query re-reads result entities for its rules in separate
  statements, so a delete in between fails the view rule with
  `OVERLOAD_NOT_FOUND` and legacy drops the query from the session (nightly
  seed 104830), or, when an assertion of legacy's non-prod query cache trips
  on the same read first, the refresh answers a typeless 500 (same seed, run
  52051585645; recognised only when the frame's original event lists a
  `fields` query). Those legacy refresh errors alone are excused through
  `legacyCancelledRefresh`'s conditions with `isLegacyPreloadRaceRefreshError`
  (lib.mjs, pinned by `cancelled-refresh.test.mjs`). Session states and fresh
  probes are compared for staleness in the same url-shape-stripped view as the
  outcomes (before seed 104830 a stale legacy session holding a download url
  was never recognised). A checkpoint mismatch also names the differing rows per subscription
  (legacy-only / rust-only triples) and both fresh probes, since the full
  state dump is too large to reach them. One-shot socket reads on legacy go
  through the value-edge battery's read barrier: an answer whose
  `processed-tx-id` is behind the app's newest committed tx is asked again for
  up to 10 s, since legacy's upload and delete routes answer before the
  invalidator evicts the shared query cache (nightly seed 105648: a page read
  right after a re-upload still had the previous file's url). This server is
  never asked twice. `node fuzz-storage.mjs <app> <app> <token>
  [seed] [rounds]`; seeds 201-203 and 104830 at 80 rounds per PR
  (`FUZZ_STORAGE_SEEDS` / `FUZZ_STORAGE_ROUNDS`), 10 seeds at 160 nightly,
  `FUZZ_STORAGE_JOBS` (4) at a time per leg.
- `fuzz-sync.mjs` — seeded **sync tables**: random `start-sync` subscriptions
  over the shapes legacy supports (one namespace, `$.order` only:
  `serverCreatedAt` asc/desc and typed number / date / string / boolean attrs
  in both directions, including missing / null values), invalid starts
  (where / links / non-link child forms / other options, unknown or unindexed
  order fields, several namespaces, null q, non-admin) compared by error, and
  interleaved creates / updates / retracts / deletes / link+unlink from admin
  and signed-in sessions. A view rule hides some rows, pinning that admin
  sync tables bypass view filtering like legacy. The layer also covers:
  - `sync-load-batch` order (the custom-order initial query, not just the
    client's later sorts) and every `sync-update-triples` frame's exact tx
    grouping and tx-id watermark; frames carry at most legacy's 100 txes,
    including after a >100-transaction burst. The change set is compared
    whole, with only the within-tx row order canonicalized by entity/attr
    (removed before added): Postgres transition-table / WAL row order is not
    stable, and SyncTable applies different attrs independently. That
    canonical order is only the compared view: the folded store applies each
    tx's changes in server order like SyncTable.ts, because under the burst
    legacy's invalidator merges queued WAL records into one tx
    (`combine-wal-records`) that chains several updates to the same attr
    (fuzz-sync seed 302; pinned by `wait-frames.test.mjs`). Frames for
    different subscription ids are grouped by the plan's stable subscription
    name: SyncTable keeps one independent store per id, so their relative
    arrival order is not client-visible; each subscription's own frame order
    is still compared;
  - `remove-sync` (both `keep-subscription` values, no reply) and a later
    `resync-table` of the same persisted subscription id from the last seen
    tx, plus a full disconnect / reconnect that resyncs every active sub;
  - an attr added after a sub started: legacy freezes the subscription's
    topic attrs in `sync_sub_topics`, so writes to the new attr are invisible
    to the live sub and to a resync from its old watermark until a new
    `start-sync`; the layer writes the attr, updates it and reconnects before
    comparing.
  Every sync frame is folded the way `SyncTable.ts` reads it: load rows build
  the entity store (the entity batch order is compared, while an entity's own
  triples inside a json_agg row are canonicalized because their order is
  physical row order), update txes at or below the watermark are skipped,
  changes are grouped by entity and applied as added / removed triples,
  entities with no triples left disappear, and entities are sorted with the
  client's order comparator. Both the normalized frame sequence and the
  folded store / entity objects are compared; only server-chosen ids,
  timestamps, tx ids and trace ids are normalized. A transaction that changed
  any attr in a subscription's frozen sync topic is awaited to its
  `sync-update-triples` before the next op so legacy's invalidator cannot
  coalesce two fuzz transactions into a different frame grouping; a no-op
  transaction, or one changing only attrs outside that topic, emits no frame
  and is not waited on. That no-op model (lib.mjs `applyTxSteps`) runs a
  tx's steps grouped by op kind in first-appearance order with the last
  card-one add per (entity, attr), as both servers do, so `[retract owner o]
  [add owner o]` removes the link. Random rounds pin a card-one date write
  that only re-encodes the held instant to the held encoding
  (`pinSameInstantDates`): legacy sends no change for it. The fixed probe
  `probe-date-reencode` (and `-back`, which restores the encoding before the entity is deleted) keeps that shape under exception
  `same-instant-date-sync` (docs/PARITY.md) and fails the seed if it stops
  hitting. The fixed `probe-null-*` ops pin when an indexed attr without a
  triple gets its `null` row back (with the next update that carries the
  entity's `id`; not with a no-op, a change without the `id` or a merge) and
  fail the seed if either server sends it with any other op (seed 106645,
  scheduled run 52414865766). Folded stores sort a date order by instant. Start-sync order validation uses the same per-problem
  messages as regular queries (`order_attr_errors`). `node fuzz-sync.mjs <app> <app>
  <token> [seed] [rounds]`; seeds 301, 302, 308, 104943 and 104969 at 60 rounds and 106645 at 90 per PR
  (`FUZZ_SYNC_SEEDS` / `FUZZ_SYNC_ROUNDS` / `FUZZ_SYNC_SEED_ROUNDS`), 13 seeds at 120 nightly through
  `run_seeded_layer` (`FUZZ_SYNC_JOBS` defaults to 1).
- `fuzz-streams.mjs` — seeded **streams** over client, signed-in and admin
  writers under generated `$streams` create / view rules. Guest create only
  accepts guest-/public- client ids (a `ruleParams` exception lets a guest
  create a private one), guest view only public- streams, user/admin bypass;
  root and denied create / subscribe paths are compared by full error
  envelope. The script covers appends of empty / unicode / multi-chunk and
  >1MB sizes (a big chunk forces legacy's file flush), done and abort,
  appends after done, late subscribers, subscribers from zero, the current
  end and a flushed-file boundary, multiple concurrent readers, reader
  reconnects that resume every live subscription from its seen byte offset,
  unsubscribes, a writer resume after a flush, and missing / malformed
  parameters for all four ops (missing / bad ids, chunks, offset, done,
  abort-reason, start / unsubscribe parameters, append by a non-writer).
  A subscriber's frames are folded exactly as `Stream.ts` reads them: `files`
  are fetched, the frame offset discards already-seen bytes, content is
  decoded per delivered piece, done / abort close the iterator, and late
  frames for an unsubscribed or finished iterator are ignored. Legacy splits
  a live append into a content frame then a done frame while this server
  combines them, and legacy may send flushed segments as `files` instead of
  inline content, so the compared frame projection is the client delivery per
  op (first offset, delivered byte count / content SHA-256, done,
  abort-reason). `stream-flushed` is folded to its high-water mark and
  compared on the forced-flush and done ops. Every start / error ack
  envelope and every settled subscriber byte stream is compared; only
  server-chosen ids, timestamps and trace ids are normalized.
  `node fuzz-streams.mjs <app> <app> <token> [seed] [rounds]`; seeds 401-402
  at 30 rounds per PR (`FUZZ_STREAMS_SEEDS` / `FUZZ_STREAMS_ROUNDS`), 8 seeds
  at 60 nightly through `run_seeded_layer` on the replay leg
  (`FUZZ_STREAMS_JOBS` defaults to 1, nightly 2).
- `fuzz-webhooks.mjs` — seeded **webhook event production**: creates webhooks
  over generated namespaces and action subsets, then replays deterministic and
  seeded transactions on both servers. The fixed cases cover creates,
  client-style updates, merges, id-only / no-op updates, raw non-id updates
  (including one in a transaction another entity made match), deletes of
  existing and missing entities, multi-entity transactions with a non-webhook
  namespace and a link, pure link / unlink (which must queue nothing), cascade
  deletes across two hooked namespaces, and id / unique-lookup upserts; the
  random rounds add more of the same against live state. After every
  transaction, a sentinel transaction on a namespace only a dedicated barrier
  webhook watches is sent, and the layer waits for that hook's new event:
  legacy writes `webhook_events` rows after `transact-ok`, from a FIFO
  save-history queue, so a quiet window alone missed late rows (seed 103775,
  nightly run 48919476557; `awaitWebhookBarrier`, `webhook-barrier.test.mjs`).
  Then each webhook's event list is read and every new event's payload
  is fetched from `/webhooks/payload/...` (the sink URL only has to validate;
  no receiver is needed). The compared projection is the event count plus every
  payload record's namespace / action / entity id / before / after labels;
  only ISNs and the payload idempotency keys derived from them are normalized.
  `node fuzz-webhooks.mjs <app> <app> <token> [seed] [rounds]`; seeds 501, 502,
  103775 and 104075 at 18 rounds per PR (`FUZZ_WEBHOOKS_SEEDS` / `FUZZ_WEBHOOKS_ROUNDS`),
  9 seeds at 36 nightly through `run_seeded_layer`.
- `fuzz-auth.mjs` — seeded **auth-flow** sequences over the client and admin
  auth surface: guest sign-in (runtime and admin), magic-code send + verify
  (codes read through `/admin/magic_code`), wrong / reused / expired-shaped
  codes, guest -> signed-in upgrades (including linking a guest to an
  existing user), refresh-token verify, runtime signout and `/admin/sign_out`
  by email / id / refresh token, `/admin/refresh_tokens` creation by email /
  id / both, and `/admin/users` GET+DELETE by email / id / refresh token,
  missing and malformed parameters. Generated `$users` attrs drive
  extra-fields validation (valid, unknown, system and invalid-type values),
  and generated `$users.allow.create` / `$users.allow.view` rules gate every
  signup and socket `$users` query. A fixed prefix always covers the security
  sequences (a signed-out token and a deleted user's token are rejected, a
  code cannot be reused, an expired code is `record-expired`, malformed
  parameters keep legacy's `param-missing` / `param-malformed` envelopes);
  a seed-chosen random tail mixes the same actions. Compared per action:
  HTTP status, error `type` / `message` / `hint` / key set, the whole
  normalized response body (user fields, token presence, `created`, guest
  flags, extra fields), socket init auth identity / admin flag, and the
  folded `$users` result under the view rule. Only server-chosen ids, tokens,
  codes and timestamps are normalized; fixed ids stay raw. The prefix also
  inits with no `versions`, a prerelease-tagged core version, a non-map
  `versions` and a non-string core version; legacy fails the last one with an
  untyped 500 (`init-versions-non-string` in allowed-divergences.json, this
  server answers init-ok with no version-gated features).
  A fixed suffix sets `$users.allow.create` to `false` and then to an email
  rule, and verifies wrong, valid and expired codes for new and existing
  emails on the client and admin routes (`closed-*`, `open-*`): which error
  wins, that a denied signup keeps its code, and that an expired code stays
  `record-expired`. Legacy checks a new email's signup before the code, which
  tells new emails from registered ones; the client route here looks the code
  up first (`signup-check-before-code-*` in allowed-divergences.json).
  A second suffix covers dashboard test users (`testuser-*`): each server's
  app creator creates, lists and deletes them over
  `/dash/apps/:id/test_users`, and their static code is verified on the client
  and admin routes: before the create, repeatedly, with a padded upper-case
  email, wrong, for another email, next to sent / reused / expired codes (one
  expired code equal to the static one), with dead and live guest tokens, with
  signups closed, and after the delete. Nothing here is allowlisted.
  Before every `/admin/users` DELETE each server lists the guests linked to
  a primary user (`/admin/query` over `$users.linkedPrimaryUser`), compared
  as `<action>/linked-guests`. Deleting a user cascades its linked guests
  (on-delete cascade) on both servers, but legacy's `deleted` body folds the
  cascaded guest's triples into the user's (`type: "guest"`, `isGuest`, the
  guest's `linkedPrimaryUser`, maybe its id / extra fields; nightly seed
  104831 `users_delete-154`). `deletedFoldsLinkedGuests` accepts only a legacy
  body that keeps every key of rust's record and differs from it only by
  values one of those linked guests holds, with `linkedPrimaryUser` = the
  user's id; a fixed U5 user + linked guest G5 delete hits it on every seed
  (the seed fails if it stops), and the guest's token is checked dead after.
  The plan (`auth-plan.mjs`, pinned by `auth-plan.test.mjs`) picks the tail's
  users and tokens from a model of the servers' auth state keyed on the user,
  not the plan label: the tail reuses emails, so two labels can be one user
  (seed 105790, run 50194974977: deleted through one label, its other label's
  token was still used for an upgrade, which both servers must reject). Each
  sign-in carries the model's claim (`mints`); legacy answering otherwise
  fails the seed as `PLAN DRIFT <action>`. An action whose token, user or code
  a server never produced is recorded as `unsent` for that server instead of
  ending the run, so the earlier failing action is still compared. Upgrades
  with a deleted, signed-out or cascade-deleted token are fixed-prefix probes
  on the runtime and admin routes: both reject them and keep the code usable.
  `node fuzz-auth.mjs <app> <app> <token> [seed] [rounds]`; seeds 501-503,
  104831 and 105790 at 30 rounds per PR (`FUZZ_AUTH_SEEDS` / `FUZZ_AUTH_ROUNDS`), 12
  seeds at 80 nightly through `run_seeded_layer` on the replay leg.
- `fuzz-schema-push.mjs` — seeded **server-side schema planner**: the
  `POST /dash/apps/:id/schema/push/{plan,apply}` routes and their
  `/superadmin` twins, which `@instantdb/platform`'s `schemaPush` /
  `planSchemaPush` call with the JSON of an `InstantSchemaDef` plus
  `check_types: true, supports_background_updates: true` (instant-cli itself
  diffs client-side and sends `schema/steps/apply`; dash.mjs step 11 / 38
  cover a few fixed schemas). Every round pulls the schema back and turns it
  into client defs the way platform's `apiSchemaToInstantSchemaDef` does (an
  `i.string()` / `i.number()` / ... attr def per attr, `required: true`
  unless optional, links with `required` / `onDelete` only when set, the
  system namespaces and their links included), then mutates them:
  namespaces added (with or without attrs) / dropped, attrs added / dropped /
  renamed / retyped over string, number, boolean, date, json and bad
  valueTypes, unique / indexed / required flips on populated and empty
  attrs, truthy non-boolean config values, links added / dropped / renamed /
  changed over every `has` pair, `required` and `onDelete`, plan-error
  collisions (backwards link, duplicate reverse ident, link over an attr,
  attr over a link, cascade on a `many` side), reserved and custom `$`
  attrs and namespaces, exact system links, unknown `has` / `onDelete`
  values, and shuffled client key order. Most rounds send a subset of the
  pulled schema (at most five entities, five attrs each and five links, so
  with up to three mutations every map stays within eight keys: the planner
  never deletes, so whatever a client omits is left alone); 15% send the
  whole schema, and a request with a map past eight keys is only planned,
  never applied, because legacy then plans in Clojure hash order and an
  apply with several failing steps would meet a different one first. For
  the same reason a round that applies makes a single change (plan-only
  rounds make up to three): legacy reports the first of two independent
  failures in the order its queries return them. And when a unique rewrite
  (an update-attr making an attr or link unique) fails, Postgres names
  whichever duplicate its UPDATE meets first; if the servers name different
  values for the same attr, the layer reads each server's data through
  `/admin/query` and accepts the pair only when both values really are
  duplicated there and the duplicates are the same on both (counted as
  `duplicateChoices` in the seed's stats). `check_types` and
  `supports_background_updates` vary and the route alternates between dash
  and superadmin; plan only, plan then apply, or apply directly. Seeded
  `/admin/transact` writes (update / create / link / unlink / delete, with
  duplicates, nulls, wrong-typed, oversized and new-label values, one attr
  per write because legacy inserts a write's triples sorted by
  `(entity_id, attr_id)`, so which of several invalid values it reports
  follows server-chosen attr ids) run between rounds so the indexing jobs a plan creates meet real data, and now
  and then an attr is deleted or renamed through `schema/steps/apply` (the
  CLI's path), so plans meet renamed and soft-deleted attrs; the fixed
  `fixed/rename-collision` probe sends such renames onto names that are
  already live (another attr's forward name, while also flipping `unique?`
  over duplicates, a link's reverse name, and a reverse onto a forward name),
  which legacy refuses from the attrs table ("Record not unique: attr",
  seed 610 round 71, push run 47728203792). The fixed `fixed/required-noop`
  probe moves a required attr into a populated namespace, so an entity lacks
  it, then runs updates, merges, links, unlinks and deletes against that
  entity: the ones that change nothing pass, the others are refused. It also
  repeats `required?: true` on the attr, directly and through an index push,
  and pins legacy's own answer to every write. Its update by lookup makes
  legacy type `reqDst.id` as "json" too (exception `lookup-id-inferred-json`,
  `withoutLookupJson` in lib.mjs, pinned by `lookup-id-types.test.mjs`). The fixed `fixed/dup-order`
  probe makes two attrs unique in the background over three duplicated values
  each: the job walks the triples by `(created_at, entity_id)`, so which value
  it names follows from the data and is compared exactly, with no
  `duplicateChoices` allowance (seed 105832 round 60, scheduled run
  50374858438). Jobs on one attr run concurrently and lock its rows in
  different orders, so either server's batch can lose a Postgres deadlock.
  `fixed/deadlock` makes rust's remove-index lose one (rust must retry and
  complete), `fixed/legacy-deadlock` makes legacy's lose one: legacy errors
  the job with `unexpected-error` and doesn't retry. Whenever legacy's own
  `indexing_jobs.error_detail` says `deadlock-detected`, the layer has legacy
  run that one job again (`POST /dash/apps/:id/indexing-jobs`) and compares
  the second run exactly (`legacyDeadlockVictims` / `rerunInPlaceOf` in
  lib.mjs, pinned by `job-deadlock.test.mjs`; counted as
  `legacyDeadlockVictims`; seed 106031 round 97, scheduled run 50916468102).
  A background `unique` job over a duplicated array or object crashes on
  legacy when it cuts the value at a comma (`[1, 2]` is read as `[1`): when
  `error_detail` says `invalid-text-representation`, the layer reads the
  collision and its holders from legacy's own rows and rust's job must name
  exactly those (exception `unique-job-cut-value`, `uncutUniqueJob` in
  lib.mjs, pinned by `job-unique-cut.test.mjs`; counted as
  `legacyCutUniqueValues`; seed 106639 round 41, scheduled run 52374483986).
  `fixed/dup-cut` runs it over three values legacy cuts and three it doesn't.
  Any other `unexpected-error` fails, with legacy's recorded reason in the
  log. A fixed prefix
  per seed covers a realistic first push (pulled system namespaces plus user
  entities and links), data that breaks every job kind (duplicates under
  `unique`, a missing / null value under `required`, a string under a
  number check, an unparseable date, an oversized value under an index), the
  same flips without background updates and with `check_types` off, every
  plan error, the invalid link values, nine malformed schema shapes, the
  system-namespace cases (custom `$foo`, reserved `$users.email`, custom
  `$users` attrs, exact and extra-key catalog links) and one schema written
  in two key orders. Compared per round: the plan's status, full error
  envelope and `new-schema` / `current-schema` / `current-attrs` (whole attr
  maps) / steps; the apply result (`transaction`, steps with job ids,
  `indexing-jobs`); the settled jobs (type, status, stage, error, invalid
  triple samples with their fixed entity ids, error data); the pulled schema
  and attrs; every write's status / error envelope. Legacy answers the pull
  (and the plan) from its attr cache, which a write's new inferred type
  reaches only when the WAL feed evicts it, so while legacy's pull differs
  from rust's only by `inferred-types` lists that are strict subsets of
  rust's, the layer re-pulls legacy (every 100 ms, at most 5 s; counted as
  `legacyAttrCacheLag`) and then compares exactly (`legacyInferredTypesLag`
  in lib.mjs, pinned by `attr-cache-lag.test.mjs`; seed 607, nightly run
  46142329924). Only server-chosen values
  are normalized: an attr / ident id becomes the name of the attr it belongs
  to on that server (`attr:posts.slug`, `fwd:posts.slug`), a new attr's id
  `<uuid>`, plus job / group / tx ids and timestamps. Steps are compared in
  order whenever every entity / attr / link map of the request has at most
  eight keys (legacy keeps the client's key order in Clojure array-maps and
  plans by walking them); past eight keys the order is Clojure hash order, so
  those requests compare the sorted step list plus each attr's own step
  order, and plan errors as a set. A "Missing required attribute" error
  lists its rows in `(entity_id, attr_id)` order, and attr ids are
  server-chosen, so its records and message parts are compared as sets. The first unallowed difference stops the
  seed. Its documented divergences are the `schemapush:` entries of
  `allowed-divergences.json` (legacy's raw `transaction.results`, the 500 /
  unappliable plans legacy answers malformed shapes with, and the unknown
  `has` / `onDelete` / missing `has` values legacy writes or fails on in
  SQL), each exercised by every seed's fixed part; the unknown-`has` apply,
  after which the two schemas differ, is the last probe of each seed and is
  only planned in random rounds. A seed fails unless it saw an errored job,
  a completed job, a refused plan and an in-order step comparison.
  `node fuzz-schema-push.mjs <app> <app> <token> [seed] [rounds]`; seeds
  601-603 and 607 at 30 rounds plus 610, 105832, 106031 and 106639 at 100 per PR
  (`FUZZ_SCHEMAPUSH_SEEDS` / `FUZZ_SCHEMAPUSH_ROUNDS` /
  `FUZZ_SCHEMAPUSH_SEED_ROUNDS`), 15 seeds at 100 nightly, three at a time
  (`FUZZ_SCHEMAPUSH_JOBS`); a seed is seconds of work.
- `fuzz-dash.mjs` — seeded **dashboard / platform route** sequences: the
  routes the self-hosted dashboard and instant-cli call, driven by five
  dashboard users at once over seeded apps (a Pro-plan and a free personal
  app, an app in a Startup-plan org and one in a free org), apps and orgs the
  script creates, an app that never exists and a malformed id. Actions: app
  create (fresh, duplicate id, malformed id / token, blank / long / non-string
  title, into an org, with valid and invalid rules), get, delete, rename and
  admin-token rotation; rules push, perms pull, schema pull and push plan;
  app and org invites sent to members, strangers, addresses without an
  account and malformed addresses with every role (including `creator` and
  invalid ones), revoked through their own and another app's / org's path,
  accepted / declined by the invitee and by everyone else, aged past the
  3-day window; member role updates and removals at every role pair; org
  create / get / rename / delete; app transfer into an org; OAuth provider
  creation, the `/auth` summary and the webhook list; malformed JSON bodies;
  and a granted self-hosted Pro / Startup subscription mid-script (legacy's
  `get-app-with-role!` admits non-owner members only on a members-capable
  plan). Each call runs as a member, the app's admin token, another app's
  admin token, a personal access token, an unknown token, a malformed bearer
  or no token. A fixed prefix accepts invites into every plan / org shape,
  probes the insufficient-plan and org-member paths, accepts an invite as an
  existing member and an aged invite, and pins the invite-revoke scope
  divergence; `GET /dash` and `GET /dash/orgs/:id` snapshots are interleaved
  and taken for every user / org at the end. Compared per action: status,
  error `type` / `message` / `hint` / key set, the app / org / member /
  invite fields the dashboard and CLI read, and the referenced invite's
  status after a revoke / accept / decline. Server-chosen invite, member and
  org ids are read back from each server's own tables and replaced by
  semantic labels (`<inv:A1:u2>`, `<omem:O1:u0>`, `<org:N1>`), so naming the
  wrong row still differs; timestamps become `<ts>`. Deliberate divergences
  are named, pinned exceptions in the script (`EXCEPTIONS`), each driven by
  the fixed prefix of every seed. `node fuzz-dash.mjs <app> <app> <token>
  [seed] [rounds]`; seeds 701-703 at 80 rounds per PR (`FUZZ_DASH_SEEDS` /
  `FUZZ_DASH_ROUNDS`), twelve at 200 nightly (701-703 + nine fresh) on the
  dash leg.
- `cel-errors.mjs` — seeded **CEL runtime errors in permission rules**
  (layer `celerrors`): every rule gets its own namespace and seeded entity,
  and is exercised as a guest (and as a signed-in user for `auth` rules) over
  the socket (add-query / transact), impersonated `/admin/query` /
  `/admin/transact`, and the perms-check sandbox routes
  (`/admin/query_perms_check`, `/admin/transact_perms_check`, which show the
  CEL message instead of "You may have a typo"). Compared per transport: the
  whole error envelope (status, type, message, `hint.rule`,
  `hint.error.type` / `message` / `hint`) or the success outcome (visible
  entities and fields, transact-ok, the sandbox's check results as a set).
  The fixed probes cover every cel-java `CelErrorCode` a rule can raise
  (`DIVIDE_BY_ZERO`, `NUMERIC_OVERFLOW`, `ATTRIBUTE_NOT_FOUND`,
  `INDEX_OUT_OF_BOUNDS`, `OVERLOAD_NOT_FOUND`, `BAD_FORMAT`,
  `INVALID_ARGUMENT`, `INTERNAL_ERROR`) and their messages, null-safe
  `data` / `auth` / `ruleParams` / `newData` keys (dynamic ones too), error
  absorption in `&&` / `||` / ternaries / `all` / `exists` / `exists_one` /
  `map` / `filter`, lazy `bind`s, `ref()` paths with no attribute (a
  `record-not-found` request error, outranking other errors like legacy's
  unknowns), and view / create / update / delete / field rules. Each seed
  adds generated rules nesting error atoms in those combinators and binds.
  Deliberate divergences are pinned `EXCEPTIONS` in the script (an unhit one
  fails the run): legacy's 500 on `size()` / index / iteration / equality
  of a list or map read from `data` (its `CelList` / `CelMap` wrappers lack
  `size()` / `keySet()`), the RE2-vs-regex-crate dialect (`a**`), and the
  unimplemented time-zone accessors. `node cel-errors.mjs <app> <app>
  <token> [seed] [count]`; seed 801 with 40 generated rules per PR
  (`FUZZ_CELERRORS_SEEDS` / `FUZZ_CELERRORS_ROUNDS`), 801-808 with 80
  nightly; `ONLY=<regex>` narrows to matching probe names, `DUMP=1` prints
  every outcome.
- `fuzz-link-perms.mjs` — seeded **`link` / `unlink` permission rules**
  (layer `linkperms`): each world is a pair of namespaces joined by a
  cardinality-one, a cardinality-many and a self link, with its own rules
  and a script of transactions. Every transaction goes through
  `/admin/transact_perms_check` (dry run) and then, for real, over the socket
  or impersonated `/admin/transact`, as a guest or a signed-in user. Compared
  per transaction: the sandbox's whole check list (order, programs, bindings,
  results), the whole reply envelope, the stored state, what a guest may see
  of it, and a live subscription, which must reach that state after a write
  and stay on it after a refusal. The fixed worlds cover rules by label and
  `$default` on either side and the update + view fallback, every binding
  (`data`, `newData`, `linkedData`, `actions`, `auth`, `ruleParams`,
  `request`, both `ref()`s) for link and unlink rules on both sides,
  create / update / merge / delete combined with links, link + unlink in one
  tx, cardinality-one replacement, self links, check order, lookups for
  either end, targets that don't exist, inline attrs, rules that throw or
  don't compile, which of several unknown `ref()` paths is reported, and
  `rules-override`. Each seed adds generated rules and
  transactions of the same shapes. Deliberate divergences are pinned
  `EXCEPTIONS` and rewrites in the script (an unhit one fails the run), and a
  run where no transaction is allowed, denied, or fails either way fails too.
  Which outcomes legacy's crash on `linkedData.ref` explains is decided in
  `link-perms-exceptions.mjs` (self-test `link-perms-exceptions.test.mjs`).
  A check legacy lists twice because its program cache evicted the rule
  mid-transaction is folded and counted ("legacy repeats").
  `node fuzz-link-perms.mjs <app> <app> <token> [seed] [worlds]`; seeds
  901, 106435, 106445, 106506 and 106598 with 30 generated worlds per PR and
  106589 with 49 (`FUZZ_LINKPERMS_SEEDS` / `FUZZ_LINKPERMS_ROUNDS` /
  `FUZZ_LINKPERMS_SEED_ROUNDS`), those plus seven fresh seeds with 90
  nightly;
  `ONLY=<regex>` narrows to matching world names, `DUMP=1` prints every
  outcome.
- `fuzz-race.mjs` — **rust-only** subscription race invariants (issue #51):
  seeded bursts of unawaited transacts and add-queries of order/limit pages
  (a transact then a subscription to the page it changes, as an infinite
  query does), on one session and across sessions. After every settled
  burst: no `refresh-ok` for a query may arrive before its `add-query-ok`,
  and each held subscription, folded in arrival order the way the client
  folds it, must equal a fresh add-query of the same query. Legacy runs
  add-query and refresh on separate group keys and shares paginated results
  across sessions, so it fails these now and then; this layer is not
  compared against it. It runs against a rust server booted with
  `INSTANT_CHAOS_DELAY_MS=30` (`RACE_URL`, :8885 in CI), which pauses at
  random where add-query and a refresh interleave, so windows that are
  microseconds wide get hit every run. 4xx transact failures (a tx racing a
  delete of its entity) are printed as notes, not failures; a 5xx fails it,
  except the named `handler-timeout` exception (below).
  `node fuzz-race.mjs <app> <token> [seed] [rounds]`; seeds 1-3 at 30 rounds
  per PR (`FUZZ_RACE_SEEDS` / `FUZZ_RACE_ROUNDS`), 10 nightly.
- `tx-conflicts.mjs` — **rust-only** concurrent transact conflicts (issue
  #53): 8 sessions transact at once on a pool of 12 entities, 2-4 per tx
  (multi-entity updates in shuffled order, creates, links, delete-entity).
  Every transact must get `transact-ok` or a 4xx. Postgres deadlocks between txs surface
  as a 500 `sql-exception` in legacy; rust orders its row locks like legacy
  and retries a deadlocked or unserializable tx (`service::run_transact`).
  **Named exception `handler-timeout`** (`isHandlerTimeout` in lib.mjs, used
  here and by fuzz-race): a reply of exactly status 500, type
  `operation-timed-out`, message `Operation timed out: handle-receive` is
  counted and reported (`exception handler-timeout: N transact(s) ...`) but
  doesn't fail the check. Under this contention a few txs wait on row locks
  past the 5s handle-receive timeout, and legacy answers those with the same
  500 (session.clj:58, :1160-1178). Any other 5xx, including a deadlock
  `sql-exception` or an `internal-error`, still fails.
  `node tx-conflicts.mjs <app> <token> [seed] [txs-per-session]`; seeds 1-3
  at 60 per session (`TX_CONFLICT_SEEDS` / `TX_CONFLICT_TXS`).
- `rule-wheres.mjs` — legacy's rule-where rewriter (cel.clj:729-1617, the
  `cel-where` group of surface.json). With the operator's `rule-wheres` flag
  listing an app (set in the Instant Config app the self-hosted bootstrap
  creates), legacy compiles view rules a second time with a where-clause
  compiler whose overloads (`==` / `!=` / `in` on `data.*`, `!`,
  `startsWith` / `endsWith` / `contains`, `size(data.ref(...))`,
  `timestamp(data.x)`, `data.ref`, and `type()` overrides that throw) turn
  the rule into InstaQL where clauses, adds them to the query and skips the
  per-entity check for the entities they match. A rule that doesn't
  convert falls back to the per-entity check. The layer seeds one namespace
  per probe rule (as its view and create rule), runs the guest's creates and
  four queries per probe (top level, with a nested link, as a nested form,
  through a where path) over the socket and `/admin/query` as guest: on
  legacy with the flag off, then on (it sets the flag through the config
  app's admin API and waits for legacy to pick it up), and on rust, which
  always checks per entity. Both legacy passes are compared with rust
  (`rulewheres:flag-off/...` and `rulewheres:...`). Socket results are split
  into the triples of the attrs the query reads (`visible`) and the other
  join-row triples (`extra`). On legacy, debugQuery's `rule-wheres` must show
  each probe's overload ran (its pinned where clause, or none for a probe
  whose overload throws next to one that converted) before the probe's
  `cel:*` ids are recorded as covered. `node rule-wheres.mjs <app> <token>`.
- `ref-topics.mjs` — reactive invalidation under `data.ref` / `auth.ref`
  rules (issue #59). Legacy prefetches a rule's refs through the reactive
  datalog-query-fn (cel.clj prefetch-data-refs → reactive/query.clj
  datalog-query-reactive!), which records each lookup's topics against the
  subscription; rust records the same lookups' topics
  (`perms::resolve_ref_path`). Three sessions (two signed-in users and a
  guest) subscribe to queries whose view rules use `data.ref` through one
  hop, two hops and a reverse link, a field rule with `data.ref`, and
  `auth.ref` through a reverse link from `$users`, with nested link forms and
  a where path reaching the same rules. One admin tx per phase then changes
  the ref targets (memberships added / removed / moved, including into an
  org whose docs had no member chain, an org renamed and back), unrelated
  data (another namespace, an org no doc is in), and the queried entities.
  A phase ends at a barrier: every session also subscribes to one `rtSync`
  row, which the admin bumps after the phase's tx, and the phase is over
  once each session has received the bump (both servers refresh a session's
  txs in order), so a slow recomputation can't spill into the next phase.
  Compared per phase and session (`reftopics:<phase>/<session>`): the
  queries whose result a `refresh-ok` computation changed, with the new
  result (`refreshed`), the queries that got a computation equal to what the
  client already held (`unchanged`), and refresh errors; then each session's folded subscription
  state (`reftopics:final/<session>`). Rust only: the `/metrics` refresh
  counters (`instant_refresh_queries_computed_total` / `_skipped_total`)
  must show the unrelated-namespace write (and the write to a member of an
  org without docs) recomputing none of the subscriptions, every one
  skipped by topics, and the first ref-target write recomputing some.
  One allowlist entry: legacy sends `unchanged` computations when only data
  the view rules hide changed (its result hash covers the unpermissioned
  datalog result), which the client applies as a no-op.
  `node ref-topics.mjs <app> <token>`.
- `errors.mjs` / `errors-allowed.json` — the error matrix: one probe per
  externally reachable legacy error type (`err:*` in surface.json) over HTTP
  and the ws session; the normalized envelope (status, type, message, hint)
  must match. Two probes race concurrent upserts on one new lookup value:
  every writer must succeed and share one entity, and a guest race under
  `create: newData.quantity < 100` / `update: false` must let no
  high-quantity write through, allow at least one low-quantity create per
  round, and leave one entity per lookup (the exact count of allowed racers
  is scheduler-dependent). The timeout probes hold `LOCK TABLE triples IN SHARE MODE` on
  each server's database so a transact outlives the 5s handler timeout
  (ws, `operation-timed-out`) or the 30s statement timeout (HTTP, `timeout`).
  `unreachable.json` lists the error types no request can produce, with the
  reason. `node errors.mjs <app> <token> <user-refresh-token>`.
- `schema.mjs` / `schema-allowed.json` — diffs the two live database
  catalogs (tables, columns, constraints, indexes, enums, functions,
  triggers): an upstream migration the vendored copy lacks fails CI here
  instead of at runtime. `node schema.mjs`.
- `stress.mjs` — scheduling stress: a large transact followed immediately by
  presence, a query and a broadcast on the same session; every op must be
  answered on both servers, peers must see the presence/broadcast, and the
  states must converge (the reply order is printed; both servers run a
  session's ops on legacy's group keys).
- `dash.mjs` step 39 drives the webhook management routes, the events a
  transaction queues and the payload for them on both servers; the seeded
  `fuzz-webhooks.mjs` layer compares event production over generated
  transactions.
- `dash.mjs` step 40 drives the dashboard's Google login (`/dash/oauth/start`
  with legacy's unconfigured client, every callback error path, a real Google
  rejection, the token errors), the get-a-db creation gates, `track-import`
  and the active-session stats; step 41 the admin magic-code routes
  (`send_magic_code` hands the code back, `verify_magic_code` signs in);
  step 42 the runtime OAuth routes (the `start` redirect through Google's
  real discovery document, the callback / token / id_token error surfaces,
  `openid-configuration`).
  `scripts/dash-login-test.mjs` (the `cargo test + e2e` job) runs the full
  Google round trip against a mock token endpoint.
- `lib.mjs` — capture clients, normalization, folding.
- `surface.mjs` / `surface.json` — the legacy server's public surface derived
  mechanically from the vendored source (every route table, ws op, tx-step
  op, InstaQL option and where operator, custom CEL overload, error type);
  `--check` runs in CI so the manifest can't drift from `LEGACY/`.
- `coverage-hook.mjs` / `coverage.mjs` / `coverage-baseline.json` — the
  capture clients and a wrapped `fetch` record which surface items a run
  exercised. "Covered" means the harness *sent* that route / op / option /
  operator to a server, or *saw* that error type from one, during a run whose
  comparisons all passed; it is a reachability count, not a per-item proof
  that both servers' responses were compared (the replay, dash, storage,
  error-matrix and fuzz layers are what compare, and every mismatch they find
  fails the run). `run.sh` prints per-group coverage with the uncovered list and
  fails if an item in the committed baseline is no longer exercised
  (`node coverage.mjs --write <file>` updates the baseline after adding
  coverage). `out-of-scope.json` names the hosted-only items (billing,
  backups / restores, sunset stages, Postmark sender verification, the
  operators' reports) and `unreachable.json` the error types no request can
  produce, with a reason each; they leave the counted total and are
  reported on their own line, so the percentage measures what a
  self-hosted server can serve. Groups `demo`, `health`, `core` and
  `ws-internal` are listed but not counted.

## Allowlists

`allowed-divergences.json` (replay, dash, storage, rule-wheres, ref-topics,
fuzz-perms, fuzz-schema, fuzz-presence, sync-fuzz, stream-fuzz and schema-push layers, keyed by `path`)
and `errors-allowed.json` (error matrix, keyed by `probe`) share one
strict entry format, checked by `loadAllowlist` / `allowDivergence` in
`lib.mjs`. An entry allows one documented difference, not whatever else later
shows up at the same path:

```json
{
  "path": "^dash:38-platform/transferRevoke$",
  "differs": ["^\\.(status|type|message|hint|keys|body)$"],
  "legacy": { "status": 500, "type": "unknown", "message": "Something went wrong. Sorry about this!" },
  "rust": { "status": 200, "body": { "count": 1 } },
  "reason": "why the difference is safe / decided",
  "citation": "LEGACY/...:line"
}
```

- `path` / `probe`: an anchored (`^...$`) regex over the compared path.
  Replay paths are `step:<step>/<conn>`, `final/<conn>/<section>` and
  `keyset/<op>/<key>`; dash paths `dash:<step>/<key>`; storage paths
  `storage:<step>/<key>`; ref-topics paths `reftopics:<phase>/<session>`;
  fuzz-perms paths `fuzzperms:<probe>/<session>` and
  `fuzzperms:admin-{query,transact}/<op>/<session>`; fuzz-schema paths
  `fuzzschema:<kind>/<op>[/<session>]`, with checkpoints named
  `fuzzschema:checkpoint/<label>`; fuzz-presence paths
  `presence:<probe>/<session>`, `presence:final/<session>` and
  `presence:<checkpoint>`; sync-fuzz paths `syncfuzz:<op-name>` (including
  `syncfuzz:final`); stream-fuzz paths `streamfuzz:<op-name>` (including
  `streamfuzz:final`); schema-push paths `schemapush:fixed/<probe>/<op>`
  and `schemapush:round/<n>/<op>` (`plan`, `apply`, `jobs`, `pull`,
  `data-<i>`, `cli-delete` / `cli-rename`); errors-allowed.json uses probe
  names.
- `differs` (required): anchored regexes over sub-paths of the compared value.
  Object keys and array indexes join with dots, as in the log's "first
  differing sub-path": `.status`, `.hint.debug-uri`, `.0.status`; `^$` is
  the whole value, for scalars such as the keyset "present" / "absent". The
  matcher masks every sub-path that matches on both sides (a key present on
  only one side counts as differing there), and what is left must be
  identical.
- `legacy` / `rust` (optional, but every current entry has both): each side
  must still match its documented behavior, as a deep subset. Object keys
  listed must match and extra keys are fine. Arrays must have the same length
  and match element by element. Scalars compare exactly. The operators are
  `{"$regex": "..."}`, `{"$type": "string" | "number" | "boolean" | "null" |
  "array" | "object"}` and `{"$absent": true}`. If either server changes
  behavior, the entry stops applying and the difference fails.
- Each layer loads only the entries whose path prefix it owns (replay:
  `step:` / `final/` / `keyset/`; dash: `dash:`; storage: `storage:`;
  rule-wheres: `rulewheres:`; ref-topics: `reftopics:`; fuzz-perms:
  `fuzzperms:`; presence: `presence:`; sync-fuzz: `syncfuzz:`; stream-fuzz:
  `streamfuzz:`). An
  entry no layer owns is a load error, and so is a malformed entry or an
  unknown field. If an owned entry allowed nothing in a run, the layer fails
  (`[STALE ALLOWLIST]`). The exception is `"flaky": true` with a
  `"flakyReason"`, which only logs `[STALE ALLOWLIST, flaky]`.
- Every allowed difference logs `allowed by <entry>; differing sub-paths:
  ...`. When an entry's path matched but its pins or sub-paths did not, the
  log says why next to the `DIVERGENCE` / `MISMATCH`.

`schema-allowed.json` is a separate format: `{category, pattern, side?,
reason}`. `pattern` is a start-anchored regex over a catalog row, and `side`
(`"legacy"` / `"rust"`) limits the entry to rows that only that database
has. An entry that allowed nothing fails `schema.mjs`.

This harness found (and pinned as regression coverage) real divergences during
development: deep-merge null semantics, system-catalog attr visibility,
`tx-step` vs `tx-steps` error wording, and subscribe-stream validation order.

The official SDK suites (`@instantdb/core`'s browser e2e, `instant-cli`'s e2e)
run against this same legacy stack and the rust server in the `sdk-suites`
CI job; see `scripts/sdk-suites/README.md`.
