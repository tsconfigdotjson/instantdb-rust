#!/usr/bin/env bash
# Boots the legacy server stack, provisions matching apps on the legacy and
# rust servers, and runs the differential replay + fuzz layers.
# Assumes the rust server is already running (RUST_URL, default :8888) against
# RUST_DATABASE_URL.
set -euo pipefail
cd "$(dirname "$0")"

RUST_URL="${RUST_URL:-http://localhost:8888}"
LEGACY_URL="${LEGACY_URL:-http://localhost:8891}"
KEEP="${KEEP:-0}"

# CI spreads the layers over parallel legs (the `differential` matrix in
# ci.yml). LAYERS="replay dash ..." runs only the named layers (default: all);
# SHARD=k/n runs only every n-th run of each layer, starting at the k-th (a
# seeded layer runs once per seed, an unseeded one once, so in shard 1).
# k may be a comma list of slots: 1,8/14 runs the runs of slots 1 and 8 of 14,
# twice the share of 8/14. A LAYERS entry can carry its own shard:
# LAYERS="dash perms:1/2 fuzz:1,13,25/50" (CI gives every leg its share this
# way, to keep the legs near the same measured cost). LAYER_SHARDS="race:2/3"
# overrides the shard for single layers without naming them in LAYERS.
# PINNED_RUNS="fuzz:130234=storagefuzz" moves single runs to a named leg:
# the leg whose LEG matches makes that run (whatever its LAYERS / SHARD say)
# and every other leg skips it, so one seed that costs several times its
# layer's others can sit on a short leg instead of lengthening the leg its
# shard picks. A pinned run still counts in its layer's shard order, so the
# layer's other runs stay on the legs they were on. With RUNS_DIR set, every
# run the full script would make is appended to $RUNS_DIR/planned and every
# run this invocation makes to $RUNS_DIR/ran; legs.sh checks that the legs
# together made each planned run exactly once.

# check_shard <name> <shard>: <shard> is <slots>/<n>, distinct slots in 1..n
check_shard() {
  local k n seen=","
  if [[ "$2" =~ ^[1-9][0-9]*(,[1-9][0-9]*)*/[1-9][0-9]*$ ]]; then
    n="${2#*/}"
    for k in $(tr ',' ' ' <<< "${2%/*}"); do
      if [ "$k" -gt "$n" ] || [[ "$seen" == *",$k,"* ]]; then n=""; break; fi
      seen="$seen$k,"
    done
    if [ -n "$n" ]; then return 0; fi
  fi
  echo "$1 must be k/n or k1,k2,.../n with distinct slots 1 <= k <= n, got: $2"; exit 1
}
SHARD="${SHARD:-1/1}"
check_shard SHARD "$SHARD"
LAYER_SHARDS="${LAYER_SHARDS:-}"
declare -A LAYER_SHARD=()
LAYER_NAMES=""
for spec in ${LAYERS:=}; do
  LAYER_NAMES="$LAYER_NAMES ${spec%%:*}"
  if [[ "$spec" == *:* ]]; then
    check_shard "LAYERS entry ${spec%%:*}" "${spec#*:}"
    LAYER_SHARD[${spec%%:*}]="${spec#*:}"
  fi
done
for spec in $LAYER_SHARDS; do
  if [[ "$spec" != *:* ]]; then
    echo "LAYER_SHARDS entries must be <layer>:k/n, got: $spec"; exit 1
  fi
  check_shard "LAYER_SHARDS entry ${spec%%:*}" "${spec#*:}"
  LAYER_SHARD[${spec%%:*}]="${spec#*:}"
done
PINNED_RUNS="${PINNED_RUNS:-}"
LEG="${LEG:-}"
for spec in $PINNED_RUNS; do
  if ! [[ "$spec" =~ ^[a-z]+(:[0-9]+)?=[A-Za-z0-9_-]+$ ]]; then
    echo "PINNED_RUNS entries must be <layer>[:<seed>]=<leg>, got: $spec"; exit 1
  fi
done
if [ -n "$PINNED_RUNS" ] && [ -z "$LEG" ]; then
  echo "PINNED_RUNS needs LEG (this leg's name), or the pinned runs would run nowhere"; exit 1
fi
RUNS_DIR="${RUNS_DIR:-}"
if [ -n "$RUNS_DIR" ]; then
  mkdir -p "$RUNS_DIR"
  rm -f "$RUNS_DIR/planned" "$RUNS_DIR/ran" "$RUNS_DIR/results" "$RUNS_DIR/seeds"
fi
declare -A RUN_COUNT=()
# want <layer>[:<seed>]: whether this invocation makes that run
want() {
  local base="${1%%:*}" i shard spec pinned=""
  i="${RUN_COUNT[$base]:-0}"
  RUN_COUNT[$base]=$((i + 1))
  if [ -n "$RUNS_DIR" ]; then echo "$1" >> "$RUNS_DIR/planned"; fi
  for spec in $PINNED_RUNS; do
    if [ "${spec%=*}" = "$1" ]; then pinned="${spec#*=}"; fi
  done
  if [ -n "$pinned" ]; then
    if [ "$pinned" != "$LEG" ]; then return 1; fi
  else
    if [ -n "$LAYERS" ] && [[ " $LAYER_NAMES " != *" $base "* ]]; then return 1; fi
    shard="${LAYER_SHARD[$base]:-$SHARD}"
    if [[ ",${shard%/*}," != *",$((i % ${shard#*/} + 1)),"* ]]; then return 1; fi
  fi
  if [ -n "$RUNS_DIR" ]; then echo "$1" >> "$RUNS_DIR/ran"; fi
}

# Seed plan. A seeded layer runs its fixed seeds (FUZZ_PERMS_SEEDS, ...: the
# pinned regression seeds) plus, when FUZZ_FRESH_SEEDS names it, N fresh seeds:
# FUZZ_FRESH_SEEDS="fuzz:40 perms:12 ..." gives layer L the seeds
# 100000 + FUZZ_SEED_ROTATION*N ... + N-1, so each rotation explores seeds no
# other rotation ran (above every fixed seed). CI's scheduled and nightly runs
# use the workflow run number as the rotation: every scheduled run gets new
# seeds, every leg of one run (and a re-run of it) the same ones, and a
# dispatch with `seed_rotation=<n>` replays run n's set. FUZZ_EXTRA_SEEDS=
# "perms:100123 fuzz:5" appends specific seeds (a manual re-run of a failing
# seed). A seed already in a layer's list is not added again. The whole plan
# is printed below, so every seed a run used is in its log; with RUNS_DIR set
# it also goes to $RUNS_DIR/seeds, and each run's result and re-run command to
# $RUNS_DIR/results (legs.sh summary).
#   layer  seeds-var  default-seeds  rounds-var  default-rounds
SEED_LAYERS=(
  "conflicts TX_CONFLICT_SEEDS 1,2,3 TX_CONFLICT_TXS 60"
  "fuzz FUZZ_SEEDS 42,99 FUZZ_ROUNDS 60"
  "fuzzschema FUZZ_SCHEMA_SEEDS 31,32 FUZZ_SCHEMA_ROUNDS 200"
  "perms FUZZ_PERMS_SEEDS 7,8,9 FUZZ_PERMS_ROUNDS 120"
  "presence FUZZ_PRESENCE_SEEDS 101,102,103 FUZZ_PRESENCE_ROUNDS 100"
  "storagefuzz FUZZ_STORAGE_SEEDS 201,202 FUZZ_STORAGE_ROUNDS 80"
  "syncfuzz FUZZ_SYNC_SEEDS 301,302,308 FUZZ_SYNC_ROUNDS 60"
  "streamfuzz FUZZ_STREAMS_SEEDS 401,402 FUZZ_STREAMS_ROUNDS 30"
  "webhookfuzz FUZZ_WEBHOOKS_SEEDS 501,502 FUZZ_WEBHOOKS_ROUNDS 18"
  "authfuzz FUZZ_AUTH_SEEDS 501,502,503 FUZZ_AUTH_ROUNDS 40"
  "schemapush FUZZ_SCHEMAPUSH_SEEDS 601,602,603,607 FUZZ_SCHEMAPUSH_ROUNDS 30"
  "dashfuzz FUZZ_DASH_SEEDS 701,702,703 FUZZ_DASH_ROUNDS 80"
  "celerrors FUZZ_CELERRORS_SEEDS 801 FUZZ_CELERRORS_ROUNDS 40"
  "linkperms FUZZ_LINKPERMS_SEEDS 901 FUZZ_LINKPERMS_ROUNDS 30"
  "race FUZZ_RACE_SEEDS 1,2,3 FUZZ_RACE_ROUNDS 30"
)
declare -A PLAN_SEEDS=() SEEDS_VAR=() ROUNDS_VAR=() ROUNDS=()
SEED_ORDER=""
for row in "${SEED_LAYERS[@]}"; do
  read -r l sv sd rv rd <<< "$row"
  SEED_ORDER="$SEED_ORDER $l"
  SEEDS_VAR[$l]="$sv"
  ROUNDS_VAR[$l]="$rv"
  ROUNDS[$l]="${!rv:-$rd}"
  PLAN_SEEDS[$l]="$(echo ${!sv:-${sd//,/ }})"
done
FUZZ_FRESH_SEEDS="${FUZZ_FRESH_SEEDS:-}"
# (commas also separate entries: a dispatch input is easy to type that way)
FUZZ_EXTRA_SEEDS="${FUZZ_EXTRA_SEEDS:-}"
FUZZ_EXTRA_SEEDS="${FUZZ_EXTRA_SEEDS//,/ }"
for spec in $FUZZ_FRESH_SEEDS $FUZZ_EXTRA_SEEDS; do
  if [[ "$spec" != *:* ]] || [ -z "${SEEDS_VAR[${spec%%:*}]:-}" ] || ! [[ "${spec#*:}" =~ ^[0-9]+$ ]]; then
    echo "FUZZ_FRESH_SEEDS / FUZZ_EXTRA_SEEDS entries must be <seeded layer>:<number> (layers:$SEED_ORDER), got: $spec"; exit 1
  fi
done
FUZZ_SEED_ROTATION="${FUZZ_SEED_ROTATION:-}"
if [ -n "$FUZZ_FRESH_SEEDS" ]; then
  # outside CI: the current UTC 6-hour slot, printed below
  FUZZ_SEED_ROTATION="${FUZZ_SEED_ROTATION:-$(( $(date -u +%s) / 21600 ))}"
  if ! [[ "$FUZZ_SEED_ROTATION" =~ ^[0-9]+$ ]]; then
    echo "FUZZ_SEED_ROTATION must be a non-negative integer, got: $FUZZ_SEED_ROTATION"; exit 1
  fi
fi
add_seed() {
  if [[ " ${PLAN_SEEDS[$1]} " != *" $2 "* ]]; then PLAN_SEEDS[$1]="$(echo ${PLAN_SEEDS[$1]} $2)"; fi
}
for spec in $FUZZ_FRESH_SEEDS; do
  n="${spec#*:}"
  for ((i = 0; i < n; i++)); do add_seed "${spec%%:*}" $((100000 + 10#$FUZZ_SEED_ROTATION * n + i)); done
done
for spec in $FUZZ_EXTRA_SEEDS; do add_seed "${spec%%:*}" "$((10#${spec#*:}))"; done
# seed_rounds <seed> <rounds> "<seed>:<rounds> ...": the rounds for one seed,
# so a PR run can take a nightly regression seed just past the round that
# found it while the layer's other seeds keep the PR depth
seed_rounds() {
  local seed="$1" rounds="$2" spec
  for spec in $3; do
    if [ "${spec%%:*}" = "$seed" ]; then rounds="${spec#*:}"; fi
  done
  echo "$rounds"
}
# run_rounds <layer> <seed>: the rounds that seed runs at
run_rounds() {
  # FUZZ_<layer>_SEED_ROUNDS, next to the layer's FUZZ_<layer>_ROUNDS
  local per_seed="${ROUNDS_VAR[$1]%_ROUNDS}_SEED_ROUNDS"
  seed_rounds "$2" "${ROUNDS[$1]}" "${!per_seed:-}"
}
# rerun_cmd <run>: the local command that makes that one run again
rerun_cmd() {
  local l="${1%%:*}" s="${1#*:}"
  if [ "$1" != "$l" ] && [ -n "${SEEDS_VAR[$l]:-}" ]; then
    echo "LAYERS=$l ${SEEDS_VAR[$l]}=$s ${ROUNDS_VAR[$l]}=$(run_rounds "$l" "$s") ./scripts/differential/run.sh"
  else
    echo "LAYERS=$l ./scripts/differential/run.sh"
  fi
}
echo "== seed plan =="
if [ -n "$FUZZ_FRESH_SEEDS" ]; then
  echo "seed rotation $FUZZ_SEED_ROTATION; fresh seeds per layer: $FUZZ_FRESH_SEEDS"
else
  echo "fixed seeds only (FUZZ_FRESH_SEEDS unset)"
fi
if [ -n "$FUZZ_EXTRA_SEEDS" ]; then echo "extra seeds: $FUZZ_EXTRA_SEEDS"; fi
for l in $SEED_ORDER; do
  printf '%-12s %s=%-4s seeds: %s\n' "$l" "${ROUNDS_VAR[$l]}" "${ROUNDS[$l]}" "${PLAN_SEEDS[$l]}"
  if [ -n "$RUNS_DIR" ]; then
    printf '%s\t%s\t%s\t%s\n' "$l" "${ROUNDS_VAR[$l]}" "${ROUNDS[$l]}" "${PLAN_SEEDS[$l]}" >> "$RUNS_DIR/seeds"
  fi
done
for l in $SEED_ORDER; do
  per_seed="${ROUNDS_VAR[$l]%_ROUNDS}_SEED_ROUNDS"
  if [ -n "${!per_seed:-}" ]; then echo "$l per-seed rounds: ${!per_seed}"; fi
done
for spec in $PINNED_RUNS; do
  run="${spec%=*}"
  echo "pinned: $run runs on the ${spec#*=} leg"
  # a stale pin (its seed left the list) moves nothing: say so
  if [[ "$run" == *:* ]] && [[ " ${PLAN_SEEDS[${run%%:*}]:-} " != *" ${run#*:} "* ]]; then
    echo "  (warning: $run is not in the seed plan; the pin has no effect)"
  fi
done
if [ -n "$RUNS_DIR" ]; then
  printf 'rotation\t%s\t%s\t%s\n' "${FUZZ_SEED_ROTATION:--}" "${FUZZ_FRESH_SEEDS:--}" "${FUZZ_EXTRA_SEEDS:--}" >> "$RUNS_DIR/seeds"
fi
# the knobs a run depends on besides its seeds (all of them non-secret)
knobs() {
  env | grep -E '^(FUZZ_|TX_CONFLICT_|LAYERS=|SHARD=|LAYER_SHARDS=|PINNED_RUNS=|LEG=|STRESS_TRIPLES=|VEDGE_)' | sort || true
}
# every run this invocation made, in order, with its result
RESULTS=()
record() {
  RESULTS+=("$1 $2")
  if [ -n "$RUNS_DIR" ]; then
    printf '%s\t%s\t%s\n' "$1" "$2" "$(rerun_cmd "$1")" >> "$RUNS_DIR/results"
  fi
}

echo "== legacy surface manifest =="
node surface.mjs --check
echo "== differential frame-wait self-test =="
node wait-frames.test.mjs
echo "== differential cancelled-refresh self-test =="
node cancelled-refresh.test.mjs
echo "== differential legacy attr-cache lag self-test =="
node attr-cache-lag.test.mjs
echo "== differential inferred-type refresh race self-test =="
node inferred-race.test.mjs
echo "== differential attr-cache drift self-test =="
node attr-cache-stale.test.mjs
echo "== differential stale legacy session self-test =="
node stale-session.test.mjs
echo "== differential string-order page flags self-test =="
node string-order-flags.test.mjs
echo "== differential paged disjunct where-row self-test =="
node paged-disjunct.test.mjs
echo "== differential diverted page-subscribe self-test =="
node diverted-subs.test.mjs
echo "== differential re-registered query self-test =="
node stray-query.test.mjs
echo "== differential per-subscription checkpoint excuse self-test =="
node checkpoint-subs.test.mjs
echo "== differential mixed fixed-id hash self-test =="
node id-hash.test.mjs
echo "== differential core fuzz exceptions self-test =="
node fuzz-exceptions.test.mjs
echo "== differential link rule exceptions self-test =="
node link-perms-exceptions.test.mjs
echo "== differential webhook event barrier self-test =="
node webhook-barrier.test.mjs
echo "== differential value-edge battery self-test =="
node value-edges.test.mjs
echo "== differential auth fuzz plan self-test =="
node auth-plan.test.mjs
echo "== differential legacy job deadlock self-test =="
node job-deadlock.test.mjs
echo "== differential legacy unique-job cut value self-test =="
node job-unique-cut.test.mjs
echo "== differential lookup id inferred-type self-test =="
node lookup-id-types.test.mjs
export COVERAGE_FILE="${COVERAGE_FILE:-$(pwd)/.coverage.jsonl}"
rm -f "$COVERAGE_FILE"

echo "== booting legacy stack =="
docker compose up -d --quiet-pull

cleanup() {
  if [ "$KEEP" != "1" ]; then
    docker compose down -v > /dev/null 2>&1 || true
  fi
}
trap cleanup EXIT

echo "== waiting for legacy server =="
for i in $(seq 1 180); do
  if curl -sf "$LEGACY_URL/" > /dev/null 2>&1; then
    echo "legacy server is up"
    break
  fi
  if [ "$i" = "180" ]; then
    echo "legacy server failed to come up"; docker compose logs legacy-server | tail -50; exit 1
  fi
  sleep 2
done

echo "== provisioning =="
APP_ID=$(python3 -c "import uuid; print(uuid.uuid4())")
TOKEN=$(python3 -c "import uuid; print(uuid.uuid4())")
./provision.sh "$APP_ID" "$TOKEN"

# Every layer runs even when an earlier one fails, so one CI round reports
# them all; the script fails at the end if any did.
FAILED_LAYERS=""
layer() {
  local name="$1"; shift
  if ! want "$name"; then
    echo "(not in this leg: $name)"
    return 0
  fi
  if "$@"; then
    record "$name" pass
  else
    FAILED_LAYERS="$FAILED_LAYERS $name"
    echo "LAYER FAILED: $name"
    record "$name" FAIL
  fi
}

echo "== schema parity =="
layer schema node schema.mjs

echo "== differential replay =="
layer replay node replay.mjs "$APP_ID" "$APP_ID" "$TOKEN"

echo "== ref-rule invalidation =="
# subscriptions under data.ref / auth.ref rules, refreshed by ref-target
# writes only (issue #59)
RT_APP=$(python3 -c "import uuid; print(uuid.uuid4())")
RT_TOKEN=$(python3 -c "import uuid; print(uuid.uuid4())")
./provision.sh "$RT_APP" "$RT_TOKEN"
layer reftopics node ref-topics.mjs "$RT_APP" "$RT_TOKEN"

echo "== dashboard/CLI routes =="
DASH_APP=$(python3 -c "import uuid; print(uuid.uuid4())")
DASH_TOKEN=$(python3 -c "import uuid; print(uuid.uuid4())")
DASH_APP2=$(python3 -c "import uuid; print(uuid.uuid4())")
DASH_TOKEN2=$(python3 -c "import uuid; print(uuid.uuid4())")
# a dashboard refresh token for the first app's creator: the CLI's app /
# info / claim / auth routes take one instead of the admin token
DASH_USER_TOKEN=$(python3 -c "import uuid; print(uuid.uuid4())")
./provision.sh "$DASH_APP" "$DASH_TOKEN" "$DASH_USER_TOKEN"
./provision.sh "$DASH_APP2" "$DASH_TOKEN2"
layer dash env DASH_USER_TOKEN="$DASH_USER_TOKEN" node dash.mjs "$DASH_APP" "$DASH_TOKEN" "$DASH_APP2" "$DASH_TOKEN2"

echo "== storage routes =="
STORAGE_APP=$(python3 -c "import uuid; print(uuid.uuid4())")
STORAGE_TOKEN=$(python3 -c "import uuid; print(uuid.uuid4())")
./provision.sh "$STORAGE_APP" "$STORAGE_TOKEN"
layer storage node storage.mjs "$STORAGE_APP" "$STORAGE_TOKEN"
echo "== rule-where rewriter =="
# legacy's rule-wheres flag on for this app only (rule-wheres.mjs)
RW_APP=$(python3 -c "import uuid; print(uuid.uuid4())")
RW_TOKEN=$(python3 -c "import uuid; print(uuid.uuid4())")
./provision.sh "$RW_APP" "$RW_TOKEN"
layer rulewheres node rule-wheres.mjs "$RW_APP" "$RW_TOKEN"

echo "== error matrix =="
ERR_APP=$(python3 -c "import uuid; print(uuid.uuid4())")
ERR_TOKEN=$(python3 -c "import uuid; print(uuid.uuid4())")
ERR_USER_TOKEN=$(python3 -c "import uuid; print(uuid.uuid4())")
./provision.sh "$ERR_APP" "$ERR_TOKEN" "$ERR_USER_TOKEN"
layer errors node errors.mjs "$ERR_APP" "$ERR_TOKEN" "$ERR_USER_TOKEN"

echo "== scheduling stress =="
STRESS_APP=$(python3 -c "import uuid; print(uuid.uuid4())")
STRESS_TOKEN=$(python3 -c "import uuid; print(uuid.uuid4())")
./provision.sh "$STRESS_APP" "$STRESS_TOKEN"
layer stress node stress.mjs "$STRESS_APP" "$STRESS_APP" "$STRESS_TOKEN" "${STRESS_TRIPLES:-400}"

echo "== concurrent transact conflicts =="
# rust-only (issue #53): overlapping concurrent transacts never get a 5xx
for SEED in ${PLAN_SEEDS[conflicts]}; do
  want "conflicts:$SEED" || continue
  TC_APP=$(python3 -c "import uuid; print(uuid.uuid4())")
  TC_TOKEN=$(python3 -c "import uuid; print(uuid.uuid4())")
  ./provision.sh "$TC_APP" "$TC_TOKEN" > /dev/null
  if node tx-conflicts.mjs "$TC_APP" "$TC_TOKEN" "$SEED" "${ROUNDS[conflicts]}"; then
    record "conflicts:$SEED" pass
  else
    FAILED_LAYERS="$FAILED_LAYERS conflicts:$SEED"
    echo "LAYER FAILED: conflicts:$SEED"
    record "conflicts:$SEED" FAIL
  fi
done

echo "== fuzz layer =="
# FUZZ_SEEDS: fixed seeds (every run); scheduled runs add fresh seeds from
# FUZZ_FRESH_SEEDS (see the seed plan above), so they keep exploring new
# scripts while any failure stays reproducible from the seed it prints. Every
# seed runs; failures are listed at the end.
SEEDS="${PLAN_SEEDS[fuzz]}"
FUZZ_FAILED=""
for SEED in $SEEDS; do
  want "fuzz:$SEED" || continue
  FUZZ_APP=$(python3 -c "import uuid; print(uuid.uuid4())")
  FUZZ_TOKEN=$(python3 -c "import uuid; print(uuid.uuid4())")
  ./provision.sh "$FUZZ_APP" "$FUZZ_TOKEN" > /dev/null
  if node fuzz.mjs "$FUZZ_APP" "$FUZZ_APP" "$FUZZ_TOKEN" "$SEED" "${ROUNDS[fuzz]}"; then
    record "fuzz:$SEED" pass
  else
    FUZZ_FAILED="$FUZZ_FAILED fuzz:$SEED"
    record "fuzz:$SEED" FAIL
  fi
done
# Seeded layers run on their own apps, so several seeds can run at once. Each
# *_JOBS knob caps how many seeds of that layer run concurrently (default 1:
# unchanged serial behaviour). Their logs are buffered and printed in seed
# order so a failure stays readable.
seeded_seed() {
  local layer="$1" seed="$2" app token
  app=$(python3 -c "import uuid; print(uuid.uuid4())")
  token=$(python3 -c "import uuid; print(uuid.uuid4())")
  ./provision.sh "$app" "$token" > /dev/null || return 1
  case "$layer" in
    fuzzschema) node fuzz-schema.mjs "$app" "$app" "$token" "$seed" "$(run_rounds fuzzschema "$seed")" ;;
    perms) node fuzz-perms.mjs "$app" "$app" "$token" "$seed" "$(run_rounds perms "$seed")" ;;
    presence) node fuzz-presence.mjs "$app" "$app" "$token" "$seed" "$(run_rounds presence "$seed")" ;;
    storagefuzz) node fuzz-storage.mjs "$app" "$app" "$token" "$seed" "$(run_rounds storagefuzz "$seed")" ;;
    syncfuzz) node fuzz-sync.mjs "$app" "$app" "$token" "$seed" "$(run_rounds syncfuzz "$seed")" ;;
    streamfuzz) node fuzz-streams.mjs "$app" "$app" "$token" "$seed" "$(run_rounds streamfuzz "$seed")" ;;
    webhookfuzz) node fuzz-webhooks.mjs "$app" "$app" "$token" "$seed" "$(run_rounds webhookfuzz "$seed")" ;;
    authfuzz) node fuzz-auth.mjs "$app" "$app" "$token" "$seed" "$(run_rounds authfuzz "$seed")" ;;
    schemapush) node fuzz-schema-push.mjs "$app" "$app" "$token" "$seed" "$(run_rounds schemapush "$seed")" ;;
    dashfuzz) node fuzz-dash.mjs "$app" "$app" "$token" "$seed" "$(run_rounds dashfuzz "$seed")" ;;
    celerrors) node cel-errors.mjs "$app" "$app" "$token" "$seed" "$(run_rounds celerrors "$seed")" ;;
    linkperms) node fuzz-link-perms.mjs "$app" "$app" "$token" "$seed" "$(run_rounds linkperms "$seed")" ;;
    *) echo "unknown seeded layer: $layer"; return 1 ;;
  esac
}
run_seeded_layer() {
  local layer="$1" jobs="$2" seed logs run=""
  shift 2
  logs=$(mktemp -d)
  for seed in "$@"; do
    want "$layer:$seed" || continue
    run="$run $seed"
    # Log a start marker now: the seed's own output is buffered until it
    # finishes, so this is what per-seed CI timing is read from.
    echo "$layer: seed=$seed starting"
    (
      if seeded_seed "$layer" "$seed" > "$logs/$seed.log" 2>&1; then
        echo 0 > "$logs/$seed.rc"
      else
        echo 1 > "$logs/$seed.rc"
      fi
    ) &
    while [ "$(jobs -rp | wc -l)" -ge "$jobs" ]; do wait -n || true; done
  done
  wait
  for seed in $run; do
    cat "$logs/$seed.log"
    if [ "$(cat "$logs/$seed.rc" 2>/dev/null)" = "0" ]; then
      record "$layer:$seed" pass
    else
      FUZZ_FAILED="$FUZZ_FAILED $layer:$seed"
      record "$layer:$seed" FAIL
    fi
  done
  rm -rf "$logs"
}
# schema-evolution fuzz: inline add-attr / update-attr / delete-attr /
# restore-attr interleaved with data writes, one-shot queries (where / order /
# pagination) and live subscriptions, with admin and non-admin sessions
# (fuzz-schema.mjs). Every transact outcome (including the full error envelope),
# query result, settled subscription state and the attrs seen in init-ok /
# refresh-ok are compared; a legacy session whose cache has not caught up is
# accepted only when a fresh legacy probe agrees with rust.
SCHEMA_SEEDS="${PLAN_SEEDS[fuzzschema]}"
run_seeded_layer fuzzschema "${FUZZ_SCHEMA_JOBS:-1}" $SCHEMA_SEEDS
# permissions + concurrency fuzz: generated rules, four concurrent sessions,
# subscriptions compared at settled checkpoints (fuzz-perms.mjs). A seed is
# mostly waiting for streams to go quiet, so its seeds are the most parallel
# layer: CI runs four at a time.
PERMS_SEEDS="${PLAN_SEEDS[perms]}"
run_seeded_layer perms "${FUZZ_PERMS_JOBS:-1}" $PERMS_SEEDS
# rooms / presence fuzz: concurrent old and new clients join / leave / set
# presence / broadcast over several rooms, with re-joins, invalid ops and
# /admin/rooms/presence reads (fuzz-presence.mjs). Each seed folds the settled
# client state and compares every ack / error / broadcast / admin shape.
PRESENCE_SEEDS="${PLAN_SEEDS[presence]}"
run_seeded_layer presence "${FUZZ_PRESENCE_JOBS:-1}" $PRESENCE_SEEDS
# storage / $files fuzz: admin and client uploads, signed upload consumption,
# overwrites, odd / blank paths, content-type / disposition variants, deletes,
# signed downloads, $files queries / pagination / links, impersonated admin
# calls and generated $files rules (fuzz-storage.mjs). Every HTTP response,
# query result, download fetch and settled subscription state is compared.
# A seed is mostly waiting on uploads/downloads, so run several at once.
STORAGE_SEEDS="${PLAN_SEEDS[storagefuzz]}"
run_seeded_layer storagefuzz "${FUZZ_STORAGE_JOBS:-1}" $STORAGE_SEEDS
# sync-table fuzz: seeded start-sync over every supported order, random
# creates / updates / deletes / links from several sessions, view rules,
# remove-sync, reconnects with resync-table from the last seen tx, an attr
# added after a sub started, and a >100-tx burst (fuzz-sync.mjs). Every sync
# frame, its batching and tx-id watermarks, and the folded client store are
# compared.
SYNC_SEEDS="${PLAN_SEEDS[syncfuzz]}"
run_seeded_layer syncfuzz "${FUZZ_SYNC_JOBS:-1}" $SYNC_SEEDS
# stream fuzz: seeded create / append / done / abort / subscribe from an
# offset / reconnect / unsubscribe sequences over client, signed-in and admin
# writers under generated $streams rules, with late and concurrent readers,
# unicode / empty / multi-chunk / >1MB appends, a writer resume after a flush
# and every invalid parameter envelope (fuzz-streams.mjs). The folded reader
# byte stream, delivery projections, writer flush watermarks and acks are
# compared.
STREAM_SEEDS="${PLAN_SEEDS[streamfuzz]}"
run_seeded_layer streamfuzz "${FUZZ_STREAMS_JOBS:-1}" $STREAM_SEEDS
# webhook event production: generated namespaces / action subsets, then
# creates, updates, merges, deletes (including missing and cascades), link /
# unlink, multi-entity and non-webhook namespaces, and lookup upserts. Every
# transaction compares the set of events each webhook queued on legacy vs rust
# and each new event's decoded payload records (fuzz-webhooks.mjs).
WEBHOOK_SEEDS="${PLAN_SEEDS[webhookfuzz]}"
run_seeded_layer webhookfuzz "${FUZZ_WEBHOOKS_JOBS:-1}" $WEBHOOK_SEEDS
# auth-flow fuzz: guest / magic-code / refresh-token / signout / admin user
# sequences under generated $users create / view rules (fuzz-auth.mjs). The
# fixed prefix always covers wrong / reused / expired codes, guest upgrades,
# signout by email / id / token, deleted-user tokens and malformed parameters.
AUTH_SEEDS="${PLAN_SEEDS[authfuzz]}"
run_seeded_layer authfuzz "${FUZZ_AUTH_JOBS:-1}" $AUTH_SEEDS
# server-side schema planner fuzz (`schema/push/{plan,apply}`, what
# @instantdb/platform's schemaPush calls): generated schema evolutions from the
# pulled schema each round, valid and invalid, both check_types /
# supports_background_updates values, interleaved data writes so the indexing
# jobs run against real data (fuzz-schema-push.mjs). The plan steps, error
# envelopes, apply results, settled jobs and pulled schema are compared.
SCHEMAPUSH_SEEDS="${PLAN_SEEDS[schemapush]}"
run_seeded_layer schemapush "${FUZZ_SCHEMAPUSH_JOBS:-1}" $SCHEMAPUSH_SEEDS
# dashboard / platform route fuzz: several dashboard users interleave app
# create / get / delete / rename / admin-token rotation, rules and schema
# reads, app and org invites (send / revoke / accept / decline, aged
# invites), member role changes and removals, org create / get / rename /
# delete and app transfers, under every token kind (member, admin token,
# another app's admin token, PAT, unknown, malformed, none) and apps / orgs
# with and without a members-capable plan (fuzz-dash.mjs). Every status and
# error envelope, the fields the dashboard / CLI read off each success, and
# interleaved GET /dash and GET /dash/orgs/:id snapshots are compared.
DASH_FUZZ_SEEDS="${PLAN_SEEDS[dashfuzz]}"
run_seeded_layer dashfuzz "${FUZZ_DASH_JOBS:-1}" $DASH_FUZZ_SEEDS
# CEL runtime errors in permission rules (cel-errors.mjs): rules that throw
# while they are evaluated (division / modulo by zero, overflow, missing map
# keys and fields, bad indexes, overload and conversion failures, non-bool
# operands, ref() paths with no attribute) alone and nested in && / || / !,
# ternaries, comprehensions, binds and field rules, as view / create / update
# / delete rules. Every probe is sent over the socket, impersonated admin HTTP
# and the perms-check sandbox routes; the whole envelope (hint.error.type and
# the sandbox's CEL message included) or the success outcome is compared.
# The fixed probes run in every seed; the seed adds generated rules.
CELERRORS_SEEDS="${PLAN_SEEDS[celerrors]}"
run_seeded_layer celerrors "${FUZZ_CELERRORS_JOBS:-1}" $CELERRORS_SEEDS
# link / unlink permission rules (fuzz-link-perms.mjs): explicit rules by
# label and $default on either side of a link and the update + view fallback,
# every binding, and transactions that mix creates, updates, deletes, links,
# unlinks, rule params, lookups and inline attrs. Each transaction goes
# through the perms-check sandbox and then the socket or impersonated admin
# HTTP; the check list, the reply envelope, the stored state and a live
# subscription are compared. Fixed worlds run in every seed.
LINKPERMS_SEEDS="${PLAN_SEEDS[linkperms]}"
run_seeded_layer linkperms "${FUZZ_LINKPERMS_JOBS:-1}" $LINKPERMS_SEEDS
# subscription race fuzz (issue #51): rust-only invariants for queries
# registered while transactions are in flight, against a rust server booted
# with INSTANT_CHAOS_DELAY_MS (RACE_URL; defaults to RUST_URL)
for SEED in ${PLAN_SEEDS[race]}; do
  want "race:$SEED" || continue
  RZ_APP=$(python3 -c "import uuid; print(uuid.uuid4())")
  RZ_TOKEN=$(python3 -c "import uuid; print(uuid.uuid4())")
  ./provision.sh "$RZ_APP" "$RZ_TOKEN" > /dev/null
  if RACE_URL="${RACE_URL:-$RUST_URL}" node fuzz-race.mjs "$RZ_APP" "$RZ_TOKEN" "$SEED" "${ROUNDS[race]}"; then
    record "race:$SEED" pass
  else
    FUZZ_FAILED="$FUZZ_FAILED race:$SEED"
    record "race:$SEED" FAIL
  fi
done
# this leg's runs, results and re-run commands in the job summary (CI)
write_summary() {
  local entry run cmd
  {
    echo "### differential leg: \`LAYERS=${LAYERS:-all} SHARD=$SHARD LAYER_SHARDS=${LAYER_SHARDS:-none}${LEG:+ LEG=$LEG}${PINNED_RUNS:+ PINNED_RUNS=$PINNED_RUNS}\`"
    echo
    if [ -n "$FUZZ_FRESH_SEEDS" ]; then
      echo "Seed rotation **$FUZZ_SEED_ROTATION**, fresh seeds per layer: \`$FUZZ_FRESH_SEEDS\`${FUZZ_EXTRA_SEEDS:+, extra seeds: \`$FUZZ_EXTRA_SEEDS\`}"
    else
      echo "Fixed seeds only${FUZZ_EXTRA_SEEDS:+, extra seeds: \`$FUZZ_EXTRA_SEEDS\`}"
    fi
    echo
    echo "| run | result | re-run locally (rust server up, from the repo root) |"
    echo "|---|---|---|"
    for entry in "${RESULTS[@]}"; do
      run="${entry%% *}"
      cmd="$(rerun_cmd "$run")"
      echo "| \`$run\` | ${entry#* } | \`$cmd\` |"
    done
    echo
    echo "<details><summary>knobs</summary>"
    echo
    echo '```'
    knobs
    echo '```'
    echo
    echo "</details>"
  } >> "$GITHUB_STEP_SUMMARY"
}
if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then write_summary; fi

if [ -n "$FUZZ_FAILED" ]; then
  echo "FUZZ FAILED for seeds:$FUZZ_FAILED"
  echo "  re-run one seed (same rounds; the knobs below are the rest of this run's settings):"
  for run in $FUZZ_FAILED; do
    echo "    $(rerun_cmd "$run")"
  done
  echo "  knobs:"
  knobs | sed 's/^/    /'
  FAILED_LAYERS="$FAILED_LAYERS fuzz"
fi

if [ -n "$FAILED_LAYERS" ]; then
  echo "DIFFERENTIAL HARNESS FAILED:$FAILED_LAYERS"
  exit 1
fi

if [ -n "$LAYERS" ] || [ "$SHARD" != "1/1" ] || [ -n "$LAYER_SHARDS" ] || [ -n "$PINNED_RUNS" ]; then
  # a part of the harness covers part of the surface: CI checks the baseline
  # against the union of every leg's records (legs.sh)
  echo "DIFFERENTIAL HARNESS PASSED (LAYERS=${LAYERS:-all} SHARD=$SHARD LAYER_SHARDS=${LAYER_SHARDS:-none}${PINNED_RUNS:+ LEG=$LEG PINNED_RUNS=$PINNED_RUNS}; coverage is checked across legs)"
  exit 0
fi

echo "== legacy surface coverage =="
node coverage.mjs --check "$COVERAGE_FILE"

echo "DIFFERENTIAL HARNESS PASSED"
