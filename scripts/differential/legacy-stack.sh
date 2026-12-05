#!/usr/bin/env bash
# CI helper: boot the legacy stack (docker-compose.yml) in the background and
# wait for it later, so the image pulls overlap the rust binary download,
# migrations and boot instead of sitting on the critical path.
#
#   nohup scripts/differential/legacy-stack.sh start > /tmp/legacy-up.log 2>&1 &
#   ...
#   scripts/differential/legacy-stack.sh wait <legacy url> <http wait seconds>
#
# `start` pulls every image in parallel (compose would otherwise fetch the
# dependency images in order and leave the large ghcr server image last), each
# pull bounded by `timeout` and retried, then runs a bounded `compose up`, and
# finally writes its exit status to /tmp/legacy-up.rc. Each step logs a
# timestamped line to stdout (/tmp/legacy-up.log); each image's full `docker
# pull` output goes to /tmp/legacy-pull/<image>.log.
#
# Why bounded + retried: on run 47305434372 the ~480 MB
# ghcr.io/instantdb/server:latest pull never finished on two legs (seeds-2,
# seeds-7) within the old 180s wait, while the three small images had pulled.
# A killed pull keeps its completed layers, so a retry resumes rather than
# restarts and gets a fresh registry connection instead of the stalled one.
#
# `wait` blocks until `start` has finished (its deadline follows from the
# bounds below, measured from when `start` began), then until the legacy
# server answers HTTP. It always prints the startup log, so every leg records
# its per-image pull timings; on any failure it also dumps the pull logs and
# the docker state.
set -u

cd "$(dirname "$0")"
COMPOSE=(docker compose -f docker-compose.yml)

DIR=${LEGACY_UP_DIR:-/tmp}
RC_FILE=$DIR/legacy-up.rc
START_FILE=$DIR/legacy-up.start
LOG_FILE=$DIR/legacy-up.log
PULL_DIR=$DIR/legacy-pull

# Typical legs reach "legacy server is up" 33-52s after `start` (pulls +
# compose up + legacy boot); on the degraded-ghcr run 47305434372 the legs
# that finished took 56-70s and one 170s. 90s per attempt is above every
# whole startup but that one, and its completed layers carry over to the
# next attempt.
PULL_ATTEMPTS=${LEGACY_PULL_ATTEMPTS:-3}
PULL_TIMEOUT=${LEGACY_PULL_TIMEOUT:-90}
# images are already local by then; this only covers the healthcheck chain
# (postgres, minio, createbuckets) unless a pull exhausted its attempts, in
# which case compose's own pull is one last bounded try
UP_TIMEOUT=${LEGACY_UP_TIMEOUT:-120}

log() { echo "$(date -u +%H:%M:%S) [+$((SECONDS))s] $*"; }

pull_one() {
  local img=$1 attempt rc t0 f
  f="$PULL_DIR/$(printf '%s' "$img" | tr '/:@' '___').log"
  for attempt in $(seq 1 "$PULL_ATTEMPTS"); do
    log "pull start  $img (attempt $attempt/$PULL_ATTEMPTS, bound ${PULL_TIMEOUT}s)"
    echo "=== attempt $attempt $(date -u +%H:%M:%S) ===" >> "$f"
    t0=$SECONDS
    timeout -k 10 "$PULL_TIMEOUT" docker pull "$img" >> "$f" 2>&1
    rc=$?
    if [ "$rc" = 0 ]; then
      log "pull done   $img in $((SECONDS - t0))s (attempt $attempt, $(docker image inspect -f '{{.Size}}' "$img" 2>/dev/null | awk '{printf "%d MB", $1/1e6}'))"
      return 0
    fi
    if [ "$rc" = 124 ] || [ "$rc" = 137 ]; then
      log "pull TIMEOUT $img after $((SECONDS - t0))s (attempt $attempt); last output: $(tail -n 1 "$f")"
    else
      log "pull FAILED $img rc=$rc after $((SECONDS - t0))s (attempt $attempt); last output: $(tail -n 1 "$f")"
    fi
    [ "$attempt" -lt "$PULL_ATTEMPTS" ] && sleep $((attempt * 3))
  done
  return 1
}

start() {
  rm -rf "$RC_FILE" "$PULL_DIR"
  mkdir -p "$PULL_DIR"
  date +%s > "$START_FILE"
  # the status file is the only signal `wait` has: write it on every exit
  trap 'echo "$rc" > "$RC_FILE.tmp" && mv "$RC_FILE.tmp" "$RC_FILE"' EXIT
  rc=1

  local images img pids=() failed=0 t0
  images=$("${COMPOSE[@]}" config --images) || { log "compose config failed"; return; }
  for img in $images; do
    pull_one "$img" &
    pids+=($!)
  done
  for pid in "${pids[@]}"; do
    wait "$pid" || failed=$((failed + 1))
  done
  [ "$failed" = 0 ] && log "all images pulled" ||
    log "$failed image pull(s) exhausted $PULL_ATTEMPTS attempts; compose up pulls them once more"

  log "compose up start (bound ${UP_TIMEOUT}s)"
  t0=$SECONDS
  timeout -k 10 "$UP_TIMEOUT" "${COMPOSE[@]}" up -d --quiet-pull
  rc=$?
  log "compose up exit $rc after $((SECONDS - t0))s"
}

diagnose() {
  echo "::group::legacy stack diagnostics"
  local f
  for f in "$PULL_DIR"/*.log; do
    [ -f "$f" ] || continue
    echo "--- $f (tail)"
    tail -n 40 "$f"
  done
  echo "--- docker ps -a"
  docker ps -a
  echo "--- docker images"
  docker images
  echo "--- compose ps"
  "${COMPOSE[@]}" ps -a
  echo "--- disk"
  df -h / /var/lib/docker 2>/dev/null
  echo "::endgroup::"
}

wait_stack() {
  local url=$1 http_budget=$2
  # every step of `start` is bounded, so this is only a backstop: the sum of
  # its bounds (each attempt + its 10s kill grace + the 3s/6s backoffs, then
  # compose up + grace) plus 30s of slack, ~470s with the values above
  local budget=$((PULL_ATTEMPTS * (PULL_TIMEOUT + 10) + 3 * PULL_ATTEMPTS * (PULL_ATTEMPTS - 1) / 2 + UP_TIMEOUT + 10 + 30))
  local begin now deadline last=0
  # `start` may not have written its start time yet if this runs at once
  for _ in $(seq 1 30); do [ -f "$START_FILE" ] && break; sleep 1; done
  begin=$(cat "$START_FILE" 2>/dev/null || date +%s)
  deadline=$((begin + budget))
  while [ ! -f "$RC_FILE" ]; do
    now=$(date +%s)
    if [ "$now" -ge "$deadline" ]; then
      echo "legacy stack startup did not finish within ${budget}s of starting"
      cat "$LOG_FILE"; diagnose; return 1
    fi
    if [ $((now - last)) -ge 30 ]; then
      echo "waiting for legacy stack startup ($((now - begin))s): $(tail -n 1 "$LOG_FILE" 2>/dev/null)"
      last=$now
    fi
    sleep 1
  done
  echo "legacy stack startup finished $(( $(date -r "$RC_FILE" +%s) - begin ))s after it began:"
  cat "$LOG_FILE"
  if [ "$(cat "$RC_FILE")" != 0 ]; then
    echo "legacy compose failed (exit $(cat "$RC_FILE"))"; diagnose; return 1
  fi
  deadline=$(( $(date +%s) + http_budget ))
  while [ "$(date +%s)" -lt "$deadline" ]; do
    if curl -sf "$url" > /dev/null 2>&1; then
      echo "legacy server is up $(( $(date +%s) - begin ))s after startup began"
      return 0
    fi
    sleep 1
  done
  echo "legacy server failed to come up within ${http_budget}s"
  "${COMPOSE[@]}" logs legacy-server | tail -200
  diagnose
  return 1
}

case "${1:-}" in
  start) start ;;
  wait) wait_stack "${2:-http://localhost:8891/}" "${3:-180}" ;;
  *) echo "usage: $0 start | wait [url] [http wait seconds]" >&2; exit 2 ;;
esac
