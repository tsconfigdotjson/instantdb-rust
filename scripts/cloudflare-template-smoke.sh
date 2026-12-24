#!/usr/bin/env bash
# Tests the Deploy to Cloudflare template (deploy/cloudflare) with a packaged
# Worker, without a Cloudflare account:
#   - a copy of the directory outside the repository unpacks the archive and
#     passes `wrangler deploy --dry-run`, so it needs nothing else from here;
#   - under `wrangler dev` with an empty database, the Worker refuses to boot
#     with INSTANT_AUTO_MIGRATE off, migrates on first boot with it on, and has
#     nothing left to migrate on the next boot (nor has apply-migrations.sh).
# Usage: scripts/cloudflare-template-smoke.sh <instant-worker-wasm.tar.gz>
# Env: DATABASE_URL, a role that may create databases; port 8888 must be free.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TARBALL="$(realpath "${1:?usage: cloudflare-template-smoke.sh <tarball>}")"
ADMIN_URL="${DATABASE_URL:-postgres://instant:instant@localhost:5432/instant}"
DB="worker_template_$$"
export DATABASE_URL="${ADMIN_URL%/*}/$DB"
export CLOUDFLARE_HYPERDRIVE_LOCAL_CONNECTION_STRING_HYPERDRIVE="$DATABASE_URL?sslmode=disable"
export WRANGLER_SEND_METRICS=false
WORK="$(mktemp -d)"
LOG="$WORK/wrangler.log"
PID=

stop() {
  if [ -n "$PID" ]; then
    kill -- "-$PID" 2>/dev/null || true
    wait "$PID" 2>/dev/null || true
    PID=
  fi
}
cleanup() {
  status=$?
  stop
  if [ "$status" != 0 ] && [ -f "$LOG" ]; then cat "$LOG"; fi
  psql "$ADMIN_URL" -qc "DROP DATABASE IF EXISTS $DB WITH (FORCE)" || true
  rm -rf "$WORK"
}
trap cleanup EXIT
fail() { echo "FAIL: $*" >&2; exit 1; }
sql() { psql "$DATABASE_URL" -tAc "$1"; }

# start <extra wrangler dev arguments>: returns once a request was answered,
# with its HTTP status in $HEALTH.
start() {
  setsid ./node_modules/.bin/wrangler dev --port 8888 \
    --var BASE_URL:http://localhost:8888 "$@" > "$LOG" 2>&1 &
  PID=$!
  for _ in $(seq 1 120); do
    HEALTH=$(curl -s -o "$WORK/body" -w '%{http_code}' http://localhost:8888/health || true)
    if [ "$HEALTH" != 000 ]; then return; fi
    sleep 1
  done
  fail "wrangler dev did not answer"
}

# logged <text>: whether the log has it. Wrangler prints what the Worker logs or
# throws shortly after it passes on the response, so give the line a moment.
logged() {
  for _ in $(seq 1 100); do
    if grep -qF "$1" "$LOG"; then return; fi
    sleep 0.1
  done
  return 1
}

echo "== the template on its own"
git -C "$ROOT" ls-files -z --cached --others --exclude-standard deploy/cloudflare |
  (cd "$ROOT" && xargs -0 cp --parents -t "$WORK")
cd "$WORK/deploy/cloudflare"
npm install --no-audit --no-fund
INSTANT_WORKER_TARBALL="$TARBALL" npm run build
# `npm run deploy` with --dry-run: builds the upload, sends nothing
npm run deploy -- --dry-run

echo "== a damaged archive is refused"
cp "$TARBALL.sha256" "$WORK/damaged.tar.gz.sha256"
(cat "$TARBALL"; echo x) > "$WORK/damaged.tar.gz"
if INSTANT_WORKER_TARBALL="$WORK/damaged.tar.gz" npm run build > "$WORK/damaged.log" 2>&1; then
  fail "a damaged archive was accepted"
fi
grep 'checksum mismatch' "$WORK/damaged.log"

psql "$ADMIN_URL" -qc "CREATE DATABASE $DB"

echo "== INSTANT_AUTO_MIGRATE off: an empty database stays empty"
start --var INSTANT_AUTO_MIGRATE:false
if [ "$HEALTH" = 200 ]; then fail "the Worker booted without a schema"; fi
logged 'the database has no InstantDB schema' || fail "it failed for another reason"
[ "$(sql "SELECT count(*) FROM pg_tables WHERE schemaname = 'public'")" = 0 ] || fail "it created tables"
stop

echo "== INSTANT_AUTO_MIGRATE as in wrangler.toml: the first boot migrates"
start
[ "$HEALTH" = 200 ] || fail "first boot answered $HEALTH: $(cat "$WORK/body")"
want=$(find "$ROOT/LEGACY/server/resources/migrations" -name '*.up.sql' | wc -l)
got=$(sql "SELECT count(*) FROM schema_migrations")
[ "$got" = "$want" ] || fail "$got of $want migrations recorded"
logged "applied $want database migrations" || fail "no migration message in the log"
app=$("$ROOT/scripts/create-app.sh" "worker template" | sed -n 's/^app_id=//p')
node "$ROOT/scripts/smoke-ws.mjs" "$app"
if grep -E 'panicked|Critical Error|RuntimeError' "$LOG"; then fail "panic in the log"; fi
stop

echo "== nothing is left to migrate, for the script or for the next boot"
before=$(sql "SELECT md5(string_agg(m::text, ',' ORDER BY version)) FROM schema_migrations m")
"$ROOT/scripts/apply-migrations.sh" > "$WORK/script.log"
if grep '^applying' "$WORK/script.log"; then fail "apply-migrations.sh found missing migrations"; fi
start
[ "$HEALTH" = 200 ] || fail "second boot answered $HEALTH: $(cat "$WORK/body")"
# a migration run again would add or replace a row (version, applied_at)
after=$(sql "SELECT md5(string_agg(m::text, ',' ORDER BY version)) FROM schema_migrations m")
[ "$before" = "$after" ] || fail "the second boot migrated again"
stop
echo "ok"
