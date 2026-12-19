#!/usr/bin/env bash
# Verify the Cloudflare Durable Object relay lane (fork only; see CLAUDE.md).
#
#   typecheck -> cloudflare unit tests -> `alchemy dev` on :8788 -> Buzz e2e
#
# BUZZ_REPO must point at a Buzz checkout; the e2e step is not optional, so an
# unset BUZZ_REPO fails instead of quietly skipping the layer it protects.
# Optional: PORT (default 8788), ALCHEMY_BIN, CARGO_TARGET_DIR.
set -uo pipefail

cd "$(dirname "$0")/.."
PORT="${PORT:-8788}"
ALCHEMY_BIN="${ALCHEMY_BIN:-./node_modules/.bin/alchemy}"
LOG="$(mktemp -t verify-cf-relay.XXXXXX)"
E2E_LOG="$(mktemp -t verify-cf-e2e.XXXXXX)"
RELAY_PID=""

cleanup() {
  [ -n "$RELAY_PID" ] && kill "$RELAY_PID" 2>/dev/null
  # alchemy dev spawns workerd as a child; free the port by listener, not by name.
  local pids
  pids="$(lsof -ti "tcp:$PORT" -sTCP:LISTEN 2>/dev/null || true)"
  [ -n "$pids" ] && kill $pids 2>/dev/null
  return 0
}
trap cleanup EXIT

if [ -z "${BUZZ_REPO:-}" ] || [ ! -d "$BUZZ_REPO" ]; then
  echo "verify:cf FAILED: set BUZZ_REPO to a Buzz checkout (the e2e suite is required)." >&2
  exit 2
fi
if lsof -ti "tcp:$PORT" -sTCP:LISTEN >/dev/null 2>&1; then
  echo "verify:cf FAILED: port $PORT is already in use." >&2
  exit 2
fi

echo "== typecheck"
./node_modules/.bin/tsc --noEmit -p tsconfig.check.json || exit 1

echo "== cloudflare unit tests"
./node_modules/.bin/vp test --run src/relay/backends/cloudflare || exit 1

echo "== alchemy dev (port $PORT), log: $LOG"
DEV_PUBKEY_HEADER=true PORT="$PORT" \
  RELAY_URLS="ws://127.0.0.1:$PORT,ws://localhost:$PORT" \
  "$ALCHEMY_BIN" dev --no-input >"$LOG" 2>&1 &
RELAY_PID=$!

for _ in $(seq 1 90); do
  curl -sf "http://127.0.0.1:$PORT/info" >/dev/null 2>&1 && break
  kill -0 "$RELAY_PID" 2>/dev/null || { echo "verify:cf FAILED: alchemy dev exited"; tail -20 "$LOG"; exit 1; }
  sleep 1
done
curl -sf "http://127.0.0.1:$PORT/info" >/dev/null || { echo "verify:cf FAILED: relay never came up"; tail -20 "$LOG"; exit 1; }

echo "== Buzz e2e, log: $E2E_LOG"
(
  cd "$BUZZ_REPO" || exit 1
  RELAY_URL="ws://127.0.0.1:$PORT" perl -e 'alarm 280; exec @ARGV' \
    cargo test -p buzz-test-client --test e2e_relay -- --ignored --test-threads=4
) >"$E2E_LOG" 2>&1
STATUS=$?
grep -E "^test .*(FAILED|failed)|^test result" "$E2E_LOG"
exit $STATUS
