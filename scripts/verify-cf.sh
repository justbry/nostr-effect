#!/usr/bin/env bash
# Verify the Cloudflare Durable Object relay lane (fork only; see CLAUDE.md).
#
#   typecheck (root + blossom-effect) -> cloudflare, blossom-effect and publish-boundary
#   unit tests -> `alchemy dev` on :8788 -> media smoke and load smoke against it
#   -> Buzz e2e (e2e_relay and the three media suites)
#
# The two smoke steps prove the Worker's media path on workerd with local R2,
# including its one authorize call to the relay object, which unit tests fake:
# scripts/cf-media-smoke.ts (upload, GET, HEAD, ranges, 401, 403 for a banned
# key) and scripts/cf-media-load.ts (BE-10: a WebSocket stays responsive while
# 4 x 32 MiB uploads run; each ends 200 or 429). Each uses its own tenant host,
# so the Buzz tenant is untouched, and they run before the slow Buzz build.
#
# BUZZ_REPO must point at a Buzz checkout; the e2e step is not optional, so an
# unset BUZZ_REPO fails instead of quietly skipping the layer it protects.
# The relay runs with DEV_SEED=true and the e2e goes through
# scripts/run-buzz-seeded.sh (a patched scratch copy of Buzz; BUZZ_REPO is not
# modified), so no Postgres is needed.
# Optional: PORT (default 8788), ALCHEMY_BIN, CARGO_TARGET_DIR.
set -uo pipefail

cd "$(dirname "$0")/.."
PORT="${PORT:-8788}"
ALCHEMY_BIN="${ALCHEMY_BIN:-./node_modules/.bin/alchemy}"
LOG="$(mktemp -t verify-cf-relay.XXXXXX)"
E2E_LOG="$(mktemp -t verify-cf-e2e.XXXXXX)"
# The patched Buzz copy is several GB; it is removed on exit, pass or fail.
BUZZ_COPY="$(mktemp -d -t verify-cf-buzz.XXXXXX)"
RELAY_PID=""

cleanup() {
  [ -n "$RELAY_PID" ] && kill "$RELAY_PID" 2>/dev/null
  # alchemy dev spawns workerd as a child; free the port by listener, not by name.
  local pids
  pids="$(lsof -ti "tcp:$PORT" -sTCP:LISTEN 2>/dev/null || true)"
  [ -n "$pids" ] && kill $pids 2>/dev/null
  rm -rf "$BUZZ_COPY"
  return 0
}
trap cleanup EXIT

if [ -z "${BUZZ_REPO:-}" ] || [ ! -d "$BUZZ_REPO" ]; then
  echo "cf-verify FAILED: set BUZZ_REPO to a Buzz checkout (the e2e suite is required)." >&2
  exit 2
fi
if lsof -ti "tcp:$PORT" -sTCP:LISTEN >/dev/null 2>&1; then
  echo "cf-verify FAILED: port $PORT is already in use." >&2
  exit 2
fi

echo "== frozen lockfile"
pnpm install --frozen-lockfile --ignore-scripts --lockfile-only || exit 1

echo "== typecheck"
./node_modules/.bin/tsc --noEmit -p tsconfig.check.json || exit 1
./node_modules/.bin/tsc --noEmit -p packages/blossom-effect/tsconfig.json || exit 1

echo "== cloudflare unit tests"
./node_modules/.bin/vp test --run src/relay/backends/cloudflare packages/blossom-effect src/publish-boundary.test.ts || exit 1

echo "== alchemy dev (port $PORT), log: $LOG"
DEV_SEED=true DEV_PUBKEY_HEADER=true PORT="$PORT" \
  RELAY_URLS="ws://127.0.0.1:$PORT,ws://localhost:$PORT" \
  "$ALCHEMY_BIN" dev --no-input >"$LOG" 2>&1 &
RELAY_PID=$!

for _ in $(seq 1 90); do
  curl -sf "http://127.0.0.1:$PORT/info" >/dev/null 2>&1 && break
  kill -0 "$RELAY_PID" 2>/dev/null || { echo "cf-verify FAILED: alchemy dev exited"; tail -20 "$LOG"; exit 1; }
  sleep 1
done
curl -sf "http://127.0.0.1:$PORT/info" >/dev/null || { echo "cf-verify FAILED: relay never came up"; tail -20 "$LOG"; exit 1; }

echo "== media smoke"
./node_modules/.bin/tsx scripts/cf-media-smoke.ts "http://127.0.0.1:$PORT" || exit 1
echo "== media load smoke"
./node_modules/.bin/tsx scripts/cf-media-load.ts "http://127.0.0.1:$PORT" || exit 1

# The Buzz suites to run: the relay suite and the three Blossom media suites. The
# media suites sign with fresh keys and seed no members, so this relay runs with
# membership enforcement off (no REQUIRE_RELAY_MEMBERSHIP).
export BUZZ_E2E_SUITES="${BUZZ_E2E_SUITES:-e2e_relay e2e_media e2e_media_extended e2e_media_video}"
echo "== Buzz e2e ($BUZZ_E2E_SUITES), log: $E2E_LOG"
(
  BUZZ_SCRATCH="$BUZZ_COPY" perl -e 'alarm 560; exec @ARGV' \
    bash scripts/run-buzz-seeded.sh "$BUZZ_REPO" "ws://127.0.0.1:$PORT"
) >"$E2E_LOG" 2>&1
E2E_STATUS=$?
grep -E "^test .*(FAILED|failed)|^test result" "$E2E_LOG"

# Tests the DO relay cannot pass here. Keep this list exact: cf-verify fails on
# any other failure, and fails when a listed test starts passing (remove it then).
# e2e_relay seeds through the relay's dev-only POST /dev/seed
# (scripts/buzz-cf-seed.patch), so none of its tests are expected to fail.
KNOWN_FAILURES=(
  # e2e_media_extended hard-codes the host `localhost:3000` (Buzz's dev relay port)
  # where the relay runs on 127.0.0.1:$PORT. Both answers below are correct for a
  # relay on another host, so the tests are environment-bound, not relay defects:
  #   a `server` tag naming another host is refused with 401 (e2e_media_extended.rs:414);
  test_auth_server_tag_correct
  #   an imeta `url` on another host is not a local /media/ path (e2e_media_extended.rs:678).
  test_ws_valid_imeta
)

# One `test result` line per suite: a suite that crashed or never ran would
# otherwise go unnoticed (cargo runs with --no-fail-fast).
EXPECTED_RESULTS=$(wc -w <<<"$BUZZ_E2E_SUITES" | tr -d ' ')
RESULTS=$(grep -c "^test result" "$E2E_LOG" || true)
if [ "$RESULTS" -ne "$EXPECTED_RESULTS" ]; then
  echo "cf-verify FAILED: $RESULTS of $EXPECTED_RESULTS e2e suites reported a result (build error, crash or timeout); see $E2E_LOG" >&2
  exit 1
fi

FAILED="$(sed -n 's/^test \(.*\) \.\.\. FAILED$/\1/p' "$E2E_LOG" | sort)"
KNOWN="$(printf '%s\n' ${KNOWN_FAILURES[@]+"${KNOWN_FAILURES[@]}"} | sed '/^$/d' | sort)"
UNEXPECTED="$(comm -23 <(printf '%s\n' "$FAILED") <(printf '%s\n' "$KNOWN") | sed '/^$/d')"
FIXED="$(comm -13 <(printf '%s\n' "$FAILED") <(printf '%s\n' "$KNOWN") | sed '/^$/d')"

STATUS=0
if [ -n "$UNEXPECTED" ]; then
  echo "cf-verify FAILED: unexpected e2e failures:" >&2
  printf '  %s\n' $UNEXPECTED >&2
  STATUS=1
fi
if [ -n "$FIXED" ]; then
  echo "cf-verify FAILED: listed in KNOWN_FAILURES but did not fail (passed, or missing); update the list:" >&2
  printf '  %s\n' $FIXED >&2
  STATUS=1
fi
if [ "$STATUS" -eq 0 ]; then
  echo "cf-verify OK (e2e exit $E2E_STATUS; ${#KNOWN_FAILURES[@]} known failures)"
fi
exit $STATUS
