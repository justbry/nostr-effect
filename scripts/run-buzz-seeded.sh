#!/usr/bin/env bash
# Run Buzz's e2e_relay and media suites against a nostr-effect Cloudflare relay with no Postgres.
#
#   scripts/run-buzz-seeded.sh <buzz-checkout> <relay-ws-url> [cargo test args after --]
#   e.g. scripts/run-buzz-seeded.sh ~/buzz ws://127.0.0.1:8803
#
# The checkout is copied to a scratch dir (never modified), scripts/buzz-cf-seed.patch
# is applied to the copy, and the suites run against the relay. The relay must be
# running with DEV_SEED=true (and DEV_PUBKEY_HEADER=true), e.g. `DEV_SEED=true alchemy dev`.
#
# Suites: BUZZ_E2E_SUITES (space-separated test targets), default e2e_relay plus the
# three Blossom media suites. The media suites sign with fresh keys and seed no members,
# so they need a relay with membership enforcement off (verify-cf.sh's default).
# BUZZ_NO_RUN=1 only builds the test binaries (to warm CARGO_TARGET_DIR).
set -euo pipefail

if [ "$#" -lt 2 ]; then
  echo "usage: $0 <buzz-checkout> <relay-ws-url> [extra test args]" >&2
  exit 2
fi
buzz=$(cd "$1" && pwd)
relay=${2%/}
shift 2
patch=$(cd "$(dirname "$0")" && pwd)/buzz-cf-seed.patch
scratch=${BUZZ_SCRATCH:-$(mktemp -d /tmp/buzz-seeded.XXXXXX)}
http=${relay/#wss:/https:}
http=${http/#ws:/http:}

mkdir -p "$scratch"
rsync -a --delete --exclude target --exclude .git "$buzz"/ "$scratch"/
(cd "$scratch" && git init -q . && git apply "$patch" && rm -rf .git)
echo "patched copy: $scratch" >&2

cd "$scratch"
suites=${BUZZ_E2E_SUITES:-e2e_relay e2e_media e2e_media_extended e2e_media_video}
targets=()
for suite in $suites; do targets+=(--test "$suite"); done
if [ "${BUZZ_NO_RUN:-}" = "1" ]; then
  CARGO_TARGET_DIR=${CARGO_TARGET_DIR:-/tmp/buzz-seeded-target} \
    cargo test -p buzz-test-client "${targets[@]}" --no-run
  exit 0
fi
RELAY_URL=$relay RELAY_HTTP_URL=$http BUZZ_RELAY_URL=$relay \
  CARGO_TARGET_DIR=${CARGO_TARGET_DIR:-/tmp/buzz-seeded-target} \
  cargo test -p buzz-test-client "${targets[@]}" --no-fail-fast -- --ignored --test-threads=4 "$@"
