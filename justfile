# Cloudflare Durable Object relay lane (fork only; see docs/CLOUDFLARE.md).
# Alchemy is declared in alchemy.run.ts. Needs `just` and a pnpm install.

alchemy := env("ALCHEMY_BIN", "./node_modules/.bin/alchemy")
port := env("PORT", "8788")

# list recipes
default:
    @just --list

# local workerd on 127.0.0.1:$PORT, state on disk, no Cloudflare account needed
cf-dev:
    DEV_PUBKEY_HEADER=true PORT={{port}} RELAY_URLS=ws://127.0.0.1:{{port}},ws://localhost:{{port}} {{alchemy}} dev

# preview what a deploy would change (needs Cloudflare credentials)
cf-plan stage="prod":
    {{alchemy}} plan --stage {{stage}}

# deploy the relay (needs Cloudflare credentials)
cf-deploy stage="prod":
    {{alchemy}} deploy --stage {{stage}}

# destroy a deployed stage; run from the checkout that deployed it (state is local)
cf-destroy stage:
    {{alchemy}} destroy --stage {{stage}}

# typecheck, cloudflare unit tests, alchemy dev, Buzz e2e; BUZZ_REPO is required
cf-verify:
    PORT={{port}} ALCHEMY_BIN={{alchemy}} bash scripts/verify-cf.sh

# local CI: repo verify (typecheck, gates, unit tests) then the Cloudflare lane
ci:
    #!/usr/bin/env bash
    set -euo pipefail
    start=$SECONDS
    pnpm run verify
    just cf-verify
    echo "ci OK in $((SECONDS - start))s"
