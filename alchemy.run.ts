/**
 * Alchemy stack for the Cloudflare Durable Object relay.
 *
 * Replaces wrangler.toml. `main` is the existing plain worker module and
 * NostrRelayDO stays a plain Durable Object class, so no relay code changes.
 *
 *   alchemy dev      local workerd, state kept on disk
 *   alchemy deploy   needs Cloudflare credentials
 *
 * Optional env, read at deploy/dev time: RELAY_URLS, AUTH_REQUIRED,
 * DEV_PUBKEY_HEADER and DEV_SEED (dev stage only; any other stage throws),
 * JOIN_POLICY_VERSION, RELAY_NAME, RELAY_DESCRIPTION, RELAY_PUBKEY,
 * RELAY_CONTACT, DO_JURISDICTION (us|none; set before any tenant data exists, it cannot change), MEDIA_MAX_BYTES, REQUIRE_RELAY_MEMBERSHIP, RELAY_OWNER_PUBKEY, ALLOW_NIP_OA_AUTH, RELAY_PRIVATE_KEY (bound as a secret, never logged).
 */
import * as Alchemy from "alchemy"
import * as Cloudflare from "@alchemy.run/cloudflare"
import * as Effect from "effect/Effect"
import * as Redacted from "effect/Redacted"
import { devOnlyVars } from "./src/relay/backends/cloudflare/DevFlags.js"
import type { NostrRelayDO } from "./src/relay/backends/cloudflare/NostrRelayDO.js"

const optional = (names: readonly string[]): Record<string, string> => {
  const out: Record<string, string> = {}
  for (const name of names) {
    const value = process.env[name]
    if (value !== undefined && value !== "") out[name] = value
  }
  return out
}

// The relay's signing key. Without it the Durable Object generates its own, which
// changes the relay identity. Bound as a secret, never a plain variable.
const relayKey = process.env.RELAY_PRIVATE_KEY
  ? { RELAY_PRIVATE_KEY: Redacted.make(process.env.RELAY_PRIVATE_KEY) }
  : {}

/** The one stage that owns the production Worker script name. */
const PROD_STAGE = "prod"

// `name` is the script name wrangler.toml deployed. Only the prod stage pins it:
// a pinned name makes every stage target the same Cloudflare script, so a test or
// dev stage would create or take over the production Worker and its Durable Object
// storage. Other stages let Alchemy derive a name from the stack and stage.
const workerName = (stage: string): { name: string } | Record<string, never> =>
  stage === PROD_STAGE ? { name: "nostr-relay" } : {}

export default Alchemy.Stack(
  "NostrRelay",
  { providers: Cloudflare.providers(), state: Alchemy.localState() },
  Effect.gen(function* () {
    const stage = yield* Alchemy.Stage
    // Buzz-compatible Blossom media lives in R2. Without the binding the relay
    // still boots and the media routes answer 501.
    const media = yield* Cloudflare.R2.Bucket("Media")
    const relay = yield* Cloudflare.Worker("Relay", {
      ...workerName(stage),
      main: "./src/relay/backends/cloudflare/entry.ts",
      compatibility: { date: "2024-11-01" },
      // 8788, not wrangler's old 8787: the Buzz e2e suite runs against RELAY_URL on this port.
      dev: { host: "127.0.0.1", port: Number(process.env.PORT ?? 8788), strictPort: true },
      env: {
        NOSTR_RELAY: Cloudflare.DurableObject<NostrRelayDO>("NostrRelayDO"),
        MEDIA: media,
        RELAY_NAME: process.env.RELAY_NAME ?? "nostr-effect relay",
        RELAY_DESCRIPTION: process.env.RELAY_DESCRIPTION ?? "A Nostr relay running on Cloudflare Durable Objects",
        ...relayKey,
        // DEV_PUBKEY_HEADER and DEV_SEED: bound on a dev stage only, refused elsewhere.
        ...devOnlyVars(stage, process.env, process.argv),
        ...optional(["DO_JURISDICTION", "RELAY_URLS", "AUTH_REQUIRED", "RELAY_PUBKEY", "RELAY_CONTACT", "MEDIA_MAX_BYTES", "REQUIRE_RELAY_MEMBERSHIP", "RELAY_OWNER_PUBKEY", "JOIN_POLICY_VERSION", "ALLOW_NIP_OA_AUTH"]),
      },
    })
    return { url: relay.url }
  })
)
