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
 * DEV_PUBKEY_HEADER (dev only), RELAY_NAME, RELAY_DESCRIPTION, RELAY_PUBKEY,
 * RELAY_CONTACT, RELAY_PRIVATE_KEY (bound as a secret, never logged).
 */
import * as Alchemy from "alchemy"
import * as Cloudflare from "@alchemy.run/cloudflare"
import * as Effect from "effect/Effect"
import * as Redacted from "effect/Redacted"
import type { NostrRelayDO } from "./src/relay/backends/cloudflare/NostrRelayDO.js"

const optional = (names: readonly string[]): Record<string, string> => {
  const out: Record<string, string> = {}
  for (const name of names) {
    const value = process.env[name]
    if (value !== undefined && value !== "") out[name] = value
  }
  return out
}

// `DEV_PUBKEY_HEADER` accepts an unsigned `X-Pubkey` header as identity. It must
// never reach a deployed Worker, so a deploy with it set fails instead.
if (process.argv.includes("deploy") && process.env.DEV_PUBKEY_HEADER) {
  throw new Error("DEV_PUBKEY_HEADER is dev-only: unset it before `alchemy deploy`")
}

// The relay's signing key. Without it the Durable Object generates its own, which
// changes the relay identity. Bound as a secret, never a plain variable.
const relayKey = process.env.RELAY_PRIVATE_KEY
  ? { RELAY_PRIVATE_KEY: Redacted.make(process.env.RELAY_PRIVATE_KEY) }
  : {}

export const Relay = Cloudflare.Worker("Relay", {
  // The script name wrangler.toml deployed. Keeping it lets a deploy take over
  // the existing Worker and its Durable Object storage instead of making a new one.
  name: "nostr-relay",
  main: "./src/relay/backends/cloudflare/worker.ts",
  compatibility: { date: "2024-11-01" },
  // 8788, not wrangler's old 8787: the Buzz e2e suite runs against RELAY_URL on this port.
  dev: { host: "127.0.0.1", port: Number(process.env.PORT ?? 8788), strictPort: true },
  env: {
    NOSTR_RELAY: Cloudflare.DurableObject<NostrRelayDO>("NostrRelayDO"),
    RELAY_NAME: process.env.RELAY_NAME ?? "nostr-effect relay",
    RELAY_DESCRIPTION: process.env.RELAY_DESCRIPTION ?? "A Nostr relay running on Cloudflare Durable Objects",
    ...relayKey,
    ...optional(["RELAY_URLS", "AUTH_REQUIRED", "DEV_PUBKEY_HEADER", "RELAY_PUBKEY", "RELAY_CONTACT"]),
  },
})

export default Alchemy.Stack(
  "NostrRelay",
  { providers: Cloudflare.providers(), state: Alchemy.localState() },
  Effect.gen(function* () {
    const relay = yield* Relay
    return { url: relay.url }
  }),
)
