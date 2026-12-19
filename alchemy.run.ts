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
 * RELAY_CONTACT. RELAY_PRIVATE_KEY is a secret: set it with a secret, not here.
 */
import * as Alchemy from "alchemy"
import * as Cloudflare from "@alchemy.run/cloudflare"
import * as Effect from "effect/Effect"
import type { NostrRelayDO } from "./src/relay/backends/cloudflare/NostrRelayDO.js"

const optional = (names: readonly string[]): Record<string, string> => {
  const out: Record<string, string> = {}
  for (const name of names) {
    const value = process.env[name]
    if (value !== undefined && value !== "") out[name] = value
  }
  return out
}

export const Relay = Cloudflare.Worker("Relay", {
  main: "./src/relay/backends/cloudflare/worker.ts",
  compatibility: { date: "2024-11-01" },
  // Same address wrangler dev used, so the Buzz e2e suite (RELAY_URL) is unchanged.
  dev: { host: "127.0.0.1", port: Number(process.env.PORT ?? 8788), strictPort: true },
  env: {
    NOSTR_RELAY: Cloudflare.DurableObject<NostrRelayDO>("NostrRelayDO"),
    RELAY_NAME: process.env.RELAY_NAME ?? "nostr-effect relay",
    RELAY_DESCRIPTION: process.env.RELAY_DESCRIPTION ?? "A Nostr relay running on Cloudflare Durable Objects",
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
