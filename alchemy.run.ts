/**
 * Alchemy stack for the Cloudflare Durable Object relay.
 *
 * Replaces wrangler.toml. `main` is the existing plain worker module and
 * NostrRelayDO stays a plain Durable Object class, so no relay code changes.
 *
 *   just cf-dev      alchemy dev: local workerd, state on disk, no account
 *   just cf-plan     alchemy plan: preview a deploy
 *   just cf-deploy   alchemy deploy
 *
 * Config is read from the environment (or .env) at plan/deploy time. Outside
 * `alchemy dev` two values are REQUIRED and the stack fails to build without
 * them, so a deploy can never ship an unusable relay:
 *
 *   RELAY_URLS         comma-separated ws(s):// URLs a NIP-42 AUTH `relay` tag
 *                      may name; without it every client is rejected
 *   RELAY_PRIVATE_KEY  64 lowercase hex chars; the relay's stable signing key.
 *                      Bound as a secret_text binding, never logged or echoed.
 *
 * Optional: RELAY_WORKER_NAME (stable Worker name; default is derived from the
 * stack and stage), AUTH_REQUIRED, RELAY_NAME, RELAY_DESCRIPTION, RELAY_PUBKEY,
 * RELAY_CONTACT. Dev only: DEV_PUBKEY_HEADER, PORT, RELAY_URLS.
 */
import * as Alchemy from "alchemy"
import * as Cloudflare from "@alchemy.run/cloudflare"
import * as Config from "effect/Config"
import * as Effect from "effect/Effect"
import type { NostrRelayDO } from "./src/relay/backends/cloudflare/NostrRelayDO.js"

/** Plain-text vars passed through only when set and non-empty. */
const optional = (names: readonly string[]): Record<string, string> => {
  const out: Record<string, string> = {}
  for (const name of names) {
    const value = process.env[name]
    if (value !== undefined && value !== "") out[name] = value
  }
  return out
}

export default Alchemy.Stack(
  "NostrRelay",
  { providers: Cloudflare.providers(), state: Alchemy.localState() },
  Effect.gen(function* () {
    const { dev } = yield* Alchemy.AlchemyContext

    const env: Record<string, unknown> = {
      NOSTR_RELAY: Cloudflare.DurableObject<NostrRelayDO>("NostrRelayDO"),
      RELAY_NAME: process.env.RELAY_NAME ?? "nostr-effect relay",
      RELAY_DESCRIPTION: process.env.RELAY_DESCRIPTION ?? "A Nostr relay running on Cloudflare Durable Objects",
      ...optional(["AUTH_REQUIRED", "RELAY_PUBKEY", "RELAY_CONTACT"]),
    }

    if (dev) {
      Object.assign(env, optional(["RELAY_URLS", "DEV_PUBKEY_HEADER"]))
    } else {
      // Never carry the dev-only unsigned X-Pubkey bypass into a deployment.
      env.RELAY_URLS = yield* Config.String("RELAY_URLS")
      env.RELAY_PRIVATE_KEY = yield* Config.Redacted("RELAY_PRIVATE_KEY")
    }

    const relay = yield* Cloudflare.Worker("Relay", {
      ...(process.env.RELAY_WORKER_NAME ? { name: process.env.RELAY_WORKER_NAME } : {}),
      main: "./src/relay/backends/cloudflare/worker.ts",
      compatibility: { date: "2024-11-01" },
      // Same address wrangler dev used, so the Buzz e2e suite (RELAY_URL) is unchanged.
      dev: { host: "127.0.0.1", port: Number(process.env.PORT ?? 8788), strictPort: true },
      env: env as never,
    })

    return { url: relay.url }
  })
)
