/**
 * Test harness for the Durable Object relay under Node: a real `NostrRelayDO`
 * over an in-memory `node:sqlite` database, and a Worker `env` whose namespace
 * hands out one such object per tenant name. Used by the import door and backup
 * suites; the older suites in `src/relay/backends/cloudflare` carry their own copies.
 */
import { DatabaseSync } from "node:sqlite"
import { NostrRelayDO, type Env } from "../relay/backends/cloudflare/NostrRelayDO.js"
import type { SqlStorage } from "../relay/backends/cloudflare/DoSqliteStore.js"

export const makeSql = (): SqlStorage => {
  const db = new DatabaseSync(":memory:")
  return {
    exec: (query: string, ...params: unknown[]) => {
      const stmt = db.prepare(query)
      const isRead = /^\s*(select|pragma)/i.test(query)
      const rows = isRead ? (stmt.all(...(params as never[])) as never[]) : []
      if (!isRead) stmt.run(...(params as never[]))
      return { toArray: () => rows, one: () => rows[0] ?? null, rowsRead: 0, rowsWritten: 1 } as never
    },
  } as SqlStorage
}

export interface MadeRelay {
  readonly relay: NostrRelayDO
  readonly sql: SqlStorage
  /** The alarm time the object last asked for, ms since the epoch; null when none. */
  readonly alarm: () => number | null
}

/** A relay over its own SQLite. `env` is merged over a test default (dev header, fixed relay key). */
export const makeRelay = (env: Record<string, unknown> = {}, sql: SqlStorage = makeSql()): MadeRelay => {
  let alarmAt: number | null = null
  const state = {
    storage: {
      sql,
      getAlarm: async () => alarmAt,
      setAlarm: async (at: number) => {
        alarmAt = at
      },
    },
    getTags: (ws: { tags: string[] }) => ws.tags,
    blockConcurrencyWhile: <T>(fn: () => Promise<T>) => fn(),
    getWebSockets: () => [] as never[],
    acceptWebSocket: () => undefined,
  }
  const relay = new NostrRelayDO(state as never, { DEV_PUBKEY_HEADER: "true", RELAY_PRIVATE_KEY: "11".repeat(32), ...env } as never)
  return { relay, sql, alarm: () => alarmAt }
}

export interface TestWorld {
  /** The Worker `env`. */
  readonly env: Env
  /** Requests the Worker sent to a tenant's object, by tenant name. */
  readonly seen: Array<{ tenant: string; request: Request }>
  /** The object of a tenant, created on first use. */
  readonly relayOf: (tenant: string) => MadeRelay
}

/** A Worker env whose namespace creates one test relay per tenant name, on demand. */
export const makeWorld = (env: Record<string, unknown> = {}, relayEnv: Record<string, unknown> = {}): TestWorld => {
  const relays = new Map<string, MadeRelay>()
  const seen: Array<{ tenant: string; request: Request }> = []
  const relayOf = (tenant: string): MadeRelay => {
    let made = relays.get(tenant)
    if (made === undefined) {
      // Same bindings as the Worker's, like a deployed script: the import token is both.
      const token = env.RELAY_IMPORT_TOKEN === undefined ? {} : { RELAY_IMPORT_TOKEN: env.RELAY_IMPORT_TOKEN }
      made = makeRelay({ ...token, ...relayEnv })
      relays.set(tenant, made)
    }
    return made
  }
  const namespace = {
    idFromName: (name: string) => name,
    get: (tenant: string) => ({
      fetch: (request: Request) => {
        seen.push({ tenant, request })
        return relayOf(tenant).relay.fetch(request)
      },
    }),
  }
  return { env: { NOSTR_RELAY: namespace, ...env } as never, seen, relayOf }
}
