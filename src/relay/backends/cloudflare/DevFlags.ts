/**
 * Which dev-only Worker variables a stack may bind. `DEV_PUBKEY_HEADER` accepts
 * an unsigned identity header and `DEV_SEED` exposes `POST /dev/seed`; both are
 * free passes to relay membership, so only a dev or local stage may set them.
 * Pure, so `alchemy.run.ts` and its test share one rule.
 */

/** Stage names that may carry dev flags: `dev`, `local`, or `dev_<user>` / `dev-<x>`. */
export const isDevStage = (stage: string): boolean => /^(dev|local)([_-].+)?$/i.test(stage)

export const DEV_ONLY_VARS = ["DEV_PUBKEY_HEADER", "DEV_SEED"] as const

/**
 * Dev-only variables to bind. Requested through the environment, they are
 * honoured on a dev stage and refused (throw) on any other stage, including
 * prod, or whenever the command is `deploy`.
 */
export function devOnlyVars(
  stage: string,
  env: Record<string, string | undefined>,
  argv: readonly string[]
): Record<string, string> {
  const out: Record<string, string> = {}
  for (const name of DEV_ONLY_VARS) {
    const value = env[name]
    if (value === undefined || value === "") continue
    if (argv.includes("deploy") || !isDevStage(stage)) {
      throw new Error(`${name} is dev-only: unset it for stage "${stage}" and for \`alchemy deploy\``)
    }
    out[name] = value
  }
  return out
}
