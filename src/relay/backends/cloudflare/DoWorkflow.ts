/**
 * Minimal Buzz workflow support for the Durable Object relay.
 *
 * This is NOT a workflow engine. It understands exactly one shape of kind:30620
 * definition: a `message_posted` trigger (optionally filtered with
 * `trigger_is_reply == false|true`) and `send_message` steps with literal
 * `text` and optional `reply_in_thread`. Anything else parses to `undefined`
 * and is ignored, so an unsupported definition never fires half-understood.
 */

export const WORKFLOW_DEFINITION_KIND = 30620

export interface WorkflowSendStep {
  readonly text: string
  readonly replyInThread: boolean
}

export interface WorkflowDefinition {
  /** Required value of `trigger_is_reply`, or undefined for no filter. */
  readonly triggerIsReply: boolean | undefined
  readonly steps: readonly WorkflowSendStep[]
}

const unquote = (value: string): string => {
  const v = value.trim()
  if (v.length >= 2 && (v[0] === '"' || v[0] === "'") && v[v.length - 1] === v[0]) {
    const inner = v.slice(1, -1)
    return v[0] === '"' ? inner.replace(/\\(["\\])/g, "$1").replace(/\\n/g, "\n") : inner
  }
  return v
}

const indentOf = (line: string): number => line.length - line.trimStart().length

/** Parse the supported subset of a workflow YAML document. */
export const parseWorkflow = (yaml: string): WorkflowDefinition | undefined => {
  const lines = yaml.split(/\r?\n/).filter((l) => l.trim() !== "" && !l.trim().startsWith("#"))
  let section: "trigger" | "steps" | undefined
  let on: string | undefined
  let filter: string | undefined
  const rawSteps: Record<string, string>[] = []

  for (const line of lines) {
    const indent = indentOf(line)
    const text = line.trim()
    if (indent === 0) {
      section = text === "trigger:" ? "trigger" : text === "steps:" ? "steps" : undefined
      continue
    }
    if (section === "trigger") {
      const m = /^(\w+):\s*(.*)$/.exec(text)
      if (m?.[1] === "on") on = unquote(m[2] ?? "")
      else if (m?.[1] === "filter") filter = unquote(m[2] ?? "")
    } else if (section === "steps") {
      const item = text.startsWith("- ")
      const m = /^(\w+):\s*(.*)$/.exec(item ? text.slice(2) : text)
      if (!m) continue
      if (item) rawSteps.push({})
      const step = rawSteps[rawSteps.length - 1]
      if (step !== undefined) step[m[1] as string] = unquote(m[2] ?? "")
    }
  }

  if (on !== "message_posted" || rawSteps.length === 0) return undefined
  let triggerIsReply: boolean | undefined
  if (filter !== undefined && filter !== "") {
    const f = /^trigger_is_reply\s*==\s*(true|false)$/.exec(filter)
    if (!f) return undefined
    triggerIsReply = f[1] === "true"
  }
  const steps: WorkflowSendStep[] = []
  for (const raw of rawSteps) {
    if (raw["action"] !== "send_message" || raw["text"] === undefined) return undefined
    steps.push({ text: raw["text"], replyInThread: raw["reply_in_thread"] === "true" })
  }
  return { triggerIsReply, steps }
}
