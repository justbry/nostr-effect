import { describe, expect, it } from "vite-plus/test"
import { parseWorkflow } from "./DoWorkflow.js"

describe("parseWorkflow", () => {
  const yaml = `name: bot
trigger:
  on: message_posted
  filter: "trigger_is_reply == false"
steps:
  - id: s1
    action: send_message
    text: "auto-reply"
    reply_in_thread: true
`
  it("parses the supported shape", () => {
    expect(parseWorkflow(yaml)).toEqual({
      triggerIsReply: false,
      steps: [{ text: "auto-reply", replyInThread: true }],
    })
  })
  it("rejects unsupported triggers, filters and actions", () => {
    expect(parseWorkflow(yaml.replace("message_posted", "cron"))).toBeUndefined()
    expect(parseWorkflow(yaml.replace("trigger_is_reply == false", "a > 1"))).toBeUndefined()
    expect(parseWorkflow(yaml.replace("send_message", "call_webhook"))).toBeUndefined()
  })
})
