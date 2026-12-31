import { expect, test } from "bun:test"
import { adoptComposeRevision, composeRevision } from "../src/compose-refresh"
import type { ComposeState, DraftData } from "../src/types"

function draft(revision: number, body: string): DraftData {
  return { server: "Local", other_version: null, quote: "", from: "me@example.com", id: "d", account: "a", revision,
    mode: "New", fields: { to: [], cc: [], bcc: [], subject: "", body }, thread: null, parent_id: null, refs: [], attachments: [] }
}
function editor(): ComposeState {
  return { draft: draft(1, "old"), toText: "old@example.com", ccText: "cc@example.com", bccText: "", bccOpen: false, subject: "old", body: "old", from: "me@example.com", choseFrom: false, dirty: false, dirtyVersion: 0, saving: false, savePromise: null, sending: false, status: "Saved", error: "", returnTo: "list" }
}
test("clean revision refresh replaces all words, including empty fields", () => {
  const c = editor()
  expect(adoptComposeRevision(c, composeRevision(c), draft(2, "remote"), false)).toBe(true)
  expect(c.draft.revision).toBe(2)
  expect(c.body).toBe("remote")
  expect(c.toText).toBe("")
  expect(c.ccText).toBe("")
  expect(c.subject).toBe("")
})
test("new local typing, marked text and stale replies keep the editor's known revision", () => {
  const c = editor()
  const before = composeRevision(c)
  expect(adoptComposeRevision(c, before, draft(2, "remote"), true)).toBe(false)
  c.dirty = true
  c.dirtyVersion++
  c.body = "mine"
  expect(adoptComposeRevision(c, before, draft(2, "remote"), false)).toBe(false)
  expect(c.draft.revision).toBe(1)
  expect(c.body).toBe("mine")
  c.dirty = false
  expect(adoptComposeRevision(c, before, draft(2, "remote"), false)).toBe(false)
})

test("same revision refresh updates conflict status without replacing editor fields", () => {
  const c = editor()
  const next = { ...draft(1, "not new text"), server: { Conflict: { remote_at_ms: 10 } }, other_version: "new-copy" }
  expect(adoptComposeRevision(c, composeRevision(c), next, false)).toBe(true)
  expect(c.status).toBe("Changed elsewhere")
  expect(c.draft.other_version).toBe("new-copy")
  expect(c.body).toBe("old")
})
