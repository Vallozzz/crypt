import type { ComposeState, DraftData } from "./types"

export interface ComposeRevision {
  id: string
  account: string
  revision: number
  generation: number
}

// A revision refresh is advisory: saving, sending, typing and uncommitted IME text
// take priority. Never advance the revision without replacing the matching stored fields.
export function cleanCompose(c: ComposeState, marked: boolean): boolean {
  return !marked && !c.dirty && !c.saving && !c.sending
}

export function composeRevision(c: ComposeState): ComposeRevision {
  return { id: c.draft.id, account: c.draft.account, revision: c.draft.revision, generation: c.dirtyVersion }
}

export function composeRemoteStatus(draft: DraftData): string {
  const server = draft.server
  if (server === "SentElsewhere") return "Sent elsewhere"
  if (server === "DeletedElsewhere") return "Deleted elsewhere"
  if (server === "Conflict" || (typeof server === "object" && server !== null && "Conflict" in server)) return "Changed elsewhere"
  if (server === "Pending") return "Waiting to sync"
  if (server === "Saving") return "Saving…"
  if (typeof server === "object" && server !== null && "Saved" in server) return "Saved on server"
  return "Saved"
}

export function adoptComposeRevision(c: ComposeState, expected: ComposeRevision, next: DraftData, marked: boolean): boolean {
  if (!cleanCompose(c, marked) || c.dirtyVersion !== expected.generation ||
      c.draft.id !== expected.id || c.draft.account !== expected.account || c.draft.revision !== expected.revision ||
      next.id !== expected.id || next.account !== expected.account || next.revision < expected.revision) return false
  const status = composeRemoteStatus(next)
  if (next.revision === expected.revision) {
    const changed = c.status !== status || c.draft.other_version !== next.other_version
    c.draft = { ...c.draft, server: next.server, other_version: next.other_version }
    c.status = status
    return changed
  }
  c.draft = next
  c.toText = (next.fields.to || []).join(", ")
  c.ccText = (next.fields.cc || []).join(", ")
  c.bccText = (next.fields.bcc || []).join(", ")
  c.bccOpen = c.bccOpen || c.bccText !== ""
  c.subject = next.fields.subject || ""
  c.body = next.fields.body || ""
  c.from = next.from || ""
  c.choseFrom = false
  c.status = status
  c.error = ""
  return true
}
