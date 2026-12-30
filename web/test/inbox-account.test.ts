import { expect, test } from "bun:test"
import { inboxAccountLabel } from "../src/views/list"
import type { AccountEntry, AccountInfo, DirectoryData } from "../src/types"

function account(id: string, name: string, address: string | null): AccountEntry {
  const info: AccountInfo = { id, name, address, kind: "synthetic", owner: "" }
  return {
    info, identities: [], sender_aliases: [], sync: "", trouble: null,
    rights: { can_draft: false, can_send: false, open: true, mark: "", star: "", archive: "", trash: "", remote_writes: false, sender: false },
  }
}

function directory(accounts: AccountEntry[]): Pick<DirectoryData, "accounts"> { return { accounts } }

test("unified inbox labels identify the owning account", () => {
  const state = { scope: "@inboxes", searchQuery: null, dir: directory([account("a", "Work", null), account("b", "", "me@example.com")]) }
  expect(inboxAccountLabel(state, "a")).toBe("Work")
  expect(inboxAccountLabel(state, "b")).toBe("me@example.com")
  expect(inboxAccountLabel(state, "unknown")).toBe("")
})

test("account labels stay out of single-account folders and search results", () => {
  const a = account("a", "Work", null)
  const state = { scope: "@inboxes", searchQuery: null, dir: directory([a, account("b", "Personal", null)]) }
  expect(inboxAccountLabel({ ...state, dir: directory([a]) }, "a")).toBe("")
  expect(inboxAccountLabel({ ...state, dir: null }, "a")).toBe("")
  expect(inboxAccountLabel({ ...state, scope: "a:inbox" }, "a")).toBe("")
  expect(inboxAccountLabel({ ...state, searchQuery: "invoice" }, "a")).toBe("")
})

test("duplicate account display names fall back to their addresses", () => {
  const state = { scope: "@inboxes", searchQuery: null, dir: directory([account("a", "Gmail", "a@example.com"), account("b", "Gmail", "b@example.com")]) }
  expect(inboxAccountLabel(state, "a")).toBe("a@example.com")
  expect(inboxAccountLabel(state, "b")).toBe("b@example.com")
})
