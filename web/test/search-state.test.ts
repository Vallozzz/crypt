import { describe, expect, test } from "bun:test"
import { folderNeedsReloadOnSearchExit, leaveSearch } from "../src/search-state"

function pendingSearch() {
  return {
    epoch: 5, searchQuery: "invoice" as string | null, searchHits: [],
    searchNext: "next" as string | null, searchTotal: 40,
    cursorKey: "result" as string | null, loadingList: true, loadingMore: true,
    listError: "Offline",
  }
}

describe("leaving web search", () => {
  test("invalidates an outstanding response and clears search-only state", () => {
    const state = pendingSearch()
    const pendingEpoch = state.epoch
    expect(leaveSearch(state)).toBe(true)
    expect(state.epoch).not.toBe(pendingEpoch)
    expect(state).toEqual({
      epoch: 6, searchQuery: null, searchHits: [], searchNext: null, searchTotal: 0,
      cursorKey: null, loadingList: false, loadingMore: false, listError: "",
    })
  })

  test("only reloads a folder which was not ready when search began", () => {
    const loaded = { view: {} as never, loadingList: false, listError: "" }
    expect(folderNeedsReloadOnSearchExit(loaded)).toBe(false)
    expect(folderNeedsReloadOnSearchExit({ ...loaded, loadingList: true })).toBe(true)
    expect(folderNeedsReloadOnSearchExit({ ...loaded, listError: "Offline" })).toBe(true)
    expect(folderNeedsReloadOnSearchExit({ ...loaded, view: null })).toBe(true)
  })

  test("does not disturb a folder load when there is no active search", () => {
    const state = { ...pendingSearch(), searchQuery: null }
    const before = { ...state }
    expect(leaveSearch(state)).toBe(false)
    expect(state).toEqual(before)
  })
})
