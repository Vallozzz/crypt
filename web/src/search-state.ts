import type { AppState } from "./types"

type SearchState = Pick<AppState,
  "epoch" | "searchQuery" | "searchHits" | "searchNext" | "searchTotal" |
  "cursorKey" | "loadingList" | "loadingMore" | "listError">

// Search and folder requests share the view epoch. Leaving search must invalidate
// its outstanding response before displaying the underlying folder again.
export function leaveSearch(state: SearchState): boolean {
  if (state.searchQuery === null) return false
  state.epoch += 1
  state.searchQuery = null
  state.searchHits = []
  state.searchNext = null
  state.searchTotal = 0
  state.cursorKey = null
  state.loadingList = false
  state.loadingMore = false
  state.listError = ""
  return true
}

// Capture this before search starts, while loading/error still describe the folder.
export function folderNeedsReloadOnSearchExit(
  state: Pick<AppState, "view" | "loadingList" | "listError">,
): boolean {
  return state.view === null || state.loadingList || state.listError !== ""
}
