import { useCallback, useState } from "react";

import {
  defaultColumns,
  FIXED_COLUMNS,
  isColumnId,
  isWideViewport,
  type ColumnId,
} from "./columns";

export type Density = "comfortable" | "compact";
export const DENSITIES: readonly Density[] = ["comfortable", "compact"];

/**
 * Per-viewer view settings of the work item table (optional columns and density), kept in
 * this browser's localStorage. Storage can be missing or blocked (private windows, policies),
 * so every access is wrapped and the defaults always work. Nothing here is business data:
 * only column ids and a density word.
 */
export interface ViewPrefs {
  columns: ColumnId[];
  density: Density;
}

export const VIEW_PREFS_KEY = "vibesoar.queues.view";

/**
 * The defaults for this viewer's screen: below 1440 px Updated and Due are left out so the
 * title keeps its room (`columns.ts`). Once a viewer chooses columns, their choice is kept.
 */
export function defaultPrefs(wide: boolean = isWideViewport()): ViewPrefs {
  return { columns: defaultColumns(wide), density: "comfortable" };
}

/** Parses stored JSON; unknown columns are dropped, anything malformed gives defaults. */
export function parsePrefs(raw: string | null): ViewPrefs {
  if (raw === null) return defaultPrefs();
  let value: unknown;
  try {
    value = JSON.parse(raw);
  } catch {
    return defaultPrefs();
  }
  if (typeof value !== "object" || value === null) return defaultPrefs();
  const record = value as { columns?: unknown; density?: unknown };
  const prefs = defaultPrefs();
  if (Array.isArray(record.columns)) {
    prefs.columns = record.columns.filter(
      (column, index, all): column is ColumnId =>
        isColumnId(column) && !FIXED_COLUMNS.has(column) && all.indexOf(column) === index,
    );
  }
  if (record.density === "compact" || record.density === "comfortable") {
    prefs.density = record.density;
  }
  return prefs;
}

export function loadPrefs(): ViewPrefs {
  try {
    return parsePrefs(window.localStorage.getItem(VIEW_PREFS_KEY));
  } catch {
    return defaultPrefs();
  }
}

/**
 * Stores the settings and says whether that worked. A setting that was not persisted still
 * applies until the page is left.
 */
export function savePrefs(prefs: ViewPrefs): boolean {
  try {
    window.localStorage.setItem(VIEW_PREFS_KEY, JSON.stringify(prefs));
    return true;
  } catch {
    return false;
  }
}

export function useViewPrefs() {
  const [prefs, setPrefs] = useState<ViewPrefs>(loadPrefs);
  const update = useCallback((change: (current: ViewPrefs) => ViewPrefs) => {
    setPrefs((current) => {
      const next = change(current);
      savePrefs(next);
      return next;
    });
  }, []);
  return [prefs, update] as const;
}
