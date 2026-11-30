import type { SortOrder, TicketSort } from "@vibesoar/contracts-ts";

/**
 * Columns of the work item table. ID and title are always shown; the others can be switched
 * on and off per viewer (viewPrefs.ts). A column is sortable only when the API can sort by it
 * (TicketSort), so paging with the cursor stays correct. The column the list is sorted by is
 * always shown, so a sort never hides its own values.
 */
export const COLUMN_IDS = [
  "id",
  "title",
  "type",
  "state",
  "priority",
  "team",
  "assignee",
  "updated",
  "due",
  "created",
  "classification",
  "sla",
  "tags",
] as const;
export type ColumnId = (typeof COLUMN_IDS)[number];

/** Always shown: a row without its ID or title is not a work item row. */
export const FIXED_COLUMNS: ReadonlySet<ColumnId> = new Set<ColumnId>(["id", "title"]);

export const OPTIONAL_COLUMNS: readonly ColumnId[] = COLUMN_IDS.filter(
  (column) => !FIXED_COLUMNS.has(column),
);

export const DEFAULT_COLUMNS: readonly ColumnId[] = [
  "type",
  "state",
  "priority",
  "team",
  "assignee",
  "updated",
  "due",
  "sla",
  "tags",
];

/**
 * Shown by default only from this width: below it Updated and Due would squeeze the title.
 * The View menu still offers them, and a list sorted by them shows them anyway.
 */
export const WIDE_VIEWPORT_PX = 1440;
export const WIDE_ONLY_COLUMNS: ReadonlySet<ColumnId> = new Set<ColumnId>(["updated", "due"]);

/** The default columns for a viewport (`wide`: at least `WIDE_VIEWPORT_PX`). */
export function defaultColumns(wide: boolean): ColumnId[] {
  return DEFAULT_COLUMNS.filter((column) => wide || !WIDE_ONLY_COLUMNS.has(column));
}

/** True when the window is at least `WIDE_VIEWPORT_PX` wide (false without a window). */
export function isWideViewport(): boolean {
  if (typeof window === "undefined") return false;
  if (typeof window.matchMedia === "function") {
    return window.matchMedia(`(min-width: ${WIDE_VIEWPORT_PX}px)`).matches;
  }
  return window.innerWidth >= WIDE_VIEWPORT_PX;
}

/** The API sort key of a column; columns without one are not sortable. */
export const COLUMN_SORT: Partial<Record<ColumnId, TicketSort>> = {
  id: "id",
  title: "title",
  type: "type",
  team: "assignmentGroupId",
  assignee: "assigneeId",
  state: "state",
  priority: "priority",
  updated: "updatedAt",
  due: "dueAt",
  created: "createdAt",
  sla: "slaDueAt",
};

/** The order a first click sorts in: newest, most urgent and soonest due first. */
export const FIRST_ORDER: Record<TicketSort, SortOrder> = {
  id: "asc",
  title: "asc",
  type: "asc",
  assignmentGroupId: "asc",
  assigneeId: "asc",
  state: "asc",
  priority: "desc",
  updatedAt: "desc",
  dueAt: "asc",
  createdAt: "desc",
  slaDueAt: "asc",
};

export const SORT_KEYS: readonly TicketSort[] = [
  "slaDueAt",
  "createdAt",
  "updatedAt",
  "dueAt",
  "priority",
  "state",
  "id",
  "title",
  "type",
  "assignmentGroupId",
  "assigneeId",
];

export function isColumnId(value: unknown): value is ColumnId {
  return typeof value === "string" && (COLUMN_IDS as readonly string[]).includes(value);
}

/** The column a sort key belongs to, if any. */
export function columnOfSort(sort: TicketSort): ColumnId | undefined {
  return (Object.entries(COLUMN_SORT) as [ColumnId, TicketSort][]).find(
    ([, key]) => key === sort,
  )?.[0];
}

/**
 * Visible columns in table order: fixed ones, the chosen optional ones, and the column the
 * list is sorted by (`sort`), so the order the rows are in can always be seen. Pass the sort
 * the viewer chose: the default sort (Created) does not force its column.
 */
export function visibleColumns(chosen: readonly ColumnId[], sort?: TicketSort): ColumnId[] {
  const sorted = sort === undefined ? undefined : columnOfSort(sort);
  return COLUMN_IDS.filter(
    (column) => FIXED_COLUMNS.has(column) || chosen.includes(column) || column === sorted,
  );
}
