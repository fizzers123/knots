import type { ApprovalDecision, SortOrder, TicketSort } from "@vibesoar/contracts-ts";
import { useCallback, useId, useMemo, useRef, type KeyboardEvent, type MouseEvent } from "react";

import { useT } from "../i18n";
import type { Tag } from "../tags/model";
import { rememberList } from "../shell/browse";
import { useShortcuts, type Shortcut } from "../shell/shortcuts";
import { visuallyHidden } from "../styles/classes";
import { DataTable } from "../ui";
import { COLUMN_SORT, FIRST_ORDER, type ColumnId } from "./columns";
import { useListLocation } from "./listLocation";
import styles from "./QueuePage.module.css";
import type { Ticket, User } from "./queries";
import { ROW_LINK_SELECTOR, TicketRow } from "./TicketRow";
import type { Density } from "./viewPrefs";

export interface WorkItemTableProps {
  caption: string;
  items: readonly Ticket[];
  columns: readonly ColumnId[];
  density: Density;
  sort: TicketSort;
  order: SortOrder;
  onSort: (sort: TicketSort, order: SortOrder) => void;
  teamName: (groupId: string) => string;
  /** Display name of a user ID (the directory), else the ID. */
  personName: (userId: string) => string;
  user: User | undefined;
  now: number;
  busy: boolean;
  onAssign: (ticket: Ticket, trigger: HTMLElement) => void;
  /** The work item whose assignment is being saved, if any. */
  assigningId?: string | undefined;
  onDecide: (ticket: Ticket, decision: ApprovalDecision, trigger: HTMLElement) => void;
  /** The queue is "Waiting for my approval" (see `canDecide`). */
  routedApprovals?: boolean;
  /** The tag catalog for the tag column (IDs while unknown). */
  tags?: readonly Tag[] | undefined;
}

const NAVIGATION_KEYS = new Set(["ArrowDown", "ArrowUp", "Home", "End"]);
const TEXT_CONTROLS = "input, textarea, select";
/** A click on these inside a row does not open the work item (the row menu, Approve, …). */
const ROW_CONTROLS = "button, input, textarea, select, label";

/** Enter on the focused ID link is the link's own behaviour: listed in the help only. */
const OPEN_SHORTCUT_IN_HELP_ONLY: Shortcut = {
  id: "list-open",
  keys: ["Enter"],
  labelKey: "shell.shortcuts.list.open",
  group: "list",
};

/** The next sort when a header is clicked: toggle the active column, else its first order. */
export function nextSort(
  column: TicketSort,
  current: { sort: TicketSort; order: SortOrder },
): { sort: TicketSort; order: SortOrder } {
  if (column === current.sort) {
    return { sort: column, order: current.order === "asc" ? "desc" : "asc" };
  }
  return { sort: column, order: FIRST_ORDER[column] };
}

/**
 * Moves focus to the next (`step` 1) or previous (-1) row's ID link. From outside the
 * table, `j` starts at the first row and `k` at the last.
 */
export function moveRowFocus(body: HTMLElement, step: 1 | -1): void {
  const links = [...body.querySelectorAll<HTMLElement>(ROW_LINK_SELECTOR)];
  if (links.length === 0) return;
  const row = document.activeElement?.closest("tr");
  const current = row == null || !body.contains(row) ? -1 : links.findIndex((l) => row.contains(l));
  const target =
    current === -1
      ? step === 1
        ? 0
        : links.length - 1
      : Math.min(links.length - 1, Math.max(0, current + step));
  links[target]?.focus();
}

/**
 * The work item table: column headers with sort buttons (`aria-sort` on the sorted column),
 * one row per work item, and keyboard navigation between rows. Arrow keys move focus between
 * the rows' ID links, Home and End jump to the first and last row, and Enter on a link opens
 * the work item (native link behaviour). `j` and `k` do the same as the arrows from anywhere
 * on the page (the shell's shortcut registry), so the list is reachable without tabbing
 * through the filters first.
 *
 * The table is the kit's DataTable (RD-020): a named region that scrolls sideways, so the last
 * column is never cut off, and one card per row on phones (`stack`).
 *
 * The work item page's Previous and Next walk this list in this order (shell/browse.ts). The
 * list is remembered when a work item is opened from it (a click on its ID link, Enter on the
 * link, or a click on the row), in the capture phase before the row or the link navigates,
 * not while it is only looked at: a list seen but not used never replaces the list the person
 * is browsing. The list's own URL, never the work item's while it opens (GP-002,
 * listLocation.ts).
 */
export function WorkItemTable({
  caption,
  items,
  columns,
  density,
  sort,
  order,
  onSort,
  teamName,
  personName,
  user,
  now,
  busy,
  onAssign,
  assigningId,
  onDecide,
  routedApprovals = false,
  tags,
}: WorkItemTableProps) {
  const t = useT();
  const hintId = useId();
  const bodyRef = useRef<HTMLTableSectionElement>(null);

  const shortcuts = useMemo<Shortcut[]>(
    () => [
      {
        id: "list-next",
        keys: ["j"],
        labelKey: "shell.shortcuts.list.next",
        group: "list",
        run: () => {
          if (bodyRef.current !== null) moveRowFocus(bodyRef.current, 1);
        },
      },
      {
        id: "list-previous",
        keys: ["k"],
        labelKey: "shell.shortcuts.list.previous",
        group: "list",
        run: () => {
          if (bodyRef.current !== null) moveRowFocus(bodyRef.current, -1);
        },
      },
      OPEN_SHORTCUT_IN_HELP_ONLY,
    ],
    [],
  );
  useShortcuts(shortcuts);

  const location = useListLocation();
  const listHref = location.pathname + location.searchStr;
  const rememberListBeforeNavigating = useCallback(
    (event: MouseEvent<HTMLTableSectionElement>) => {
      if (!(event.target instanceof Element)) return;
      if (event.target.closest("tr") === null || event.target.closest(ROW_CONTROLS) !== null)
        return;
      const link = event.target.closest("a");
      if (link !== null && !link.matches(ROW_LINK_SELECTOR)) return;
      rememberList({ caption, href: listHref, ids: items.map((item) => item.id) });
    },
    [caption, listHref, items],
  );

  const onKeyDown = (event: KeyboardEvent<HTMLTableSectionElement>) => {
    if (!NAVIGATION_KEYS.has(event.key) || event.altKey || event.ctrlKey || event.metaKey) return;
    if (!(event.target instanceof Element) || event.target.closest(TEXT_CONTROLS) !== null) return;
    const row = event.target.closest("tr");
    if (row === null) return;
    const links = [...event.currentTarget.querySelectorAll<HTMLElement>(ROW_LINK_SELECTOR)];
    const current = links.findIndex((link) => row.contains(link));
    if (current === -1 || links.length === 0) return;
    const target =
      event.key === "Home"
        ? 0
        : event.key === "End"
          ? links.length - 1
          : Math.min(links.length - 1, Math.max(0, current + (event.key === "ArrowDown" ? 1 : -1)));
    event.preventDefault();
    links[target]?.focus();
  };

  return (
    <div className={styles.tableBox}>
      <DataTable
        label={caption}
        stack
        tableProps={{ "aria-describedby": hintId, "aria-busy": busy, "data-density": density }}
      >
        <thead className={styles.head}>
          <tr>
            {columns.map((column) => {
              const key = COLUMN_SORT[column];
              const label = t(`queues.column.${column}`);
              if (key === undefined) {
                return (
                  <th key={column} scope="col">
                    {label}
                  </th>
                );
              }
              const active = key === sort;
              return (
                <th
                  key={column}
                  scope="col"
                  {...(active ? { "aria-sort": order === "asc" ? "ascending" : "descending" } : {})}
                >
                  <button
                    type="button"
                    className={styles.sortButton}
                    data-sort={active ? order : "none"}
                    onClick={() => {
                      const next = nextSort(key, { sort, order });
                      onSort(next.sort, next.order);
                    }}
                  >
                    {label}
                  </button>
                </th>
              );
            })}
            <th scope="col">
              <span className={visuallyHidden}>{t("queues.column.actions")}</span>
            </th>
          </tr>
        </thead>
        <tbody
          ref={bodyRef}
          onKeyDown={onKeyDown}
          onClickCapture={rememberListBeforeNavigating}
          onAuxClickCapture={rememberListBeforeNavigating}
        >
          {items.map((ticket) => (
            <TicketRow
              key={ticket.id}
              ticket={ticket}
              columns={columns}
              teamName={teamName}
              personName={personName}
              user={user}
              now={now}
              onAssign={onAssign}
              assigning={assigningId === ticket.id}
              onDecide={onDecide}
              routedApprovals={routedApprovals}
              tags={tags}
            />
          ))}
        </tbody>
      </DataTable>
      <p id={hintId} className={visuallyHidden}>
        {t("queues.table.hint")}
      </p>
    </div>
  );
}
