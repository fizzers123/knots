import type { QueueKind } from "@vibesoar/contracts-ts";
import { useId } from "react";

import { useT } from "../i18n";
import { Button } from "../ui";
import styles from "./QueuePage.module.css";
import { emptySearch, toUrlSearch, type ListSearch } from "./search";

export interface QuickView {
  id: string;
  labelKey: string;
  view: Partial<ListSearch>;
}

/**
 * The presets. "Unassigned" needs an API filter for work items without an assignee
 * (`TicketQuery` has none yet; reported as a contract change), so it is not offered.
 */
export const QUICK_VIEWS: readonly QuickView[] = [
  {
    id: "high-incidents",
    labelKey: "queues.quick.highIncidents",
    view: { type: ["incident"], priority: ["high", "critical"], sort: "slaDueAt", order: "asc" },
  },
  {
    id: "sla-breached",
    labelKey: "queues.quick.slaBreached",
    view: { sla: ["breached"], sort: "slaDueAt", order: "asc" },
  },
  {
    id: "sla-at-risk",
    labelKey: "queues.quick.slaAtRisk",
    view: { sla: ["at_risk"], sort: "slaDueAt", order: "asc" },
  },
];

/** Queues whose items carry an SLA for the caller (not the requester's own requests). */
export function offersQuickViews(kind: QueueKind): boolean {
  return kind !== "requested_by_me" && kind !== "approvals";
}

/**
 * The list view a quick view sets: its filters and sort on top of the current Open / Closed / All
 * and "Show test items".
 */
export function applyQuickView(search: ListSearch, view: Partial<ListSearch>): ListSearch {
  return {
    ...emptySearch(),
    status: search.status,
    includeTesting: search.includeTesting,
    ...view,
  };
}

/** True when the list shows exactly this preset (same filters and sort). */
export function isQuickViewActive(search: ListSearch, view: Partial<ListSearch>): boolean {
  return (
    JSON.stringify(toUrlSearch(search)) ===
    JSON.stringify(toUrlSearch(applyQuickView(search, view)))
  );
}

/**
 * Quick views (UX WP3, RD-020): one click to the views analysts ask for most, as raised toggle
 * buttons above the list. Each only sets URL params (search.ts), so the view stays shareable
 * and every filter it sets is visible and editable in the filter bar. A pressed quick view
 * clears its view again.
 */
export function QuickViews({
  search,
  onChange,
}: {
  search: ListSearch;
  onChange: (next: ListSearch) => void;
}) {
  const t = useT();
  const labelId = useId();
  return (
    <div className={styles.quickViews} role="group" aria-labelledby={labelId}>
      <span id={labelId} className={styles.quickLabel}>
        {t("queues.quick.label")}
      </span>
      {QUICK_VIEWS.map((quick) => {
        const active = isQuickViewActive(search, quick.view);
        return (
          <Button
            key={quick.id}
            size="small"
            pressed={active}
            onClick={() =>
              onChange(
                active
                  ? {
                      ...emptySearch(),
                      status: search.status,
                      includeTesting: search.includeTesting,
                    }
                  : applyQuickView(search, quick.view),
              )
            }
          >
            {t(quick.labelKey)}
          </Button>
        );
      })}
    </div>
  );
}
