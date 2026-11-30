import { useQuery } from "@tanstack/react-query";
import { getMe, schemas } from "@vibesoar/contracts-ts";

import { callApi } from "../shell/api";
import { isTestItem } from "../tags/model";
import type { TicketSlot, TicketSlotProps } from "../ticket/slots";
import { ActivityFeed } from "./ActivityFeed";

/** Same cache entry as the other features' `["me"]` query. */
const meQuery = {
  queryKey: ["me"] as const,
  queryFn: ({ signal }: { signal: AbortSignal }) =>
    callApi(getMe({ signal }), schemas.GetMeResponse),
  staleTime: 60_000,
};

/** Roles with `ticket.comment` in vibesoar_policy (auditor and platform_admin have none). */
const COMMENTING_ROLES = new Set(["analyst_l1", "analyst_l2", "incident_responder", "approver"]);

/** Unknown roles (loading, failed) mean no composer; the API decides anyway. */
export function mayComment(roles: readonly string[] | undefined): boolean {
  return roles !== undefined && roles.some((role) => COMMENTING_ROLES.has(role));
}

/**
 * A canary's work item (system tag `testing`, system team `knots-canary`) is read only for
 * everyone (GAPS G3, GP-006): no composer, even for a SOC lead who also holds an analyst
 * role. Operator rehearsals carry `testing` in a real team and stay commentable there.
 */
export function isCanaryItem(ticket: {
  tags?: readonly string[] | undefined;
  assignmentGroupId?: string | null | undefined;
}): boolean {
  return isTestItem(ticket.tags) && ticket.assignmentGroupId === "knots-canary";
}

/**
 * The activity feed on the ticket page, below the context tabs (VS-032 slot
 * `main.afterContext`). Auditors read it without the composer (read only, NFR-04).
 */
function Feed({ ticket }: TicketSlotProps) {
  const me = useQuery(meQuery);
  return (
    <ActivityFeed
      ticketId={ticket.id}
      headingLevel={2}
      canComment={mayComment(me.data?.user.roles) && !isCanaryItem(ticket)}
    />
  );
}

export const ticketSlots: TicketSlot[] = [
  { slot: "main.afterContext", id: "activity.feed", component: Feed },
];
