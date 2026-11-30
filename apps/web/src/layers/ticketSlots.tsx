import { useQuery } from "@tanstack/react-query";

import { hasBusinessRole } from "../home/policy";
import { meQueryOptions } from "../home/queries";
import { LineagePanel } from "../ticket/lineage/LineagePanel";
import type { TicketSlot, TicketSlotProps } from "../ticket/slots";

function LineageSlot({ ticket }: TicketSlotProps) {
  const me = useQuery(meQueryOptions);
  const roles = me.data?.user.roles;
  if (roles === undefined || !hasBusinessRole(roles)) return null;
  return <LineagePanel ticketId={ticket.id} roles={roles} />;
}

/**
 * The Lineage panel on every work item (LY-021, ADR 0019 section 4), in the ticket page's
 * `main.afterContext` slot after the activity feed and the auditors' audit trail. Only
 * roles that work with business data get it (the API answers 404 to anyone else, and a
 * platform admin reads no business data); it loads on demand.
 */
export const ticketSlots: TicketSlot[] = [
  { slot: "main.afterContext", id: "layers.lineage", component: LineageSlot, order: 20 },
];
