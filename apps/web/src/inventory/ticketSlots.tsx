import type { TicketSlot, TicketSlotProps } from "../ticket/slots";
import { AffectedHostsPanel } from "./AffectedHostsPanel";

/** Types whose work is about hosts: they always show the panel, also when it is empty. */
const HOST_TYPES: ReadonlySet<string> = new Set([
  "incident",
  "threat_hunt",
  "problem",
  "vulnerability",
]);

function AffectedHosts({ ticket }: TicketSlotProps) {
  return (
    <AffectedHostsPanel
      ticketId={ticket.id}
      headingLevel={2}
      hideWhenEmpty={!HOST_TYPES.has(ticket.type)}
    />
  );
}

/**
 * The "Affected hosts" panel on every work item with hosts (KN-022); requests, reports and
 * the other types without hosts show it only when the inventory names one, below the context tabs and
 * before the activity feed (slot `main.afterContext`, order -10). The slot runs in its
 * own error boundary, and the panel loads its own data, so a CMDB outage degrades only
 * this panel (NFR-12).
 */
export const ticketSlots: TicketSlot[] = [
  {
    slot: "main.afterContext",
    id: "inventory.affectedHosts",
    component: AffectedHosts,
    order: -10,
  },
];
