import type { TicketSlot, TicketSlotProps } from "../ticket/slots";
import { HOME_TYPES, mayRead } from "./scope";
import { useMe } from "./parts";
import { SuppressedContext, SuppressionsPanel } from "./TicketPanel";

function Context({ ticket }: TicketSlotProps) {
  const { me } = useMe();
  if (ticket.type !== "incident" || !mayRead(me?.roles)) return null;
  return <SuppressedContext ticketId={ticket.id} />;
}

function Panel({ ticket }: TicketSlotProps) {
  const { me } = useMe();
  if (!HOME_TYPES.has(ticket.type) || !mayRead(me?.roles)) return null;
  return <SuppressionsPanel ticket={{ id: ticket.id, type: ticket.type }} />;
}

/**
 * The suppression parts of the ticket page (FT-030), below the context tabs and before the
 * activity feed (slot `main.afterContext`), each with its own error boundary (NFR-12):
 * - incidents: "Suppressed signals on these entities" (only when there are some);
 * - incidents, threat hunts and problems: "Suppressions" (the work item's signals with
 *   "Suppress similar", and the suppressions set from it), for the roles that read them.
 */
export const ticketSlots: TicketSlot[] = [
  { slot: "main.afterContext", id: "suppressions.context", component: Context, order: -5 },
  { slot: "main.afterContext", id: "suppressions.panel", component: Panel, order: -4 },
];
