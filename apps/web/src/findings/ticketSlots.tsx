import type { TicketSlot, TicketSlotProps } from "../ticket/slots";
import { FindingPanel } from "./FindingPanel";

function Finding({ ticket }: TicketSlotProps) {
  return ticket.type === "finding" ? <FindingPanel ticket={ticket} /> : null;
}

/**
 * The finding panel on SEC-FND work items (VS-032 slot `main.afterContext`, before the
 * activity feed). Other work item types render nothing.
 */
export const ticketSlots: TicketSlot[] = [
  { slot: "main.afterContext", id: "findings.panel", component: Finding, order: -10 },
];
