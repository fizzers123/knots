import type { TicketSlot, TicketSlotProps } from "../ticket/slots";
import { AdvisoryPanel } from "./AdvisoryPanel";

function Advisory({ ticket }: TicketSlotProps) {
  return ticket.type === "threat_advisory" ? <AdvisoryPanel ticket={ticket} /> : null;
}

/**
 * The advisory view on SEC-ADV work items (VS-032 slot `main.afterContext`, before the
 * activity feed). Other work item types render nothing.
 */
export const ticketSlots: TicketSlot[] = [
  { slot: "main.afterContext", id: "advisories.panel", component: Advisory, order: -10 },
];
