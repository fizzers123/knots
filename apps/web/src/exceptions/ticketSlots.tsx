import type { TicketSlot, TicketSlotProps } from "../ticket/slots";
import { ExceptionPanel } from "./ExceptionPanel";

function Exception({ ticket }: TicketSlotProps) {
  return ticket.type === "security_exception" ? <ExceptionPanel ticket={ticket} /> : null;
}

/**
 * The exception panel on SEC-EXC work items (VS-032 slot `main.afterContext`, before the
 * activity feed). Other work item types render nothing.
 */
export const ticketSlots: TicketSlot[] = [
  { slot: "main.afterContext", id: "exceptions.panel", component: Exception, order: -10 },
];
