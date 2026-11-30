import type { TicketSlot, TicketSlotProps } from "../ticket/slots";
import { OpenInsiderCase } from "./OpenCase";

function OnIncident(props: TicketSlotProps) {
  return props.ticket.type === "incident" ? <OpenInsiderCase ticket={props.ticket} /> : null;
}

/**
 * The insider part of the ticket page (AN-025), discovered by src/ticket/slots.tsx: on an
 * incident, "Open insider case" for the team that owns insider risk (slot
 * `main.afterContext`), after the breaches (-6) and before the CTI sightings (-5) and the
 * feed (0). An insider case itself never reaches the ticket page: its id is sent to
 * /insider-cases/$ticketId, and `getTicket` answers 404 for it (AN-022).
 */
export const ticketSlots: TicketSlot[] = [
  { slot: "main.afterContext", id: "insider.open", component: OnIncident, order: -5.5 },
];
