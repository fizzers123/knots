import type { TicketSlot, TicketSlotProps } from "../ticket/slots";
import { BreachPanel } from "./BreachPanel";
import { IncidentBreaches } from "./IncidentBreaches";

function Breach(props: TicketSlotProps) {
  return props.ticket.type === "data_breach" ? <BreachPanel ticket={props.ticket} /> : null;
}

function OnIncident(props: TicketSlotProps) {
  return props.ticket.type === "incident" ? <IncidentBreaches ticket={props.ticket} /> : null;
}

/** First on a breach: the breach is what its page is about. */
const FIRST_ON_A_BREACH = -30;

/** On an incident: after the context, before the CTI sightings (-5) and the feed (0). */
const BEFORE_THE_CTI_SIGHTINGS = -6;

/**
 * The breach parts of the ticket page (AN-014), discovered by src/ticket/slots.tsx: on an
 * incident, its breaches and "Possible personal-data breach"; on a `data_breach` work item,
 * the breach page itself (slot `main.afterContext`). Other work item types render nothing.
 * Each is in the page's slot boundary (NFR-12).
 */
export const ticketSlots: TicketSlot[] = [
  { slot: "main.afterContext", id: "breaches.breach", component: Breach, order: FIRST_ON_A_BREACH },
  {
    slot: "main.afterContext",
    id: "breaches.incident",
    component: OnIncident,
    order: BEFORE_THE_CTI_SIGHTINGS,
  },
];
