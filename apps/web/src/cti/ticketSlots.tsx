import type { TicketSlot, TicketSlotProps } from "../ticket/slots";
import { AdvisorySource } from "./AdvisorySource";
import { SightingPanel } from "./SightingPanel";

/** Just before the advisory panel (-10): where the advisory came from, then what it hits. */
const ADVISORY_SOURCE_ORDER = -11;
/** Before the activity feed (0), after the context. */
const SIGHTINGS_ORDER = -5;

function Sightings(props: TicketSlotProps) {
  return props.ticket.type === "incident" ? <SightingPanel {...props} /> : null;
}

function Source(props: TicketSlotProps) {
  return props.ticket.type === "threat_advisory" ? <AdvisorySource {...props} /> : null;
}

/**
 * The CTI parts of the ticket page (AN-036), discovered by src/ticket/slots.tsx: "Report
 * sighting" on incidents and the CTI source on advisories (slot `main.afterContext`). Other
 * work item types render nothing. Each is in the page's slot boundary (NFR-12).
 */
export const ticketSlots: TicketSlot[] = [
  {
    slot: "main.afterContext",
    id: "cti.advisorySource",
    component: Source,
    order: ADVISORY_SOURCE_ORDER,
  },
  { slot: "main.afterContext", id: "cti.sightings", component: Sightings, order: SIGHTINGS_ORDER },
];
