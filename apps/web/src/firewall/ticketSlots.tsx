import type { TicketSlot, TicketSlotProps } from "../ticket/slots";
import { ChangeAssessmentPanel } from "./ChangeAssessmentPanel";
import { ChangeWorkflowPanel } from "./ChangeWorkflowPanel";
import { PROPOSING_TYPES, ProposeFromTicket } from "./ProposeFromTicket";

function ChangeAssessment({ ticket }: TicketSlotProps) {
  if (ticket.type !== "firewall_change") return null;
  return <ChangeAssessmentPanel ticketId={ticket.id} />;
}

function ChangeWorkflow({ ticket }: TicketSlotProps) {
  if (ticket.type !== "firewall_change") return null;
  return <ChangeWorkflowPanel ticketId={ticket.id} />;
}

function Propose({ ticket }: TicketSlotProps) {
  if (!PROPOSING_TYPES.has(ticket.type)) return null;
  return <ProposeFromTicket ticketId={ticket.id} />;
}

/**
 * The firewall parts of the ticket page, below the context tabs and before the activity
 * feed (slot `main.afterContext`), each with its own error boundary and queries (NFR-12):
 * - FW-CHG: the risk assessment (SM-011), then the request workflow: approval, push with
 *   a dry run, verify (FT-010);
 * - security work items: "Propose a firewall change" (FT-010).
 */
export const ticketSlots: TicketSlot[] = [
  {
    slot: "main.afterContext",
    id: "firewall.changeAssessment",
    component: ChangeAssessment,
    order: -20,
  },
  {
    slot: "main.afterContext",
    id: "firewall.changeWorkflow",
    component: ChangeWorkflow,
    order: -19,
  },
  {
    slot: "main.afterContext",
    id: "firewall.propose",
    component: Propose,
    order: -18,
  },
];
