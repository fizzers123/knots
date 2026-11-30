import type { TicketSlot, TicketSlotProps } from "../ticket/slots";
import { ReportTriagePanel } from "./ReportTriagePanel";

function Triage({ ticket }: TicketSlotProps) {
  return ticket.type === "security_report" ? <ReportTriagePanel ticket={ticket} /> : null;
}

/**
 * The triage view on SEC-RPT work items (VS-032 slot `main.afterContext`, first: before
 * the affected hosts and the activity feed). Other work item types render nothing.
 */
export const ticketSlots: TicketSlot[] = [
  { slot: "main.afterContext", id: "reports.triage", component: Triage, order: -20 },
];
