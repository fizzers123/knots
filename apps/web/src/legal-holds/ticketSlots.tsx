import type { TicketSlot, TicketSlotProps } from "../ticket/slots";
import { HoldPanel } from "./HoldPanel";

function OnHeldTicket(props: TicketSlotProps) {
  const banners = props.ticket.legalHolds ?? [];
  return banners.length > 0 ? <HoldPanel ticketId={props.ticket.id} banners={banners} /> : null;
}

/**
 * The legal hold panel on the ticket page (AN-025), discovered by src/ticket/slots.tsx: on
 * any work item a legal hold holds (`Ticket.legalHolds`, the banner AN-024 answers), first
 * in the main column. Work items without a hold render nothing.
 */
export const ticketSlots: TicketSlot[] = [
  { slot: "main.afterContext", id: "legal-holds.panel", component: OnHeldTicket, order: -40 },
];
