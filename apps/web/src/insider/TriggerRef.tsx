import { TicketRef } from "../findings/shared";
import { mono } from "../styles/classes";

const INCIDENT_RE = /^SEC-INC-[0-9]{4,9}$/;

/**
 * The trigger's reference (IR2): an incident (`SEC-INC-…`) as a link to the incident page,
 * any other reference (HR's, the whistleblowing system's, Legal's) as plain text.
 */
export function TriggerRef({ reference }: { reference: string }) {
  if (INCIDENT_RE.test(reference)) return <TicketRef ticketId={reference} />;
  return <span className={mono}>{reference}</span>;
}
