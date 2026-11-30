import type { TicketMaskedField } from "@vibesoar/contracts-ts";
import type { ReactNode } from "react";

import { useT } from "../i18n";
import { CidPlaceholder } from "./format";
import { isMasked } from "./masked";
import styles from "./TicketPage.module.css";
import type { Ticket } from "./types";

/**
 * The placeholder where the ticket's `maskedFields` names `field`, else `children`
 * (NFR-07, AN-085). A masked field that is not text arrives withheld (`null`, `[]`), which
 * must never read as "unassigned" or "none": the list decides, never the value.
 */
export function MaskedOr({
  ticket,
  field,
  children,
}: {
  ticket: Ticket;
  field: TicketMaskedField;
  children: ReactNode;
}) {
  return isMasked(ticket, field) ? <CidPlaceholder /> : <>{children}</>;
}

/** True if any of `fields` is masked: a control that reads or changes them is not offered. */
export function anyMasked(ticket: Ticket, fields: readonly TicketMaskedField[]): boolean {
  return fields.some((field) => isMasked(ticket, field));
}

/** What "Assign to me" reads and changes: the team (membership) and the assignee. */
export const ASSIGNMENT_FIELDS: readonly TicketMaskedField[] = ["assignmentGroupId", "assigneeId"];

/**
 * Where the legal hold panel would be: a masked `legalHolds` arrives as `[]`, so the hold
 * panel (legal-holds/ticketSlots.tsx) renders nothing; the reader is told a value is masked.
 */
export function MaskedLegalHolds({ ticket }: { ticket: Ticket }) {
  const t = useT();
  if (!isMasked(ticket, "legalHolds")) return null;
  return (
    <p className={styles.muted}>
      {t("ticket.cid.legalHolds")} <CidPlaceholder />
    </p>
  );
}
