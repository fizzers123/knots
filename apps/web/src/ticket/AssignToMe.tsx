import { useQuery } from "@tanstack/react-query";
import { useState, type ReactNode } from "react";

import { useT } from "../i18n";
import { Button } from "../ui";
import { Dialog } from "./Dialog";
import { anyMasked, ASSIGNMENT_FIELDS } from "./MaskedOr";
import { useAssignTicket } from "./mutations";
import type { People } from "./people";
import { meQueryOptions } from "./queries";
import styles from "./TicketPage.module.css";
import type { Ticket } from "./types";

export interface AssignToMe {
  /** The caller is a member of the work item's team and not its assignee, and neither is
   * masked for the caller (AN-085: a blind take-over would tell them who held it). */
  canTake: boolean;
  pending: boolean;
  /** Assigns the caller, after a confirmation when someone else is the assignee. */
  request: () => void;
  /** The confirmation dialog and the error message, rendered next to the button. */
  ui: ReactNode;
}

/**
 * "Assign to me" for the header button and the `a` key: one hook, so both follow the same
 * rules. Unassigned work items are taken in one step; taking a work item over from another
 * person asks first, because it changes who is accountable for it.
 */
export function useAssignToMe(ticket: Ticket, people: People): AssignToMe {
  const t = useT();
  const me = useQuery(meQueryOptions);
  const assign = useAssignTicket(ticket.id);
  const [confirming, setConfirming] = useState(false);
  const myId = me.data?.user.id;
  const current = ticket.assigneeId ?? undefined;
  const canTake =
    !anyMasked(ticket, ASSIGNMENT_FIELDS) &&
    myId !== undefined &&
    myId !== current &&
    ticket.assignmentGroupId != null &&
    (me.data?.user.groupIds ?? []).includes(ticket.assignmentGroupId);

  const run = () => {
    if (myId !== undefined) assign.mutate(myId, { onSettled: () => setConfirming(false) });
  };

  const request = () => {
    if (!canTake || assign.isPending) return;
    if (current === undefined) run();
    else setConfirming(true);
  };

  const ui = (
    <>
      {assign.isError ? (
        <p role="alert" className={styles.errorText}>
          {t("ticket.assignment.failed")}
        </p>
      ) : null}
      {confirming && current !== undefined ? (
        <Dialog
          title={t("ticket.assignment.takeOverTitle", { name: people.name(current) })}
          description={<p>{t("ticket.assignment.takeOverBody", { name: people.name(current) })}</p>}
          submitLabel={t("ticket.assignment.takeOver")}
          pending={assign.isPending}
          onClose={() => setConfirming(false)}
          onSubmit={run}
        />
      ) : null}
    </>
  );

  return { canTake, pending: assign.isPending, request, ui };
}

export function AssignToMeButton({ assign }: { assign: AssignToMe }) {
  const t = useT();
  if (!assign.canTake) return null;
  return (
    <>
      <Button size="small" disabled={assign.pending} onClick={assign.request} aria-keyshortcuts="A">
        {t("ticket.assignment.takeOver")}
      </Button>
      {assign.ui}
    </>
  );
}
