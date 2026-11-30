import { useEffect, useId, useRef, type KeyboardEvent } from "react";

import { useT } from "../i18n";
import { bevelRaised } from "../styles/classes";
import { CidPlaceholder } from "../ticket/format";
import { isMasked } from "../ticket/masked";
import { Button } from "../ui";
import styles from "./QueuePage.module.css";
import type { Ticket } from "./queries";

export interface AssignDialogProps {
  ticket: Ticket;
  /** The current assignee's display name. */
  assigneeName: string;
  onConfirm: () => void;
  onClose: () => void;
}

/**
 * "Take over SEC-INC-48213?": asked before "Assign to me" moves a work item away from a
 * colleague (UX WP3). An unassigned work item is taken without a question. The safe choice
 * has the focus: Enter right away keeps the colleague's assignment.
 */
export function AssignDialog({ ticket, assigneeName, onConfirm, onClose }: AssignDialogProps) {
  const t = useT();
  const id = useId();
  const dialogRef = useRef<HTMLDivElement>(null);
  const keepAssignmentRef = useRef<HTMLButtonElement>(null);

  useEffect(() => {
    keepAssignmentRef.current?.focus();
  }, []);

  const onKeyDown = (event: KeyboardEvent<HTMLDivElement>) => {
    if (event.key === "Escape") {
      event.stopPropagation();
      onClose();
      return;
    }
    if (event.key !== "Tab" || dialogRef.current === null) return;
    const focusable = [...dialogRef.current.querySelectorAll<HTMLElement>("button")];
    const first = focusable[0];
    const last = focusable[focusable.length - 1];
    if (first === undefined || last === undefined) return;
    if (event.shiftKey && document.activeElement === first) {
      event.preventDefault();
      last.focus();
    } else if (!event.shiftKey && document.activeElement === last) {
      event.preventDefault();
      first.focus();
    }
  };

  return (
    <div className={styles.backdrop}>
      <div
        ref={dialogRef}
        className={`${bevelRaised} ${styles.dialog}`}
        role="dialog"
        aria-modal="true"
        aria-labelledby={`${id}-title`}
        aria-describedby={`${id}-body`}
        onKeyDown={onKeyDown}
      >
        <h2 id={`${id}-title`} className={styles.dialogTitle}>
          {t("queues.assign.confirmTitle", { id: ticket.id })}
        </h2>
        <p className={styles.dialogSubject}>
          {isMasked(ticket, "title") ? <CidPlaceholder /> : ticket.title}
        </p>
        <p id={`${id}-body`}>
          {t("queues.assign.confirmBody", { id: ticket.id, name: assigneeName })}
        </p>
        <div className={styles.dialogActions}>
          <Button ref={keepAssignmentRef} onClick={onClose}>
            {t("queues.assign.cancel")}
          </Button>
          <Button variant="primary" onClick={onConfirm}>
            {t("queues.assign.confirm")}
          </Button>
        </div>
      </div>
    </div>
  );
}
