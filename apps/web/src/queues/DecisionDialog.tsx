import { useMutation, useQueryClient, type QueryClient } from "@tanstack/react-query";
import type { ApprovalDecision } from "@vibesoar/contracts-ts";
import { useEffect, useId, useRef, useState, type FormEvent, type KeyboardEvent } from "react";

import { useT } from "../i18n";
import { ApiError } from "../shell/api";
import { bevelRaised, bevelSunken } from "../styles/classes";
import { CidPlaceholder } from "../ticket/format";
import { isMasked } from "../ticket/masked";
import { Button } from "../ui";
import styles from "./QueuePage.module.css";
import { decide, type Ticket } from "./queries";

export interface DecisionDialogProps {
  ticket: Ticket;
  decision: ApprovalDecision;
  onClose: () => void;
  onDecided: (message: string) => void;
}

const MAX_NOTE = 20_000;

/** The queues' counts and the approvals inbox count (menu, home page) change with a decision. */
function refreshQueueAndApprovalCounts(queryClient: QueryClient): Promise<unknown> {
  return Promise.all([
    queryClient.invalidateQueries({ queryKey: ["queues"] }),
    queryClient.invalidateQueries({ queryKey: ["approvals"] }),
  ]);
}

function errorKey(error: unknown): string {
  if (error instanceof ApiError && error.status === 409) return "queues.decide.conflict";
  if (error instanceof ApiError && error.status === 403) return "queues.decide.forbidden";
  return "queues.decide.error";
}

/** Modal confirmation for approve and reject. A rejection needs a reason. */
export function DecisionDialog({ ticket, decision, onClose, onDecided }: DecisionDialogProps) {
  const t = useT();
  const queryClient = useQueryClient();
  const id = useId();
  const dialogRef = useRef<HTMLDivElement>(null);
  const noteRef = useRef<HTMLTextAreaElement>(null);
  const [note, setNote] = useState("");
  const [noteMissing, setNoteMissing] = useState(false);
  const rejecting = decision === "reject";

  const mutation = useMutation({
    mutationFn: () => decide(ticket.id, decision, note.trim()),
    onSuccess: async () => {
      onDecided(
        t(rejecting ? "queues.decide.rejected" : "queues.decide.approved", { id: ticket.id }),
      );
      await refreshQueueAndApprovalCounts(queryClient);
    },
  });

  useEffect(() => {
    noteRef.current?.focus();
  }, []);

  const onSubmit = (event: FormEvent) => {
    event.preventDefault();
    if (mutation.isPending) return;
    if (rejecting && note.trim() === "") {
      setNoteMissing(true);
      noteRef.current?.focus();
      return;
    }
    mutation.mutate();
  };

  const onKeyDown = (event: KeyboardEvent<HTMLDivElement>) => {
    if (event.key === "Escape") {
      event.stopPropagation();
      onClose();
      return;
    }
    if (event.key !== "Tab" || dialogRef.current === null) return;
    const focusable = [
      ...dialogRef.current.querySelectorAll<HTMLElement>("textarea, button:not(:disabled)"),
    ];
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

  const titleId = `${id}-title`;
  const subjectId = `${id}-subject`;
  const noteId = `${id}-note`;
  const noteErrorId = `${id}-note-error`;

  return (
    <div className={styles.backdrop}>
      <div
        ref={dialogRef}
        className={`${bevelRaised} ${styles.dialog}`}
        role="dialog"
        aria-modal="true"
        aria-labelledby={titleId}
        aria-describedby={subjectId}
        onKeyDown={onKeyDown}
      >
        <h2 id={titleId} className={styles.dialogTitle}>
          {t(rejecting ? "queues.decide.rejectTitle" : "queues.decide.approveTitle", {
            id: ticket.id,
          })}
        </h2>
        <p id={subjectId} className={styles.dialogSubject}>
          {isMasked(ticket, "title") ? <CidPlaceholder /> : ticket.title}
        </p>
        <form noValidate onSubmit={onSubmit}>
          <label htmlFor={noteId} className={styles.label}>
            {t(rejecting ? "queues.decide.noteRequired" : "queues.decide.noteOptional")}
          </label>
          <textarea
            ref={noteRef}
            id={noteId}
            className={`${bevelSunken} ${styles.textarea}`}
            rows={4}
            maxLength={MAX_NOTE}
            value={note}
            required={rejecting}
            aria-invalid={noteMissing ? true : undefined}
            aria-describedby={noteMissing ? noteErrorId : undefined}
            onChange={(event) => {
              setNote(event.target.value);
              if (event.target.value.trim() !== "") setNoteMissing(false);
            }}
          />
          {noteMissing && (
            <p id={noteErrorId} className={styles.fieldError}>
              {t("queues.decide.noteMissing")}
            </p>
          )}
          {mutation.isError && (
            <p className={styles.alert} role="alert">
              {t(errorKey(mutation.error))}
            </p>
          )}
          <div className={styles.dialogActions}>
            <Button onClick={onClose}>{t("queues.decide.cancel")}</Button>
            <Button
              type="submit"
              variant={rejecting ? "default" : "primary"}
              className={rejecting ? styles.danger : undefined}
              disabled={mutation.isPending}
            >
              {mutation.isPending
                ? t("queues.decide.pending")
                : t(rejecting ? "queues.decide.reject" : "queues.decide.approve")}
            </Button>
          </div>
        </form>
      </div>
    </div>
  );
}
