import { useId, useState } from "react";

import shared from "../findings/shared.module.css";
import { useT } from "../i18n";
import { Button } from "../ui";
import { isPlainLine } from "./model";
import { Refusal } from "./parts";

export interface DecisionBody {
  decision: "approve" | "reject";
  note: string;
}

/**
 * One decision on a step (a reveal step, a collection request, an extension, a whistleblowing
 * case's start): "Approve" or "Reject" with a one-line note, optional unless `noteRequired`
 * (the start, AN-044). The API decides whether the step is the caller's.
 */
export function DecisionForm({
  label,
  pending,
  error,
  done,
  onDecide,
  noteRequired = false,
}: {
  label: string;
  pending: boolean;
  error: unknown;
  done: boolean;
  onDecide: (body: DecisionBody) => void;
  noteRequired?: boolean;
}) {
  const t = useT();
  const id = useId();
  const [note, setNote] = useState("");
  const valid = isPlainLine(note.trim(), 500) && (!noteRequired || note.trim() !== "");
  const send = (decision: DecisionBody["decision"]) => {
    if (valid) onDecide({ decision, note: note.trim() });
  };
  return (
    <div role="group" aria-label={label} className={shared.form}>
      <label htmlFor={`${id}-note`}>
        <span className={shared.label}>{t("insider.note")}</span>
      </label>
      <input
        id={`${id}-note`}
        className={shared.input}
        value={note}
        maxLength={500}
        required={noteRequired}
        aria-describedby={noteRequired ? `${id}-hint` : undefined}
        onChange={(e) => setNote(e.target.value)}
      />
      {noteRequired ? (
        <span id={`${id}-hint`} className={shared.hint}>
          {t("insider.noteRequired")}
        </span>
      ) : null}
      <div className={shared.actions}>
        <Button variant="primary" disabled={pending || !valid} onClick={() => send("approve")}>
          {t("insider.approve")}
        </Button>
        <Button disabled={pending || !valid} onClick={() => send("reject")}>
          {t("insider.reject")}
        </Button>
      </div>
      {done ? (
        <p role="status" className={shared.success}>
          {t("insider.decisionSaved")}
        </p>
      ) : null}
      {error !== undefined ? <Refusal error={error} /> : null}
    </div>
  );
}
