import { useId } from "react";

import { useT } from "../i18n";
import styles from "../flows/Flows.module.css";
import { justificationProblem, MAX_JUSTIFICATION, MIN_JUSTIFICATION } from "./justification";

export interface JustificationFieldProps {
  value: string;
  onChange: (value: string) => void;
  /** Default true. An optional justification is checked only when one is given. */
  required?: boolean;
}

/** Whether `value` may be sent: valid, or empty where the justification is optional. */
export function justificationAccepted(value: string, required = true): boolean {
  if (!required && value.trim() === "") return true;
  return justificationProblem(value) === undefined;
}

/**
 * The justification of a layer step (BD-001): a labelled text area that says what is wrong
 * before anything is sent. Plain text only; it is never rendered as HTML.
 */
export function JustificationField({ value, onChange, required = true }: JustificationFieldProps) {
  const t = useT();
  const id = useId();
  const hintId = `${id}-hint`;
  const problemId = `${id}-problem`;
  const problem = justificationProblem(value);
  const untypedOrEmptyOptional = value === "" || (problem === "missing" && !required);
  const shown = untypedOrEmptyOptional ? undefined : problem;
  return (
    <div className={styles.field}>
      <label htmlFor={id} className={styles.label}>
        {t(required ? "layers.justification.label" : "layers.justification.labelOptional")}
      </label>
      <p id={hintId} className={styles.muted}>
        {t("layers.justification.hint", { min: MIN_JUSTIFICATION, max: MAX_JUSTIFICATION })}
      </p>
      <textarea
        id={id}
        className={styles.textarea}
        rows={3}
        required={required}
        aria-required={required}
        aria-invalid={shown !== undefined}
        aria-describedby={shown === undefined ? hintId : `${hintId} ${problemId}`}
        value={value}
        onChange={(event) => onChange(event.target.value)}
      />
      <p className={styles.muted}>
        {t("layers.justification.count", {
          count: [...value.trim()].length,
          max: MAX_JUSTIFICATION,
        })}
      </p>
      {shown === undefined ? null : (
        <p id={problemId} className={styles.warningText}>
          {t(`layers.justification.problem.${shown}`, { min: MIN_JUSTIFICATION })}
        </p>
      )}
    </div>
  );
}
