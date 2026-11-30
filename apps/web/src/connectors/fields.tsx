import { useId } from "react";

import { useT } from "../i18n";
import { JUSTIFICATION_MAX, justificationProblem } from "./justification";
import { css, styles } from "./parts";

/**
 * Form fields of the connector dialogs. The justification is checked as it is typed
 * (K15, BD-001) and the problem is linked to the field, so a screen reader hears it.
 */
export interface JustificationFieldProps {
  value: string;
  onChange: (value: string) => void;
  /** Show the problem only once the person typed or tried to submit. */
  touched: boolean;
}

export function JustificationField({ value, onChange, touched }: JustificationFieldProps) {
  const t = useT();
  const id = useId();
  const hintId = `${id}-hint`;
  const problemId = `${id}-problem`;
  const problem = justificationProblem(value);
  const shown = touched && problem !== undefined;
  return (
    <div className={styles.field}>
      <label htmlFor={id} className={styles.label}>
        {t("connectors.justification.label")}
      </label>
      <p id={hintId} className={styles.muted}>
        {t("connectors.justification.hint")}
      </p>
      <textarea
        id={id}
        className={styles.textarea}
        rows={3}
        maxLength={JUSTIFICATION_MAX + 200}
        required
        aria-required
        aria-invalid={shown}
        aria-describedby={shown ? `${hintId} ${problemId}` : hintId}
        value={value}
        onChange={(event) => onChange(event.target.value)}
      />
      <p className={css.counter}>
        {t("connectors.justification.count", {
          count: value.trim().length,
          max: JUSTIFICATION_MAX,
        })}
      </p>
      {shown ? (
        <p id={problemId} className={css.problem}>
          {t(`connectors.justification.problem.${problem}`)}
        </p>
      ) : null}
    </div>
  );
}

export interface CheckboxFieldProps {
  label: string;
  checked: boolean;
  onChange: (checked: boolean) => void;
}

export function CheckboxField({ label, checked, onChange }: CheckboxFieldProps) {
  const id = useId();
  return (
    <div className={styles.checkboxField}>
      <input
        id={id}
        type="checkbox"
        checked={checked}
        onChange={(event) => onChange(event.target.checked)}
      />
      <label htmlFor={id}>{label}</label>
    </div>
  );
}
