import { useId } from "react";

import { useT } from "../i18n";
import styles from "./Flows.module.css";
import css from "./Layers.module.css";
import type { WindowProblem } from "./window";

export interface WindowFieldsProps {
  from: string;
  to: string;
  onFrom: (value: string) => void;
  onTo: (value: string) => void;
  /** The rule, already translated ("At most 7 days long, within the last 7 days."). */
  rule: string;
  problem: WindowProblem | undefined;
  problemParams?: Readonly<Record<string, string | number>>;
}

/**
 * The "from" and "to" fields of a recorded window (LY-021), with the rule they must meet
 * and what is wrong, linked to both inputs.
 */
export function WindowFields(props: WindowFieldsProps) {
  const { from, to, onFrom, onTo, rule, problem, problemParams } = props;
  const t = useT();
  const id = useId();
  const ruleId = `${id}-rule`;
  const problemId = `${id}-problem`;
  const describedBy = problem === undefined ? ruleId : `${ruleId} ${problemId}`;
  return (
    <fieldset className={css.window}>
      <legend className={styles.label}>{t("flows.window.legend")}</legend>
      <p id={ruleId} className={styles.muted}>
        {rule}
      </p>
      <div className={css.windowInputs}>
        <div className={styles.field}>
          <label htmlFor={`${id}-from`} className={styles.label}>
            {t("flows.window.from")}
          </label>
          <input
            id={`${id}-from`}
            type="datetime-local"
            className={css.input}
            value={from}
            required
            aria-invalid={problem !== undefined}
            aria-describedby={describedBy}
            onChange={(event) => onFrom(event.target.value)}
          />
        </div>
        <div className={styles.field}>
          <label htmlFor={`${id}-to`} className={styles.label}>
            {t("flows.window.to")}
          </label>
          <input
            id={`${id}-to`}
            type="datetime-local"
            className={css.input}
            value={to}
            required
            aria-invalid={problem !== undefined}
            aria-describedby={describedBy}
            onChange={(event) => onTo(event.target.value)}
          />
        </div>
      </div>
      {problem === undefined ? null : (
        <p id={problemId} className={styles.warningText}>
          {t(`flows.window.problem.${problem}`, problemParams)}
        </p>
      )}
    </fieldset>
  );
}
