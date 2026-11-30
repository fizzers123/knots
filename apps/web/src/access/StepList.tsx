import { useT } from "../i18n";
import { visuallyHidden } from "../styles/classes";
import styles from "./Access.module.css";
import type { AccessSession, Step } from "./sessions";

const ICONS: Record<Step["state"], string> = {
  done: "✓",
  current: "•",
  blocked: "!",
  failed: "×",
  pending: "",
};

export interface StepListProps {
  steps: readonly Step[];
  ticketId: string;
  targetLabel: string;
  session?: AccessSession | undefined;
}

/** The connection steps with their state; the current one carries `aria-current`. */
export function StepList({ steps, ticketId, targetLabel, session }: StepListProps) {
  const t = useT();
  const label = (step: Step): string => {
    switch (step.key) {
      case "justification":
        return t("access.steps.justification", { ticketId });
      case "stepUp":
        return t("access.steps.stepUp");
      case "approval":
        return t("access.steps.approval");
      case "activation":
        return session === undefined
          ? t("access.steps.activationPending")
          : t("access.steps.activation", { role: session.role, provider: session.pamProvider });
      case "connected":
        return t("access.steps.connected");
    }
  };
  return (
    <ol className={styles.steps} aria-label={t("access.steps.label", { target: targetLabel })}>
      {steps.map((step) => (
        <li
          key={step.key}
          className={styles.step}
          data-state={step.state}
          aria-current={step.state === "current" || step.state === "blocked" ? "step" : undefined}
        >
          <span className={styles.stepIcon} aria-hidden="true">
            {ICONS[step.state]}
          </span>
          <span>
            {label(step)}
            <span className={visuallyHidden}>
              {" ("}
              {t(`access.stepState.${step.state}`)}
              {")"}
            </span>
          </span>
        </li>
      ))}
    </ol>
  );
}
