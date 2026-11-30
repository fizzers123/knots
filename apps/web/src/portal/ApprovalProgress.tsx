import { useT, type Translate } from "../i18n";
import { CidPlaceholder } from "../ticket/format";
import { Window } from "../ui";
import type { MyRequest } from "./api";
import { useFormatDateTime } from "./format";
import styles from "./Portal.module.css";

/**
 * One step of the approval progress of one of "My requests" (`MyRequest.approvalSteps`),
 * shown in role terms only: "Step 1 of 2 done, waiting for the service owner". The contract
 * carries no identities, and nothing here could show one: labels are catalog keys of the role.
 */
export type ApprovalStep = NonNullable<MyRequest["approvalSteps"]>[number];

/** Roles with their own wording; anything newer reads "an approver". */
const KNOWN_LABELS = new Set([
  "line_manager",
  "service_owner",
  "data_owner",
  "team_approver",
  "approver",
  "senior_analyst",
  "responder_or_approver",
  "platform_admin",
]);

function labelKey(label: string): string {
  return KNOWN_LABELS.has(label) ? label : "approver";
}

/** "the service owner": the role as it reads inside a sentence. */
export function roleInSentence(t: Translate, label: string): string {
  return t(`portal.approval.roleIn.${labelKey(label)}`);
}

/** The one-line summary, or `undefined` for items without approval steps. */
export function approvalSummary(
  t: Translate,
  steps: readonly ApprovalStep[] | null | undefined,
): string | undefined {
  if (steps == null || steps.length === 0) return undefined;
  const total = steps.length;
  const rejected = steps.find((step) => step.status === "rejected");
  if (rejected !== undefined) {
    return t("portal.approval.rejected", {
      step: rejected.step,
      total,
      role: roleInSentence(t, rejected.label),
    });
  }
  const done = steps.filter((step) => step.status === "approved").length;
  const pending = steps.find((step) => step.status === "pending");
  if (pending !== undefined) {
    return done === 0
      ? t("portal.approval.waitingFirst", { total, role: roleInSentence(t, pending.label) })
      : t("portal.approval.waiting", { done, total, role: roleInSentence(t, pending.label) });
  }
  if (done === total) return t("portal.approval.approved", { count: total });
  return t("portal.approval.closed", { done, total });
}

/**
 * The summary and one line per step (role, status, when decided), as a window. A window is
 * a region named by its title: "Approval", as the specs find it. `timesWithheld`: the item's
 * `maskedFields` names `approvalSteps.decidedAt` (AN-105), so a decided step shows the CID
 * placeholder for when.
 */
export function ApprovalProgress({
  steps,
  headingLevel,
  timesWithheld = false,
}: {
  steps: readonly ApprovalStep[] | null | undefined;
  headingLevel: 2 | 3;
  timesWithheld?: boolean;
}) {
  const t = useT();
  const formatDateTime = useFormatDateTime();
  const summary = approvalSummary(t, steps);
  if (summary === undefined || steps == null) return null;
  return (
    <Window
      id="portal.request.approval"
      title={t("portal.approval.title")}
      icon="decide"
      headingLevel={headingLevel}
    >
      <p className={styles.approvalSummary}>{summary}</p>
      <ol className={styles.approvalSteps}>
        {steps.map((step) => (
          <li key={step.step} className={styles.approvalStep} data-status={step.status}>
            <span className={styles.approvalRole}>
              {t("portal.approval.stepRole", {
                step: step.step,
                role: t(`portal.approval.role.${labelKey(step.label)}`),
              })}
            </span>{" "}
            <span className={styles.state}>{t(`portal.approval.status.${step.status}`)}</span>
            {timesWithheld && (step.status === "approved" || step.status === "rejected") ? (
              <>
                {" "}
                <CidPlaceholder />
              </>
            ) : null}
            {!timesWithheld && step.decidedAt != null && (
              <>
                {" "}
                <time dateTime={step.decidedAt} className={styles.hint}>
                  {formatDateTime(step.decidedAt, "dateTime")}
                </time>
              </>
            )}
          </li>
        ))}
      </ol>
    </Window>
  );
}
