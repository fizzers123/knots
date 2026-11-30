import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useId, useState } from "react";

import { StepUpRequiredError, stepUpHref } from "../access/api";
import { useT } from "../i18n";
import { ApiError } from "../shell/api";
import { bevelRaised } from "../styles/classes";
import { Button, buttonClassName } from "../ui";
import styles from "./Firewall.module.css";
import { firewallChangeQueryOptions, pushChange, verifyChange, type PushResult } from "./queries";

const PREVIEW_STATES: ReadonlySet<string> = new Set(["waiting_for_approval", "approved"]);
const REASONS: ReadonlySet<string> = new Set([
  "not_approved",
  "approver_cannot_implement",
  "confirmation_required",
  "invalid_state",
  "address_object_conflict",
]);

function errorText(error: unknown): string {
  if (error instanceof ApiError) {
    if (error.reason !== undefined && REASONS.has(error.reason)) {
      return `firewall.workflow.reason.${error.reason}`;
    }
    if (error.status === 403 || error.status === 404) return "firewall.workflow.error.forbidden";
    if (error.status === 503) return "firewall.workflow.error.unavailable";
  }
  return "firewall.workflow.error.failed";
}

/**
 * The request workflow of a firewall change on its FW-CHG work item (FT-010), after the
 * proposal: who approves (four-eyes: the rule owner, then an approver of the owner group;
 * the requester never, NFR-05), the push with a dry run first and a confirmation
 * (NFR-16) and a fresh MFA (NFR-03), and the verification against the firewall. The API
 * decides who may do what; this panel shows the step the change is at, and the answer.
 */
export function ChangeWorkflowPanel({ ticketId }: { ticketId: string }) {
  const t = useT();
  const titleId = useId();
  const confirmId = useId();
  const queryClient = useQueryClient();
  const change = useQuery(firewallChangeQueryOptions(ticketId));
  const [dryRun, setDryRun] = useState<PushResult | null>(null);
  const [confirmed, setConfirmed] = useState(false);
  const refresh = () => queryClient.invalidateQueries({ queryKey: ["ticket", ticketId] });

  const preview = useMutation({
    mutationFn: () => pushChange(ticketId, { dryRun: true }),
    onSuccess: (result) => setDryRun(result),
  });
  const push = useMutation({
    mutationFn: () => pushChange(ticketId, { confirm: true }),
    onSuccess: (result) => {
      setDryRun(null);
      setConfirmed(false);
      queryClient.setQueryData(firewallChangeQueryOptions(ticketId).queryKey, result.change);
      void refresh();
    },
  });
  const verify = useMutation({
    mutationFn: () => verifyChange(ticketId),
    onSuccess: (result) => {
      queryClient.setQueryData(firewallChangeQueryOptions(ticketId).queryKey, result);
      void refresh();
    },
  });

  if (change.error instanceof ApiError && [403, 404].includes(change.error.status)) return null;
  if (change.data === undefined) return null;
  const data = change.data;
  const state = data.state;
  const stepUp = push.error instanceof StepUpRequiredError ? push.error.stepUpUrl : undefined;
  const returnTo = typeof window === "undefined" ? "/" : window.location.pathname;

  return (
    <section
      className={`${styles.panel} ${bevelRaised}`}
      aria-labelledby={titleId}
      data-testid="firewall-change-workflow"
      data-state={state}
    >
      <h2 id={titleId} className={styles.panelTitle}>
        {t("firewall.workflow.title")}
      </h2>
      <p>{t(`firewall.workflow.state.${state}`)}</p>
      <p className={styles.muted}>
        {t("firewall.workflow.fourEyes", {
          owner: data.businessOwnerId ?? t("firewall.preview.none"),
          requester: data.requestedBy,
        })}
      </p>

      {PREVIEW_STATES.has(state) ? (
        <div className={styles.actions}>
          <Button onClick={() => preview.mutate()} disabled={preview.isPending}>
            {t("firewall.workflow.dryRun")}
          </Button>
        </div>
      ) : null}
      {preview.isError ? (
        <p className={styles.error} role="alert">
          {t(errorText(preview.error))}
        </p>
      ) : null}
      {dryRun === null ? null : (
        <div data-testid="firewall-dry-run">
          <p className={styles.subTitle}>{t("firewall.workflow.dryRunTitle")}</p>
          <ol className={styles.findings}>
            {dryRun.steps.map((step, index) => (
              <li key={`${step.actionId}-${index}`}>
                {t("firewall.workflow.step", { action: step.actionId, message: step.message })}
              </li>
            ))}
          </ol>
        </div>
      )}

      {state === "approved" ? (
        <>
          <label htmlFor={confirmId} className={styles.confirm}>
            <input
              id={confirmId}
              type="checkbox"
              checked={confirmed}
              disabled={dryRun === null}
              onChange={(e) => setConfirmed(e.target.checked)}
            />{" "}
            {t("firewall.workflow.confirm")}
          </label>
          <div className={styles.actions}>
            <Button
              variant="primary"
              onClick={() => push.mutate()}
              disabled={dryRun === null || !confirmed || push.isPending}
            >
              {t("firewall.workflow.push")}
            </Button>
          </div>
          {dryRun === null ? (
            <p className={styles.muted}>{t("firewall.workflow.dryRunFirst")}</p>
          ) : null}
        </>
      ) : null}
      {stepUp === undefined ? null : (
        <div role="group" aria-label={t("firewall.workflow.stepUp")}>
          <p className={styles.muted}>{t("firewall.workflow.stepUpBody")}</p>
          <a className={buttonClassName("primary")} href={stepUpHref(stepUp, returnTo)}>
            {t("firewall.workflow.stepUp")}
          </a>
        </div>
      )}
      {push.isError && stepUp === undefined ? (
        <p className={styles.error} role="alert">
          {t(errorText(push.error))}
        </p>
      ) : null}
      {data.push === null || data.push === undefined ? null : (
        <p data-push={data.push.status}>
          {t(`firewall.workflow.pushed.${data.push.status}`, { by: data.push.pushedBy })}
        </p>
      )}

      {state === "implemented" ? (
        <div className={styles.actions}>
          <Button variant="primary" onClick={() => verify.mutate()} disabled={verify.isPending}>
            {t("firewall.workflow.verify")}
          </Button>
        </div>
      ) : null}
      {verify.isError ? (
        <p className={styles.error} role="alert">
          {t(errorText(verify.error))}
        </p>
      ) : null}
      {data.verification === null || data.verification === undefined ? null : (
        <div data-verification={data.verification.status}>
          <p>
            {t(`firewall.workflow.verified.${data.verification.status}`, {
              by: data.verification.verifiedBy,
            })}
          </p>
          <ul className={styles.findings}>
            {data.verification.checks.map((check, index) => (
              <li key={`${check.name}-${index}`} data-passed={check.passed}>
                {t(
                  check.passed ? "firewall.workflow.checkPassed" : "firewall.workflow.checkFailed",
                  {
                    name: t(`firewall.workflow.check.${check.name}`),
                  },
                )}
              </li>
            ))}
          </ul>
        </div>
      )}
    </section>
  );
}
