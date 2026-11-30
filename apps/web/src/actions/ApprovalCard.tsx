import { useMutation, useQueryClient } from "@tanstack/react-query";
import { Link, useRouterState } from "@tanstack/react-router";
import { useId, useRef, useState } from "react";

import { activityQueryKey } from "../activity";
import { EntityLink, WorkItemLink } from "../entities";
import { useLocale, useT } from "../i18n";
import { ApiError } from "../shell/api";
import { STEP_UP_PATH } from "../shell/auth";
import { routePaths } from "../shell/paths";
import { bevelRaised, bevelWell, titlebar, windowFace } from "../styles/classes";
import { CidPlaceholder } from "../ticket/format";
import { isMasked } from "../ticket/masked";
import { ticketKey } from "../ticket/queries";
import { Button, WindowIcon } from "../ui";
import styles from "./Actions.module.css";
import { formatDateTime } from "./format";
import { Heading, type HeadingLevel } from "./Heading";
import { decisionBlock, noteRequired } from "./policy";
import {
  actionKeys,
  decideInboxItem,
  type ApprovalDecision,
  type ApprovalInboxItem,
  type Me,
} from "./queries";
import { RiskBadge } from "./RiskBadge";

const NOTE_MAX = 2000;

export interface ApprovalCardProps {
  item: ApprovalInboxItem;
  me: Me | undefined;
  headingLevel: HeadingLevel;
  /** Announces the outcome ("You approved …") in the page's status region. */
  onDecided: (message: string) => void;
  /**
   * Where the work item's id leads: `peek` opens it in the side peek over the page (the
   * Approvals inbox, RD-022), `page` goes to its page (default; the ticket page's own
   * decision panel, which already shows that work item).
   */
  link?: "peek" | "page";
}

function decisionErrorKey(error: unknown): string {
  if (error instanceof ApiError && error.kind === "http") {
    if (error.code === "step_up_required" || error.code === "mfa_required") {
      return "actions.decision.error.stepUp";
    }
    if (error.status === 409) return "actions.decision.error.conflict";
    if (error.status === 403 || error.status === 404) return "actions.decision.error.forbidden";
  }
  return "actions.decision.error.decide";
}

function isStepUp(error: unknown): boolean {
  return (
    error instanceof ApiError &&
    (error.code === "step_up_required" || error.code === "mfa_required")
  );
}

/** What the decision is about, in words: "ACC-REQ-48258" or "Purge mail … on SEC-INC-…". */
export function subjectName(item: ApprovalInboxItem): string {
  if (item.suppression !== null && item.suppression !== undefined) {
    return `${item.suppression.suppressionId} (${item.ticketId})`;
  }
  return item.action === null || item.action === undefined
    ? item.ticketId
    : `${item.action.title} (${item.ticketId})`;
}

/**
 * One request waiting for the caller's decision (an `ApprovalInboxItem`): what is
 * requested, by and for whom, the risk, every approval step with earlier decisions,
 * segregation-of-duties conflicts and the four-eyes rule, then Approve and Reject inline.
 * Used by the Approvals page and, for the work item on screen, by the ticket page.
 * Masked or withheld parts come from the item's maskedFields (AN-083).
 */
export function ApprovalCard({
  item,
  me,
  headingLevel,
  onDecided,
  link = "page",
}: ApprovalCardProps) {
  const t = useT();
  const locale = useLocale();
  const baseId = useId();
  const titleId = `${baseId}-title`;
  return (
    <article className={`${windowFace} ${bevelRaised} ${styles.card}`} aria-labelledby={titleId}>
      <div className={`${titlebar} ${styles.cardBar}`}>
        <WindowIcon kind="decide" className={styles.windowIcon} />
        <span className={styles.cardKind}>{t(`ticket.type.${item.ticketType}`)}</span>
        <span className={styles.cardNote}>
          {t("actions.inbox.stepOf", { step: item.step, total: item.stepsTotal })}
        </span>
      </div>
      <div className={`${bevelWell} ${styles.cardBody}`}>
        {item.riskClass === null || item.riskClass === undefined ? null : (
          <div className={styles.cardHead}>
            <RiskBadge riskClass={item.riskClass} />
          </div>
        )}
        <Heading level={headingLevel} id={titleId} className={styles.cardTitle}>
          {link === "peek" ? (
            <WorkItemLink ticketId={item.ticketId} className={styles.idLink} />
          ) : (
            <Link
              to={routePaths.ticket}
              params={{ ticketId: item.ticketId }}
              className={styles.idLink}
            >
              {item.ticketId}
            </Link>
          )}{" "}
          <span>
            {isMasked(item, "title") ? (
              <CidPlaceholder />
            ) : (
              (item.title ?? t("actions.inbox.hidden"))
            )}
          </span>
        </Heading>

        <dl className={styles.details}>
          <dt>{t("actions.inbox.requestedBy")}</dt>
          <dd>{item.requesterName ?? item.requestedBy}</dd>
          {isMasked(item, "requestedForId") ? (
            <>
              <dt>{t("actions.inbox.requestedFor")}</dt>
              <dd>
                <CidPlaceholder />
              </dd>
            </>
          ) : item.requestedForId === null || item.requestedForId === undefined ? null : (
            <>
              <dt>{t("actions.inbox.requestedFor")}</dt>
              <dd>{item.requestedForName ?? item.requestedForId}</dd>
            </>
          )}
          <dt>{t("actions.inbox.requestedAt")}</dt>
          <dd>
            <time dateTime={item.requestedAt}>{formatDateTime(item.requestedAt, locale)}</time>
          </dd>
          <Summary item={item} />
          <dt>{t("actions.inbox.rule")}</dt>
          <dd>{t(`actions.inbox.rule.${item.rule}`)}</dd>
        </dl>

        <SodConflicts item={item} />
        <Steps item={item} />
        <DecisionForm item={item} me={me} onDecided={onDecided} />
      </div>
    </article>
  );
}

function Summary({ item }: { item: ApprovalInboxItem }) {
  const t = useT();
  const locale = useLocale();
  if (isMasked(item, "entitlement") || isMasked(item, "firewallRule")) {
    return (
      <>
        <dt>{t("actions.inbox.what")}</dt>
        <dd>
          <CidPlaceholder />
        </dd>
      </>
    );
  }
  if (item.entitlement !== null && item.entitlement !== undefined) {
    return (
      <>
        <dt>{t("actions.inbox.what")}</dt>
        <dd>
          {t(`actions.inbox.entitlement.${item.entitlement.kind}`, {
            name: item.entitlement.name,
          })}
        </dd>
      </>
    );
  }
  const rule = item.firewallRule;
  if (rule !== null && rule !== undefined) {
    return (
      <>
        <dt>{t("actions.inbox.source")}</dt>
        <dd>
          <EntityLink entityId={rule.sourceId}>{rule.sourceName ?? rule.sourceId}</EntityLink>
        </dd>
        <dt>{t("actions.inbox.destination")}</dt>
        <dd>
          <EntityLink entityId={rule.destinationId}>
            {rule.destinationName ?? rule.destinationId}
          </EntityLink>
        </dd>
        <dt>{t("actions.inbox.service")}</dt>
        <dd>
          {t(`actions.inbox.service.${rule.service}`)} · {rule.environment}
        </dd>
        <dt>{t("actions.inbox.validity")}</dt>
        <dd>
          {rule.temporaryUntil === null || rule.temporaryUntil === undefined
            ? t("actions.inbox.firewallRulePermanent")
            : t("actions.inbox.firewallRuleUntil", {
                date: formatDateTime(rule.temporaryUntil, locale),
              })}
        </dd>
      </>
    );
  }
  if (item.action !== null && item.action !== undefined) {
    return (
      <>
        <dt>{t("actions.inbox.actionLabel")}</dt>
        <dd>
          {t("actions.inbox.action", {
            title: item.action.title,
            count: item.action.targetCount,
          })}
        </dd>
      </>
    );
  }
  const suppression = item.suppression;
  if (suppression !== null && suppression !== undefined) {
    return (
      <>
        <dt>{t("actions.inbox.suppression.what")}</dt>
        <dd>
          <Link
            to="/suppressions/$suppressionId"
            params={{ suppressionId: suppression.suppressionId }}
          >
            {suppression.suppressionId}
          </Link>{" "}
          {t(
            suppression.renewal === true
              ? "actions.inbox.suppression.renewal"
              : "actions.inbox.suppression.request",
            { revision: suppression.revision },
          )}
        </dd>
        <dt>{t("actions.inbox.suppression.scope")}</dt>
        <dd>
          {t("actions.inbox.suppression.scopeText", {
            source: suppression.sourceId,
            width: t(`actions.inbox.suppression.width.${suppression.width}`),
            entities: suppression.entityCount,
            days: suppression.days,
            outcome: t(`actions.inbox.suppression.outcome.${suppression.outcome}`),
          })}
        </dd>
        <dt>{t("actions.inbox.suppression.preview")}</dt>
        <dd>{t("actions.inbox.suppression.matched", { count: suppression.previewMatched })}</dd>
      </>
    );
  }
  if (item.access !== null && item.access !== undefined) {
    return (
      <>
        <dt>{t("actions.inbox.accessRole")}</dt>
        <dd>{item.access.role}</dd>
        <dt>{t("actions.inbox.accessTarget")}</dt>
        <dd>
          <EntityLink entityId={item.access.targetEntityId} />
        </dd>
      </>
    );
  }
  return null;
}

function SodConflicts({ item }: { item: ApprovalInboxItem }) {
  const t = useT();
  const locale = useLocale();
  const conflicts = item.sodConflicts ?? [];
  if (isMasked(item, "sodConflicts")) {
    return (
      <section className={styles.warningBox} aria-label={t("actions.inbox.sod.title")}>
        <p className={styles.warningTitle}>{t("actions.inbox.sod.title")}</p>
        <CidPlaceholder block />
      </section>
    );
  }
  if (conflicts.length === 0) return null;
  return (
    <section className={styles.warningBox} aria-label={t("actions.inbox.sod.title")}>
      <p className={styles.warningTitle}>{t("actions.inbox.sod.title")}</p>
      <ul>
        {conflicts.map((conflict) => (
          <li key={`${conflict.entitlementId}:${conflict.conflictsWith ?? ""}`}>
            {conflict.conflictsWith === null || conflict.conflictsWith === undefined
              ? t("actions.inbox.sod.undisclosed", { entitlement: conflict.entitlementId })
              : conflict.heldSince === null || conflict.heldSince === undefined
                ? t("actions.inbox.sod.with", {
                    entitlement: conflict.entitlementId,
                    other: conflict.conflictsWith,
                  })
                : t("actions.inbox.sod.withHeld", {
                    entitlement: conflict.entitlementId,
                    other: conflict.conflictsWith,
                    date: formatDateTime(conflict.heldSince, locale),
                  })}
          </li>
        ))}
      </ul>
      <p>{t("actions.inbox.sod.hint")}</p>
    </section>
  );
}

/**
 * When each step was decided, unless the item's `maskedFields` names `steps.decidedAt`: on
 * a request ticket whose dates are masked for the reader the API withholds the decision
 * times (AN-105), and the step shows who decided and the CID placeholder for when.
 */
function Steps({ item }: { item: ApprovalInboxItem }) {
  const t = useT();
  const locale = useLocale();
  const timesWithheld = isMasked(item, "steps.decidedAt");
  return (
    <ol className={styles.steps} aria-label={t("actions.inbox.steps")}>
      {item.steps.map((step) => {
        const mine = step.step === item.step;
        const name = step.approverName ?? step.approverId ?? "";
        const date =
          step.decidedAt === null || step.decidedAt === undefined
            ? ""
            : formatDateTime(step.decidedAt, locale);
        const decided = step.status === "approved" || step.status === "rejected";
        if (timesWithheld && decided) {
          return (
            <li key={step.step} className={styles.step} data-status={step.status}>
              <span className={styles.stepName}>
                {t("actions.inbox.stepOf", { step: step.step, total: item.stepsTotal })}:{" "}
                {t(`actions.inbox.stepLabel.${step.label}`)}
              </span>{" "}
              <span className={styles.stepStatus}>
                {t(`actions.inbox.stepStatusWithheld.${step.status}`, { name })} <CidPlaceholder />
              </span>
            </li>
          );
        }
        return (
          <li
            key={step.step}
            className={styles.step}
            data-status={step.status}
            {...(mine ? { "aria-current": "step" as const } : {})}
          >
            <span className={styles.stepName}>
              {t("actions.inbox.stepOf", { step: step.step, total: item.stepsTotal })}:{" "}
              {t(`actions.inbox.stepLabel.${step.label}`)}
            </span>{" "}
            <span className={styles.stepStatus}>
              {mine && step.status === "pending"
                ? t("actions.inbox.yourStep")
                : t(`actions.inbox.stepStatus.${step.status}`, { name, date })}
            </span>
          </li>
        );
      })}
    </ol>
  );
}

function DecisionForm({
  item,
  me,
  onDecided,
}: {
  item: ApprovalInboxItem;
  me: Me | undefined;
  onDecided: (message: string) => void;
}) {
  const t = useT();
  const queryClient = useQueryClient();
  const baseId = useId();
  const noteRef = useRef<HTMLTextAreaElement>(null);
  const [note, setNote] = useState("");
  const [missing, setMissing] = useState<ApprovalDecision | null>(null);
  const block = decisionBlock(item, me);
  const subject = subjectName(item);
  const stepUpReturnTo = useRouterState({ select: (state) => state.location.href });

  const decide = useMutation({
    mutationFn: (decision: ApprovalDecision) => decideInboxItem(item, decision, note.trim()),
    onSuccess: (_saved, decision) => {
      onDecided(t(`actions.decision.done.${decision}`, { subject }));
    },
    onSettled: () =>
      Promise.all([
        queryClient.invalidateQueries({ queryKey: actionKeys.approvalsAll }),
        queryClient.invalidateQueries({ queryKey: ticketKey(item.ticketId) }),
        queryClient.invalidateQueries({ queryKey: actionKeys.runs(item.ticketId) }),
        queryClient.invalidateQueries({ queryKey: activityQueryKey(item.ticketId) }),
      ]),
  });

  if (block !== null) {
    return (
      <p className={styles.notice}>
        {t(block === "unknown_user" ? "actions.decision.unknownUser" : "actions.decision.own")}
      </p>
    );
  }

  const highRisk = noteRequired(item, "approve");
  function submit(decision: ApprovalDecision) {
    if (decide.isPending) return;
    if (noteRequired(item, decision) && note.trim() === "") {
      setMissing(decision);
      noteRef.current?.focus();
      return;
    }
    setMissing(null);
    decide.mutate(decision);
  }

  const noteId = `${baseId}-note`;
  const errorId = `${baseId}-note-error`;
  const auditId = `${baseId}-audit`;
  const showMissing = missing !== null && note.trim() === "";
  return (
    <div className={styles.decision}>
      <div className={styles.field}>
        <label htmlFor={noteId} className={styles.label}>
          {t(highRisk ? "actions.decision.note.required" : "actions.decision.note.rejectOnly")}
        </label>
        <textarea
          id={noteId}
          ref={noteRef}
          className={styles.input}
          rows={2}
          maxLength={NOTE_MAX}
          value={note}
          aria-invalid={showMissing}
          aria-describedby={showMissing ? `${errorId} ${auditId}` : auditId}
          onChange={(event) => setNote(event.target.value)}
        />
        {showMissing ? (
          <p id={errorId} className={styles.error}>
            {t(`actions.decision.noteMissing.${missing}`)}
          </p>
        ) : null}
        <p id={auditId} className={styles.hint}>
          {t("actions.decision.audit")}
        </p>
      </div>
      {decide.isError ? (
        <p className={styles.error} role="alert">
          {t(decisionErrorKey(decide.error))}{" "}
          {isStepUp(decide.error) ? (
            <a href={`${STEP_UP_PATH}?returnTo=${encodeURIComponent(stepUpReturnTo)}`}>
              {t("actions.decision.stepUp")}
            </a>
          ) : null}
        </p>
      ) : null}
      <div className={styles.buttons}>
        <Button
          variant="primary"
          className={styles.decisionButton}
          aria-label={t("actions.decision.approveLabel", { subject })}
          disabled={decide.isPending}
          onClick={() => submit("approve")}
        >
          {decide.isPending && decide.variables === "approve"
            ? t("actions.decision.sending")
            : t("actions.decision.approve")}
        </Button>
        <Button
          className={`${styles.decisionButton} ${styles.rejectButton}`}
          aria-label={t("actions.decision.rejectLabel", { subject })}
          disabled={decide.isPending}
          onClick={() => submit("reject")}
        >
          {decide.isPending && decide.variables === "reject"
            ? t("actions.decision.sending")
            : t("actions.decision.reject")}
        </Button>
      </div>
    </div>
  );
}
