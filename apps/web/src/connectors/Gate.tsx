import { useQuery } from "@tanstack/react-query";
import { useId, type ReactNode } from "react";

import { DateTime } from "../findings/shared";
import { useT } from "../i18n";
import { gateQueryOptions, reasonKey, type GateData, type ConnectorGateCheck } from "./api";
import { Chips, ErrorNotice, Loading, PlainText, styles } from "./parts";

function outcomeOf(check: ConnectorGateCheck): "passed" | "waived" | "failed" {
  if (check.waived === true) return "waived";
  return check.passed ? "passed" : "failed";
}

function Evidence({ check }: { check: ConnectorGateCheck }) {
  const t = useT();
  const parts: ReactNode[] = [];
  const testRuns = check.testRunIds ?? [];
  if (testRuns.length > 0) {
    parts.push(
      <p key="tests" className={styles.muted}>
        {t("connectors.gate.evidence.testRuns", { count: testRuns.length })}
      </p>,
    );
  }
  if ((check.failedTestIds ?? []).length > 0) {
    parts.push(
      <Chips
        key="failed"
        values={check.failedTestIds ?? []}
        label={t("connectors.gate.evidence.failedTests")}
      />,
    );
  }
  if ((check.requestNames ?? []).length > 0) {
    parts.push(
      <p key="requests" className={styles.muted}>
        {t("connectors.gate.evidence.unproven", {
          requests: (check.requestNames ?? []).join(", "),
        })}
      </p>,
    );
  }
  const scenarioRuns = check.scenarioRunIds ?? [];
  if (scenarioRuns.length > 0) {
    parts.push(
      <p key="scenarios" className={styles.muted}>
        {t("connectors.gate.evidence.scenarioRuns", { count: scenarioRuns.length })}
      </p>,
    );
  }
  if ((check.scenarioIdsFailed ?? []).length > 0) {
    parts.push(
      <p key="scenariosFailed" className={styles.failureText}>
        {t("connectors.gate.evidence.scenariosFailed", {
          ids: (check.scenarioIdsFailed ?? []).join(", "),
        })}
      </p>,
    );
  }
  if ((check.scenarioIdsMissing ?? []).length > 0) {
    parts.push(
      <p key="scenariosMissing" className={styles.muted}>
        {t("connectors.gate.evidence.scenariosMissing", {
          ids: (check.scenarioIdsMissing ?? []).join(", "),
        })}
      </p>,
    );
  }
  if (check.shadowPolls != null) {
    parts.push(
      <p key="shadow" className={styles.muted}>
        {t("connectors.gate.evidence.shadow", {
          polls: check.shadowPolls,
          required: check.shadowPollsRequired ?? "",
          missing: check.shadowMissing ?? 0,
        })}
      </p>,
    );
  }
  for (const dependency of check.dependencies ?? []) {
    parts.push(
      <p
        key={`${dependency.kind}:${dependency.actionId}:${dependency.playbookId ?? dependency.automationRuleId ?? ""}`}
        className={styles.failureText}
      >
        {dependency.kind === "action_in_use"
          ? t("connectors.gate.evidence.actionInUse", {
              action: dependency.actionId,
              playbook: dependency.playbookId ?? "",
            })
          : t("connectors.gate.evidence.riskRaised", {
              action: dependency.actionId,
              rule: dependency.automationRuleId ?? "",
            })}
      </p>,
    );
  }
  if (check.name === "owner_approval" && check.waived === true) {
    parts.push(
      <p key="owner" className={styles.muted}>
        {t("connectors.gate.evidence.ownerWaived")}
      </p>,
    );
  }
  if (check.name === "owner_approval" && check.approvalId != null) {
    parts.push(
      <p key="approval" className={styles.muted}>
        {t("connectors.gate.evidence.ownerApproved")}
      </p>,
    );
  }
  if (check.name === "shadow" && check.waived === true) {
    parts.push(
      <p key="shadowWaived" className={styles.muted}>
        {t("connectors.gate.evidence.shadowWaived")}
      </p>,
    );
  }
  if (check.name === "lint" && check.lint != null) {
    parts.push(
      <p key="lint" className={styles.muted}>
        {t("connectors.gate.evidence.lint", {
          blocking: check.lint.blocking,
          waived: check.lint.waived ?? 0,
          warnings: check.lint.warnings,
        })}
      </p>,
    );
  }
  if (check.name === "four_eyes" && check.passed) {
    parts.push(
      <p key="fourEyes" className={styles.muted}>
        {t("connectors.gate.evidence.fourEyes")}
      </p>,
    );
  }
  if (check.name === "justification" && check.justification != null) {
    parts.push(
      <p key="justification">
        <span className={styles.muted}>{t("connectors.gate.evidence.justification")} </span>
        <PlainText value={check.justification} />
      </p>,
    );
  }
  return <>{parts}</>;
}

function CheckLine({ check }: { check: ConnectorGateCheck }) {
  const t = useT();
  const outcome = outcomeOf(check);
  const reason = reasonKey(check.refusal);
  return (
    <li className={styles.check} data-outcome={outcome} data-check={check.name}>
      <span className={styles.checkMark} aria-hidden="true">
        {t(`connectors.gate.mark.${outcome}`)}
      </span>
      <div className={styles.checkBody}>
        <p className={styles.checkTitle}>
          {t(`connectors.gate.check.${check.name}`)}{" "}
          <span className={styles.checkOutcome}>{t(`connectors.gate.outcome.${outcome}`)}</span>
        </p>
        <Evidence check={check} />
        {check.refusal != null ? (
          <p className={styles.failureText} data-refusal={check.refusal}>
            {reason === undefined
              ? t("connectors.gate.refusalCode", { code: check.refusal })
              : t(reason)}
          </p>
        ) : null}
      </div>
    </li>
  );
}

export function GateChecklist({ gate }: { gate: GateData }) {
  const t = useT();
  return (
    <>
      <p
        className={`${styles.summaryLine} ${gate.allowed ? styles.successText : styles.warningText}`}
      >
        {t(gate.allowed ? "connectors.gate.allowed" : "connectors.gate.refused")}{" "}
        <span className={styles.muted}>
          {t("connectors.gate.evaluated")} <DateTime iso={gate.evaluatedAt} />
        </span>
      </p>
      <ol className={styles.checklist}>
        {gate.checks.map((check) => (
          <CheckLine key={check.name} check={check} />
        ))}
      </ol>
    </>
  );
}

/**
 * The gate for the caller; `override` is the gate of a refused promotion (newer).
 *
 * The promotion gate of a connector version (ADR 0018 section 8): the eleven checks in
 * order, each passed, waived or not passed, with its evidence (test and scenario runs,
 * shadow polls, dependencies, the owner approval, four-eyes and the justification). A
 * failed check says why in plain language (`connectors.reason.*`), for the caller.
 */
export function PromotionGatePanel({
  connectorId,
  version,
  override,
}: {
  connectorId: string;
  version: number;
  override?: GateData | undefined;
}) {
  const t = useT();
  const headingId = useId();
  const gate = useQuery(gateQueryOptions(connectorId, version));
  const shown = override ?? gate.data;
  return (
    <section className={styles.panel} aria-labelledby={headingId} id="promotion-gate">
      <h2 id={headingId} className={styles.h2}>
        {t("connectors.gate.title")}
      </h2>
      <p className={styles.muted}>{t("connectors.gate.intro")}</p>
      {shown === undefined && gate.isPending ? <Loading /> : null}
      {shown === undefined && gate.isError ? <ErrorNotice error={gate.error} /> : null}
      {shown !== undefined ? <GateChecklist gate={shown} /> : null}
    </section>
  );
}
