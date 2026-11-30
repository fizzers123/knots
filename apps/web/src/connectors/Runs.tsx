import { useQuery } from "@tanstack/react-query";
import { useId, type ReactNode } from "react";

import { DateTime } from "../findings/shared";
import { useLocale, useT } from "../i18n";
import {
  scenarioRunsQueryOptions,
  shadowRunsQueryOptions,
  testRunsQueryOptions,
  type ConnectorCheck,
  type ConnectorScenarioRun,
  type ConnectorShadowRun,
  type ConnectorTestRun,
} from "./api";
import { Chips, ErrorNotice, Loading, styles } from "./parts";

const RUN_CLASS: Readonly<Record<ConnectorTestRun["status"], string | undefined>> = {
  running: styles.badgeInfo,
  passed: styles.badgeSuccess,
  failed: styles.badgeDanger,
  error: styles.badgeDanger,
};

export function RunStatus({ status }: { status: ConnectorTestRun["status"] }) {
  const t = useT();
  return (
    <span className={`${styles.badge} ${RUN_CLASS[status] ?? ""}`}>
      {t(`connectors.run.${status}`)}
    </span>
  );
}

export function ChecksList({ checks }: { checks: readonly ConnectorCheck[] }) {
  const t = useT();
  if (checks.length === 0) return <p className={styles.muted}>{t("connectors.checks.none")}</p>;
  return (
    <ol className={styles.checklist}>
      {checks.map((check) => {
        const outcome = check.passed ? "passed" : "failed";
        return (
          <li
            key={check.kind}
            className={styles.check}
            data-outcome={outcome}
            data-kind={check.kind}
          >
            <span className={styles.checkMark} aria-hidden="true">
              {t(`connectors.gate.mark.${outcome}`)}
            </span>
            <div className={styles.checkBody}>
              <p className={styles.checkTitle}>
                {t(`connectors.checks.kind.${check.kind}`)}{" "}
                <span className={styles.checkOutcome}>
                  {t(`connectors.gate.outcome.${outcome}`)}
                </span>
              </p>
              <p className={styles.muted}>
                {t("connectors.checks.checkedAt")} <DateTime iso={check.checkedAt} />
              </p>
              {(check.failures ?? []).length > 0 ? (
                <ul className={styles.list}>
                  {(check.failures ?? []).map((failure, index) => (
                    <li key={index} className={styles.failureText}>
                      <code className={styles.mono}>{failure.path ?? failure.testId ?? ""}</code>{" "}
                      {t("connectors.checks.failure", {
                        reason: failure.reason,
                        guardrail: failure.guardrail ?? "",
                      })}
                    </li>
                  ))}
                </ul>
              ) : null}
              {(check.failureCount ?? 0) > (check.failures ?? []).length ? (
                <p className={styles.muted}>
                  {t("connectors.checks.more", {
                    count: (check.failureCount ?? 0) - (check.failures ?? []).length,
                  })}
                </p>
              ) : null}
            </div>
          </li>
        );
      })}
    </ol>
  );
}

export function TestRunsTable({ runs }: { runs: readonly ConnectorTestRun[] }) {
  const t = useT();
  const locale = useLocale();
  if (runs.length === 0) return <p className={styles.muted}>{t("connectors.tests.none")}</p>;
  return (
    <div className={styles.tableWrap}>
      <table className={styles.table}>
        <caption className={styles.caption}>{t("connectors.tests.caption")}</caption>
        <thead>
          <tr>
            <th scope="col">{t("connectors.tests.started")}</th>
            <th scope="col">{t("connectors.tests.environment")}</th>
            <th scope="col">{t("connectors.tests.status")}</th>
            <th scope="col">{t("connectors.tests.counts")}</th>
            <th scope="col">{t("connectors.tests.coverage")}</th>
            <th scope="col">{t("connectors.tests.failed")}</th>
          </tr>
        </thead>
        <tbody>
          {runs.map((run) => (
            <tr key={run.id}>
              <th scope="row">
                <DateTime iso={run.startedAt} />
              </th>
              <td>
                {t(`connectors.tests.env.${run.environment}`)}
                {run.processInstance != null ? (
                  <span className={styles.muted}>
                    {" "}
                    <code className={styles.mono}>{run.processInstance}</code>
                  </span>
                ) : null}
              </td>
              <td>
                <RunStatus status={run.status} />
              </td>
              <td>
                {t("connectors.tests.countsValue", {
                  passed: run.testsPassed ?? 0,
                  total: run.testsTotal ?? 0,
                  guardrails: run.guardrailFailures ?? 0,
                })}
              </td>
              <td>
                {run.scriptCoveragePercent == null
                  ? t("connectors.tests.noScripts")
                  : t("connectors.tests.coverageValue", {
                      percent: new Intl.NumberFormat(locale, { maximumFractionDigits: 1 }).format(
                        run.scriptCoveragePercent,
                      ),
                    })}
              </td>
              <td>
                <Chips values={run.failedTestIds ?? []} label={t("connectors.tests.failed")} />
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

export function ScenarioRunsTable({ runs }: { runs: readonly ConnectorScenarioRun[] }) {
  const t = useT();
  if (runs.length === 0) return <p className={styles.muted}>{t("connectors.scenarios.none")}</p>;
  return (
    <div className={styles.tableWrap}>
      <table className={styles.table}>
        <caption className={styles.caption}>{t("connectors.scenarios.caption")}</caption>
        <thead>
          <tr>
            <th scope="col">{t("connectors.scenarios.check")}</th>
            <th scope="col">{t("connectors.scenarios.covers")}</th>
            <th scope="col">{t("connectors.tests.status")}</th>
            <th scope="col">{t("connectors.scenarios.failures")}</th>
            <th scope="col">{t("connectors.tests.started")}</th>
          </tr>
        </thead>
        <tbody>
          {runs.map((run) => (
            <tr key={run.id} data-scenario={run.scenarioId ?? run.check}>
              <th scope="row">
                {t(`connectors.scenarios.kind.${run.check}`)}
                {run.scenarioId != null ? (
                  <>
                    {" "}
                    <code className={styles.mono}>{run.scenarioId}</code>
                  </>
                ) : null}
              </th>
              <td className={styles.mono}>
                {[...(run.requestNames ?? []), ...(run.actionIds ?? [])].join(", ") ||
                  t("connectors.none")}
              </td>
              <td>
                <RunStatus status={run.status} />
              </td>
              <td>
                {(run.failures ?? []).length === 0 ? (
                  t("connectors.none")
                ) : (
                  <ul className={styles.list}>
                    {(run.failures ?? []).map((failure, index) => (
                      <li key={index} className={styles.failureText}>
                        {t("connectors.scenarios.failure", {
                          expectation: failure.expectationId,
                          reason: t(`connectors.scenarios.reason.${failure.reason}`),
                        })}
                        {(failure.fields ?? []).length > 0 ? (
                          <span className={styles.muted}>
                            {" "}
                            {t("connectors.scenarios.fields", {
                              fields: (failure.fields ?? []).join(", "),
                            })}
                          </span>
                        ) : null}
                      </li>
                    ))}
                  </ul>
                )}
              </td>
              <td>
                <DateTime iso={run.startedAt} />
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

export function ShadowRunsTable({ runs }: { runs: readonly ConnectorShadowRun[] }) {
  const t = useT();
  if (runs.length === 0) return <p className={styles.muted}>{t("connectors.shadow.none")}</p>;
  return (
    <div className={styles.tableWrap}>
      <table className={styles.table}>
        <caption className={styles.caption}>{t("connectors.shadow.caption")}</caption>
        <thead>
          <tr>
            <th scope="col">{t("connectors.tests.started")}</th>
            <th scope="col">{t("connectors.shadow.kind")}</th>
            <th scope="col">{t("connectors.shadow.against")}</th>
            <th scope="col">{t("connectors.tests.status")}</th>
            <th scope="col">{t("connectors.shadow.result")}</th>
          </tr>
        </thead>
        <tbody>
          {runs.map((run) => (
            <tr key={run.id} data-shadow={run.kind}>
              <th scope="row">
                <DateTime iso={run.startedAt} />
              </th>
              <td>{t(`connectors.shadow.kindName.${run.kind}`)}</td>
              <td>{t("connectors.version.short", { version: run.prodVersion })}</td>
              <td>{t(`connectors.shadow.status.${run.status}`)}</td>
              <td>
                {run.read != null ? (
                  <>
                    {t("connectors.shadow.readValue", {
                      polls: run.read.polls ?? 0,
                      same: run.read.same ?? 0,
                      changed: run.read.changed ?? 0,
                      new: run.read.new ?? 0,
                      missing: run.read.missing ?? 0,
                      errors: run.read.errors ?? 0,
                    })}
                    {(run.read.changedFields ?? []).length > 0 ? (
                      <span className={styles.muted}>
                        {" "}
                        {t("connectors.shadow.changedFields", {
                          fields: (run.read.changedFields ?? []).join(", "),
                        })}
                      </span>
                    ) : null}
                  </>
                ) : null}
                {run.plan != null ? (
                  <>
                    {t("connectors.shadow.planValue", {
                      runs: run.plan.runs ?? 0,
                      same: run.plan.same ?? 0,
                      errors: run.plan.renderErrors ?? 0,
                    })}
                    {(run.plan.differing ?? []).map((difference) => (
                      <span
                        key={`${difference.requestName}:${difference.part}`}
                        className={styles.muted}
                      >
                        {" "}
                        {t("connectors.shadow.planDiffers", {
                          request: difference.requestName,
                          part: t(`connectors.shadow.part.${difference.part}`),
                          count: difference.count,
                        })}
                      </span>
                    ))}
                  </>
                ) : null}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

/**
 * Test, scenario and shadow runs of a version; the start buttons are passed in.
 *
 * The evidence of a version's tests (ADR 0018 section 5): the validation checks with
 * their schema paths and test ids, the test runs (guardrail suite, replay, script tests
 * with coverage), the generated checks and the author's scenarios in a TEST tenant, and
 * the read and plan shadow. Counts, ids, request and field names only, never a value.
 */
export function TestsPanel({
  connectorId,
  version,
  checks,
  controls,
}: {
  connectorId: string;
  version: number;
  checks: readonly ConnectorCheck[];
  controls?: ReactNode;
}) {
  const t = useT();
  const headingId = useId();
  const tests = useQuery(testRunsQueryOptions(connectorId, version));
  const scenarios = useQuery(scenarioRunsQueryOptions(connectorId, version));
  const shadow = useQuery(shadowRunsQueryOptions(connectorId, version));
  return (
    <section className={styles.panel} aria-labelledby={headingId} id="tests">
      <h2 id={headingId} className={styles.h2}>
        {t("connectors.tests.title")}
      </h2>
      {controls}
      <h3 className={styles.h3}>{t("connectors.checks.title")}</h3>
      <ChecksList checks={checks} />
      <h3 className={styles.h3}>{t("connectors.tests.runsTitle")}</h3>
      {tests.isPending ? <Loading /> : null}
      {tests.isError ? <ErrorNotice error={tests.error} /> : null}
      {tests.data !== undefined ? <TestRunsTable runs={tests.data} /> : null}
      <h3 className={styles.h3}>{t("connectors.scenarios.title")}</h3>
      {scenarios.isPending ? <Loading /> : null}
      {scenarios.isError ? <ErrorNotice error={scenarios.error} /> : null}
      {scenarios.data !== undefined ? <ScenarioRunsTable runs={scenarios.data} /> : null}
      <h3 className={styles.h3}>{t("connectors.shadow.title")}</h3>
      <p className={styles.muted}>{t("connectors.shadow.intro")}</p>
      {shadow.isPending ? <Loading /> : null}
      {shadow.isError ? <ErrorNotice error={shadow.error} /> : null}
      {shadow.data !== undefined ? <ShadowRunsTable runs={shadow.data} /> : null}
    </section>
  );
}
