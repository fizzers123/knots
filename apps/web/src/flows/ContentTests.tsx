import { useQuery } from "@tanstack/react-query";
import { useId, type ReactNode } from "react";

import { DateTime } from "../findings/shared";
import { useLocale, useT, type Translate } from "../i18n";
import { priorityLabel, typeLabel } from "../queues/labels";
import { visuallyHidden } from "../styles/classes";
import { messages as ticketMessages } from "../ticket/messages";
import { runsQueryOptions, type Flow, type FlowTestReport, type FlowVersion } from "./api";
import {
  promotionGateQueryOptions,
  scenarioRunsQueryOptions,
  scenariosQueryOptions,
  shadowRunsQueryOptions,
  useStartScenarioRuns,
  useStartShadowRun,
  type FlowScenario,
  type PromotionCheck,
  type PromotionGate,
  type ShadowRun,
} from "./contentApi";
import {
  countingShadowRuns,
  countScenarios,
  errorSummaryKey,
  expectationLines,
  failureOf,
  fieldList,
  gateBlockers,
  scenarioResults,
  shadowIdentical,
  shadowTotals,
  unmatchedFailures,
  type ExpectationLine,
  type ScenarioResult,
  type ScenarioState,
} from "./contentChecks";
import { offersRecordedShadow, RecordedShadowButton } from "./RecordedShadow";
import styles from "./Flows.module.css";
import { ErrorNotice, Loading, ShortSha } from "./parts";

export const SCENARIOS_ANCHOR = "scenario-results";
export const SHADOW_ANCHOR = "shadow-runs";

const STATE_CLASS: Readonly<Record<ScenarioState, string | undefined>> = {
  passed: styles.badgeSuccess,
  failed: styles.badgeDanger,
  error: styles.badgeDanger,
  running: styles.badgeInfo,
  missing: styles.badgeNeutral,
};

function StateBadge({ state }: { state: ScenarioState }) {
  const t = useT();
  return (
    <span className={`${styles.badge} ${STATE_CLASS[state] ?? ""}`}>
      {t(`flows.scenario.state.${state}`)}
    </span>
  );
}

function sectionLabel(t: Translate, kind: string): string {
  const key = `ticket.tab.${kind}`;
  return Object.hasOwn(ticketMessages.en, key) ? t(key) : kind;
}

/** The scenario's own expected values, as labels (types and priorities from the catalog). */
function expectationText(t: Translate, line: ExpectationLine): string {
  const params = { ...line.params };
  if (typeof params.type === "string" && params.type !== "")
    params.type = typeLabel(t, params.type);
  if (typeof params.priority === "string" && params.priority !== "-") {
    params.priority = priorityLabel(t, params.priority);
  }
  if (typeof params.kind === "string" && line.key === "flows.expect.section") {
    params.kind = sectionLabel(t, params.kind);
  }
  return t(line.key, params);
}

/** Display names of scenarios for the gate's IDs. */
export function useScenarioNames(flowId: string, version: number): (id: string) => string {
  const scenarios = useQuery(scenariosQueryOptions(flowId, version));
  return (id) => scenarios.data?.find((scenario) => scenario.id === id)?.name ?? id;
}

function ExpectationList({ result }: { result: ScenarioResult }) {
  const t = useT();
  const { scenario, run, state } = result;
  const finished = state === "passed" || state === "failed";
  return (
    <ul className={styles.expectations}>
      {expectationLines(scenario).map((line) => {
        const failure = failureOf(run, line.id);
        const outcome = !finished ? "pending" : failure === undefined ? "held" : "broken";
        return (
          <li key={line.id} className={styles.expectation} data-outcome={outcome}>
            <span className={styles.outcomeMark} aria-hidden="true">
              {t(`flows.expect.mark.${outcome}`)}
            </span>
            <span>
              <code className={styles.mono}>{line.id}</code> {expectationText(t, line)}{" "}
              <span className={visuallyHidden}>{t(`flows.expect.outcome.${outcome}`)}</span>
              {failure === undefined ? null : (
                <span className={styles.failureText}>
                  {failure.reason === "mismatch"
                    ? t("flows.failure.mismatch", { fields: (failure.fields ?? []).join(", ") })
                    : t(`flows.failure.${failure.reason}`)}
                </span>
              )}
            </span>
          </li>
        );
      })}
      {unmatchedFailures(scenario, run).map((failure) => (
        <li key={failure.expectationId} className={styles.expectation} data-outcome="broken">
          <span className={styles.outcomeMark} aria-hidden="true">
            {t("flows.expect.mark.broken")}
          </span>
          <span>
            <code className={styles.mono}>{failure.expectationId}</code>{" "}
            <span className={styles.failureText}>
              {failure.reason === "mismatch"
                ? t("flows.failure.mismatch", { fields: (failure.fields ?? []).join(", ") })
                : t(`flows.failure.${failure.reason}`)}
            </span>
          </span>
        </li>
      ))}
    </ul>
  );
}

/** One scenario with its expectations and the outcome of its newest run. */
export function ScenarioCard({
  result,
  headingLevel = 3,
}: {
  result: ScenarioResult;
  headingLevel?: 3 | 4;
}) {
  const t = useT();
  const headingId = useId();
  const { scenario, run, state } = result;
  const Heading = headingLevel === 4 ? "h4" : "h3";
  return (
    <li className={styles.scenario} aria-labelledby={headingId} data-state={state}>
      <div className={styles.panelHeader}>
        <Heading id={headingId} className={styles.h3}>
          {scenario.name}
        </Heading>
        <StateBadge state={state} />
      </div>
      {scenario.description === "" ? null : <p className={styles.muted}>{scenario.description}</p>}
      <p className={styles.muted}>
        {t("flows.scenario.inputs", {
          inputs: [
            ...(scenario.inputs ?? []).map((input) => `${input.product} ${input.kind}`),
            ...(scenario.decisionInputs ?? []).map((input) => input.subject),
          ].join(", "),
        })}{" "}
        <code className={styles.mono}>{scenario.path}</code>
      </p>
      <ExpectationList result={result} />
      {state === "error" && run !== undefined ? (
        <p className={styles.failureText}>
          {t(errorSummaryKey(run.errorSummary))}{" "}
          <code className={styles.mono}>{run.errorSummary ?? ""}</code>
        </p>
      ) : null}
      {state === "missing" ? <p className={styles.muted}>{t("flows.scenario.notRun")}</p> : null}
      {run !== undefined ? (
        <p className={styles.muted}>
          {state === "running" ? t("flows.scenario.started") : t("flows.scenario.ran")}{" "}
          <DateTime iso={run.endedAt ?? run.startedAt} />
          {run.startedBy == null ? null : ` ${t("flows.version.byWhom", { user: run.startedBy })}`}
        </p>
      ) : null}
    </li>
  );
}

/**
 * The scenario results of one flow version (ADR 0015), as a reviewer reads them before
 * promotion: every expectation and, for a failure, the expectation and field names. IDs,
 * counts and field names only, never values.
 */
export function ScenarioResults({
  flow,
  version,
  manage,
}: {
  flow: Flow;
  version: FlowVersion;
  manage: boolean;
}) {
  const t = useT();
  const headingId = useId();
  const scenarios = useQuery(scenariosQueryOptions(flow.id, version.version));
  const runs = useQuery(scenarioRunsQueryOptions(flow.id, version.version, version.commitSha));
  const start = useStartScenarioRuns();
  const results =
    scenarios.data === undefined
      ? []
      : scenarioResults(scenarios.data, runs.data?.items ?? [], version.commitSha);
  const counts = countScenarios(results);
  const runnable = manage && version.status !== "retired" && (scenarios.data?.length ?? 0) > 0;
  return (
    <section id={SCENARIOS_ANCHOR} className={styles.panel} aria-labelledby={headingId}>
      <div className={styles.panelHeader}>
        <h2 id={headingId} className={styles.h2}>
          {t("flows.scenarios.title")}
        </h2>
        {runnable ? (
          <button
            type="button"
            className={styles.button}
            disabled={start.isPending || counts.running > 0}
            onClick={() =>
              start.mutate({
                flowId: flow.id,
                version: version.version,
                commitSha: version.commitSha,
              })
            }
          >
            {start.isPending || counts.running > 0
              ? t("flows.scenarios.running")
              : t("flows.scenarios.run")}
          </button>
        ) : null}
      </div>
      <p className={styles.muted}>
        {t("flows.scenarios.intro")} <ShortSha sha={version.commitSha} />
      </p>
      {start.isError ? <ErrorNotice error={start.error} /> : null}
      {scenarios.isPending ? <Loading /> : null}
      {scenarios.isError ? <ErrorNotice error={scenarios.error} /> : null}
      {runs.isError ? <ErrorNotice error={runs.error} /> : null}
      {scenarios.data?.length === 0 ? (
        <p className={styles.notice}>{t("flows.scenarios.none")}</p>
      ) : null}
      {results.length > 0 ? (
        <>
          <p role="status" className={styles.summaryLine}>
            {t("flows.scenarios.summary", { ...counts })}
          </p>
          <ul className={styles.scenarios}>
            {results.map((result) => (
              <ScenarioCard key={result.scenario.id} result={result} />
            ))}
          </ul>
        </>
      ) : null}
      <p className={styles.muted}>{t("flows.scenarios.privacy")}</p>
    </section>
  );
}

function ShadowDiff({ runs }: { runs: readonly ShadowRun[] }) {
  const t = useT();
  const totals = shadowTotals(runs);
  return (
    <dl className={styles.metrics}>
      <div>
        <dt>{t("flows.shadow.batches")}</dt>
        <dd>{totals.batches}</dd>
      </div>
      <div>
        <dt>{t("flows.shadow.same")}</dt>
        <dd>{totals.same}</dd>
      </div>
      <div>
        <dt>{t("flows.shadow.changed")}</dt>
        <dd className={totals.changed > 0 ? styles.warningText : undefined}>{totals.changed}</dd>
      </div>
      <div>
        <dt>{t("flows.shadow.new")}</dt>
        <dd className={totals.new > 0 ? styles.warningText : undefined}>{totals.new}</dd>
      </div>
      <div>
        <dt>{t("flows.shadow.missing")}</dt>
        <dd className={totals.missing > 0 ? styles.warningText : undefined}>{totals.missing}</dd>
      </div>
    </dl>
  );
}

const SHADOW_STATUS_CLASS: Readonly<Record<ShadowRun["status"], string | undefined>> = {
  running: styles.badgeInfo,
  completed: styles.badgeSuccess,
  failed: styles.badgeDanger,
};

/** A recorded run (LAYERS L8) names its window; a live run shows nothing here. */
function RecordedWindow({ run }: { run: ShadowRun }) {
  const t = useT();
  if (run.recorded !== true || run.windowFrom == null || run.windowTo == null) return null;
  return (
    <span className={styles.muted}>
      {" "}
      · {t("flows.recorded.marker")} <DateTime iso={run.windowFrom} /> –{" "}
      <DateTime iso={run.windowTo} />
    </span>
  );
}

/**
 * The shadow diff against PROD (ADR 0015): same, changed with the field names and counts,
 * new, missing. IDs, counts and field names only, never values.
 */
export function ShadowRuns({
  flow,
  version,
  manage,
}: {
  flow: Flow;
  version: FlowVersion;
  manage: boolean;
}) {
  const t = useT();
  const headingId = useId();
  const runs = useQuery(shadowRunsQueryOptions(flow.id, version.version));
  const start = useStartShadowRun();
  const items = runs.data?.items ?? [];
  const counting = countingShadowRuns(items, flow.prodVersion);
  const totals = shadowTotals(counting);
  const running = items.some((run) => run.status === "running");
  const startable =
    manage && version.status === "in_test" && flow.prodVersion != null && flow.enabled;
  return (
    <section id={SHADOW_ANCHOR} className={styles.panel} aria-labelledby={headingId}>
      <div className={styles.panelHeader}>
        <h2 id={headingId} className={styles.h2}>
          {t("flows.shadow.title")}
        </h2>
        {startable ? (
          <button
            type="button"
            className={styles.button}
            disabled={start.isPending || running}
            onClick={() =>
              start.mutate({
                flowId: flow.id,
                version: version.version,
                commitSha: version.commitSha,
              })
            }
          >
            {start.isPending || running ? t("flows.shadow.running") : t("flows.shadow.start")}
          </button>
        ) : null}
        {startable && offersRecordedShadow(flow) ? (
          <RecordedShadowButton
            flow={flow}
            version={version}
            disabled={start.isPending || running}
          />
        ) : null}
      </div>
      <p className={styles.muted}>{t("flows.shadow.intro")}</p>
      {start.isError ? <ErrorNotice error={start.error} /> : null}
      {flow.prodVersion == null ? (
        <p className={styles.notice}>{t("flows.shadow.noProd")}</p>
      ) : null}
      {runs.isPending ? <Loading /> : null}
      {runs.isError ? <ErrorNotice error={runs.error} /> : null}
      {runs.isSuccess && items.length === 0 && flow.prodVersion != null ? (
        <p className={styles.muted}>{t("flows.shadow.none")}</p>
      ) : null}
      {counting.length > 0 ? (
        <>
          <p className={styles.summaryLine}>
            {t("flows.shadow.summary", {
              count: counting.length,
              prod: flow.prodVersion ?? 0,
              candidate: version.version,
            })}
          </p>
          <ShadowDiff runs={counting} />
          <p className={shadowIdentical(totals) ? styles.successText : styles.warningText}>
            {shadowIdentical(totals)
              ? t("flows.shadow.identical")
              : totals.fields.length > 0
                ? t("flows.shadow.changedFields", { fields: fieldList(totals.fields) })
                : t("flows.shadow.recordsDiffer")}
          </p>
        </>
      ) : null}
      {items.length > 0 ? (
        <div className={styles.tableWrap}>
          <table className={styles.table}>
            <caption className={styles.caption}>{t("flows.shadow.caption")}</caption>
            <thead>
              <tr>
                <th scope="col">{t("flows.shadow.started")}</th>
                <th scope="col">{t("flows.shadow.compared")}</th>
                <th scope="col">{t("flows.shadow.status")}</th>
                <th scope="col">{t("flows.shadow.batches")}</th>
                <th scope="col">{t("flows.shadow.records")}</th>
                <th scope="col">{t("flows.shadow.fields")}</th>
              </tr>
            </thead>
            <tbody>
              {items.map((run) => (
                <tr key={run.id}>
                  <td>
                    <DateTime iso={run.startedAt} />
                    {run.startedBy == null ? null : (
                      <span className={styles.muted}>
                        {" "}
                        {t("flows.version.byWhom", { user: run.startedBy })}
                      </span>
                    )}
                    <RecordedWindow run={run} />
                  </td>
                  <td>
                    {t("flows.shadow.vs", {
                      candidate: run.candidateVersion,
                      prod: run.prodVersion,
                    })}
                    {run.prodVersion !== flow.prodVersion ? (
                      <span className={styles.muted}> {t("flows.shadow.stale")}</span>
                    ) : null}
                  </td>
                  <td>
                    <span className={`${styles.badge} ${SHADOW_STATUS_CLASS[run.status] ?? ""}`}>
                      {t(`flows.shadow.status.${run.status}`)}
                    </span>
                    {run.errorSummary == null ? null : (
                      <code className={styles.mono}> {run.errorSummary}</code>
                    )}
                  </td>
                  <td>
                    {t("flows.shadow.batchesOf", {
                      batches: run.batches,
                      planned: run.batchesPlanned,
                    })}
                  </td>
                  <td>
                    {t("flows.shadow.recordCounts", {
                      same: run.same ?? 0,
                      changed: run.changed ?? 0,
                      new: run.new ?? 0,
                      missing: run.missing ?? 0,
                    })}
                  </td>
                  <td className={styles.mono}>
                    {(run.changedFields ?? []).length === 0
                      ? t("flows.none")
                      : fieldList(run.changedFields ?? [])}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ) : null}
      <p className={styles.muted}>{t("flows.shadow.privacy")}</p>
    </section>
  );
}

function CheckLine({
  check,
  title,
  running = false,
  children,
}: {
  check: PromotionCheck;
  title: string;
  running?: boolean;
  children: ReactNode;
}) {
  const t = useT();
  const outcome = running
    ? "running"
    : check.waived === true
      ? "waived"
      : check.passed
        ? "passed"
        : "failed";
  return (
    <li className={styles.check} data-outcome={outcome}>
      <span className={styles.checkMark} aria-hidden="true">
        {t(`flows.gate.mark.${outcome}`)}
      </span>
      <div className={styles.checkBody}>
        <p className={styles.checkTitle}>
          {title} <span className={styles.checkOutcome}>{t(`flows.gate.outcome.${outcome}`)}</span>
        </p>
        {children}
      </div>
    </li>
  );
}

function Refusal({
  check,
  gate,
  names,
}: {
  check: PromotionCheck;
  gate: PromotionGate;
  names: (id: string) => string;
}) {
  const t = useT();
  const blocker = gateBlockers(gate, names).find((candidate) => candidate.check === check.name);
  if (blocker === undefined) return null;
  return <p className={styles.failureText}>{t(blocker.key, blocker.params)}</p>;
}

function UnitTestEvidence({ report }: { report: FlowTestReport | null }) {
  const t = useT();
  const locale = useLocale();
  if (report === null) return <p className={styles.muted}>{t("flows.report.none")}</p>;
  const percent = new Intl.NumberFormat(locale, { maximumFractionDigits: 1 }).format(
    report.coveragePercent,
  );
  return (
    <p className={styles.muted}>
      {t("flows.gate.evidence.unitTest", {
        run: report.testsRun,
        failed: report.testsFailed ?? 0,
        percent,
      })}{" "}
      <DateTime iso={report.ranAt} />
    </p>
  );
}

function TestRunEvidence({ flowId, version }: { flowId: string; version: number }) {
  const t = useT();
  const runs = useQuery(runsQueryOptions(flowId, "TEST", 1));
  const run = runs.data?.items[0];
  if (run === undefined)
    return <p className={styles.muted}>{t("flows.gate.evidence.noTestRun")}</p>;
  return (
    <p className={styles.muted}>
      {t("flows.gate.evidence.testRun", {
        version: run.version,
        status: t(`flows.runStatus.${run.status}`),
        rejected: run.rejectedCount,
      })}{" "}
      {run.version === version ? null : t("flows.gate.evidence.otherVersion")}{" "}
      <DateTime iso={run.startedAt} />
    </p>
  );
}

function ScenarioEvidence({
  check,
  results,
  names,
}: {
  check: PromotionCheck;
  results: readonly ScenarioResult[];
  names: (id: string) => string;
}) {
  const t = useT();
  const passed = check.scenarioIdsPassed ?? [];
  const failed = check.scenarioIdsFailed ?? [];
  const missing = check.scenarioIdsMissing ?? [];
  const total = passed.length + failed.length + missing.length;
  const running = results.filter((result) => result.state === "running").length;
  return (
    <>
      <p className={styles.muted}>
        {t("flows.gate.evidence.scenarios", { passed: passed.length, total })}{" "}
        <a href={`#${SCENARIOS_ANCHOR}`}>{t("flows.gate.evidence.scenariosLink")}</a>
      </p>
      {failed.length > 0 ? (
        <p className={styles.failureText}>
          {t("flows.gate.evidence.failed", { names: failed.map(names).join(", ") })}
        </p>
      ) : null}
      {missing.length > 0 ? (
        <p className={styles.warningText}>
          {t("flows.gate.evidence.missing", { names: missing.map(names).join(", ") })}
        </p>
      ) : null}
      {running > 0 ? (
        <p className={styles.muted}>{t("flows.gate.evidence.running", { count: running })}</p>
      ) : null}
    </>
  );
}

function ShadowEvidence({
  check,
  gate,
  flow,
}: {
  check: PromotionCheck;
  gate: PromotionGate;
  flow: Flow;
}) {
  const t = useT();
  const runs = useQuery(shadowRunsQueryOptions(flow.id, gate.version));
  if (check.waived === true) {
    return <p className={styles.muted}>{t("flows.gate.evidence.shadowWaived")}</p>;
  }
  const counting = countingShadowRuns(runs.data?.items ?? [], flow.prodVersion);
  const totals = shadowTotals(counting);
  return (
    <>
      <p className={styles.muted}>
        {t("flows.gate.evidence.shadow", {
          batches: check.shadowBatches ?? totals.batches,
          required: check.shadowBatchesRequired ?? gate.shadowBatchesRequired ?? 0,
          prod: flow.prodVersion ?? 0,
        })}{" "}
        <a href={`#${SHADOW_ANCHOR}`}>{t("flows.gate.evidence.shadowLink")}</a>
      </p>
      {counting.length > 0 ? (
        <p className={styles.muted}>
          {t("flows.shadow.recordCounts", {
            same: totals.same,
            changed: totals.changed,
            new: totals.new,
            missing: totals.missing,
          })}
          {totals.fields.length > 0
            ? ` ${t("flows.shadow.changedFields", { fields: fieldList(totals.fields) })}`
            : ""}
        </p>
      ) : null}
    </>
  );
}

/**
 * The five checks of the gate in order (unit test, TEST run, scenarios, shadow runs,
 * four-eyes; ADR 0015), each with its evidence and, if failed, why.
 */
export function PromotionChecklist({
  flow,
  version,
  report,
}: {
  flow: Flow;
  version: FlowVersion;
  report: FlowTestReport | null;
}) {
  const t = useT();
  const headingId = useId();
  const gate = useQuery(promotionGateQueryOptions(flow.id, version.version));
  const scenarios = useQuery(scenariosQueryOptions(flow.id, version.version));
  const runs = useQuery(scenarioRunsQueryOptions(flow.id, version.version, version.commitSha));
  const names = (id: string) =>
    scenarios.data?.find((scenario: FlowScenario) => scenario.id === id)?.name ?? id;
  const results =
    scenarios.data === undefined
      ? []
      : scenarioResults(scenarios.data, runs.data?.items ?? [], version.commitSha);
  return (
    <section className={styles.panel} aria-labelledby={headingId}>
      <h2 id={headingId} className={styles.h2}>
        {t("flows.gate.title")}
      </h2>
      <p className={styles.muted}>{t("flows.gate.intro")}</p>
      {gate.isPending ? <Loading /> : null}
      {gate.isError ? <ErrorNotice error={gate.error} /> : null}
      {gate.data !== undefined ? (
        <>
          <p
            className={`${styles.summaryLine} ${gate.data.allowed ? styles.successText : styles.warningText}`}
          >
            {t(gate.data.allowed ? "flows.gate.allowed" : "flows.gate.refused")}{" "}
            <span className={styles.muted}>
              {t("flows.gate.evaluated")} <DateTime iso={gate.data.evaluatedAt} />
            </span>
          </p>
          <ol className={styles.checklist}>
            {gate.data.checks.map((check) => (
              <CheckLine
                key={check.name}
                check={check}
                title={t(`flows.gate.check.${check.name}`)}
                running={
                  check.name === "scenarios" &&
                  !check.passed &&
                  results.some((result) => result.state === "running")
                }
              >
                {check.name === "unit_test" ? <UnitTestEvidence report={report} /> : null}
                {check.name === "test_run" ? (
                  <TestRunEvidence flowId={flow.id} version={version.version} />
                ) : null}
                {check.name === "scenarios" ? (
                  <ScenarioEvidence check={check} results={results} names={names} />
                ) : null}
                {check.name === "shadow" ? (
                  <ShadowEvidence check={check} gate={gate.data} flow={flow} />
                ) : null}
                {check.name === "lint" && check.lint != null ? (
                  <p className={styles.muted}>
                    {t("flows.gate.evidence.lint", {
                      blocking: check.lint.blocking,
                      waived: check.lint.waived ?? 0,
                      warnings: check.lint.warnings,
                    })}
                  </p>
                ) : null}
                {check.name === "four_eyes" && check.passed ? (
                  <p className={styles.muted}>{t("flows.gate.evidence.fourEyes")}</p>
                ) : null}
                <Refusal check={check} gate={gate.data} names={names} />
              </CheckLine>
            ))}
          </ol>
        </>
      ) : null}
    </section>
  );
}
