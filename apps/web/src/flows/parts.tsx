import { useQuery } from "@tanstack/react-query";
import { Link } from "@tanstack/react-router";
import type { RunEnvironment } from "@vibesoar/contracts-ts";
import { useId, type ReactNode } from "react";

import { stepUpHref } from "../access/api";
import { DateTime } from "../findings/shared";
import type { SessionUser } from "../findings/sharedApi";
import { useLocale, useT } from "../i18n";
import { meQueryOptions } from "../ticket/queries";
import {
  FlowStepUpError,
  flowErrorKey,
  runsQueryOptions,
  type FlowRun,
  type FlowTestReport,
  type FlowVersion,
} from "./api";
import styles from "./Flows.module.css";
import { flowRoutePaths } from "./paths";
import { flowAccess, sufficientReport, type Blocker, type FlowAccess } from "./permissions";

/**
 * A loading notice. The pieces shared by the flows views render all API text as text,
 * never as HTML; the notebook's markdown cells go through `Notebook.tsx` only.
 */
export function Loading() {
  const t = useT();
  return (
    <p className={styles.muted} role="status">
      {t("flows.loading")}
    </p>
  );
}

/** A failed request: the explanation from its contract code, and the step-up link. */
export function ErrorNotice({ error }: { error: unknown }) {
  const t = useT();
  const returnTo = `${window.location.pathname}${window.location.search}`;
  return (
    <div className={styles.alert} role="alert">
      <p>{t(flowErrorKey(error))}</p>
      {error instanceof FlowStepUpError ? (
        <a className={styles.button} href={stepUpHref(error.stepUpUrl, returnTo)}>
          {t("flows.stepUp.action")}
        </a>
      ) : null}
    </div>
  );
}

export interface FlowGateProps {
  children: (access: Exclude<FlowAccess, "none">, user: SessionUser) => ReactNode;
}

/** Renders `children` only for `platform_admin` (manage) and `soc_lead` (read). */
export function FlowGate({ children }: FlowGateProps) {
  const t = useT();
  const me = useQuery(meQueryOptions);
  if (me.isPending) return <Loading />;
  if (me.isError) return <ErrorNotice error={me.error} />;
  const access = flowAccess(me.data.user.roles);
  if (access === "none") {
    return (
      <p role="alert" className={styles.notice}>
        {t("flows.forbidden")}
      </p>
    );
  }
  return <>{children(access, me.data.user)}</>;
}

/** The first 12 characters of a commit; the full SHA is in the tooltip. */
export function ShortSha({ sha }: { sha: string }) {
  return (
    <code className={styles.mono} title={sha}>
      {sha.slice(0, 12)}
    </code>
  );
}

export function FullHash({ value }: { value: string }) {
  return <code className={`${styles.mono} ${styles.hash}`}>{value}</code>;
}

const STATUS_CLASS: Readonly<Record<FlowVersion["status"], string | undefined>> = {
  draft: styles.badgeNeutral,
  tested: styles.badgeInfo,
  in_test: styles.badgeWarning,
  in_prod: styles.badgeSuccess,
  degraded: styles.badgeDanger,
  retired: styles.badgeNeutral,
};

export function VersionStatus({ status }: { status: FlowVersion["status"] }) {
  const t = useT();
  return (
    <span className={`${styles.badge} ${STATUS_CLASS[status] ?? ""}`}>
      {t(`flows.status.${status}`)}
    </span>
  );
}

export function EnabledBadge({ enabled }: { enabled: boolean }) {
  const t = useT();
  return (
    <span className={`${styles.badge} ${enabled ? styles.badgeSuccess : styles.badgeNeutral}`}>
      {t(enabled ? "flows.enabled.on" : "flows.enabled.off")}
    </span>
  );
}

export function VersionLink({ flowId, version }: { flowId: string; version: number }) {
  const t = useT();
  return (
    <Link to={flowRoutePaths.version} params={{ flowId, version: String(version) }}>
      {t("flows.version.short", { version })}
    </Link>
  );
}

/** Seconds between start and end, or `undefined` while running. */
export function runSeconds(run: FlowRun): number | undefined {
  if (run.endedAt == null) return undefined;
  const ms = new Date(run.endedAt).getTime() - new Date(run.startedAt).getTime();
  return Number.isFinite(ms) && ms >= 0 ? ms / 1000 : undefined;
}

export function useFormatSeconds(): (seconds: number) => string {
  const locale = useLocale();
  const t = useT();
  const format = new Intl.NumberFormat(locale, { maximumFractionDigits: 1 });
  return (seconds) => t("flows.run.seconds", { seconds: format.format(seconds) });
}

const RUN_STATUS_CLASS: Readonly<Record<FlowRun["status"], string | undefined>> = {
  running: styles.badgeInfo,
  succeeded: styles.badgeSuccess,
  failed: styles.badgeDanger,
  timed_out: styles.badgeDanger,
};

export function RunStatus({ status }: { status: FlowRun["status"] }) {
  const t = useT();
  return (
    <span className={`${styles.badge} ${RUN_STATUS_CLASS[status] ?? ""}`}>
      {t(`flows.runStatus.${status}`)}
    </span>
  );
}

/** Counts and duration of one run; never record contents (ADR 0011). */
export function RunCounts({ run }: { run: FlowRun }) {
  const t = useT();
  const formatSeconds = useFormatSeconds();
  const seconds = runSeconds(run);
  return (
    <dl className={styles.metrics}>
      <div>
        <dt>{t("flows.run.input")}</dt>
        <dd>{run.inputCount}</dd>
      </div>
      <div>
        <dt>{t("flows.run.output")}</dt>
        <dd>{run.outputCount}</dd>
      </div>
      <div>
        <dt>{t("flows.run.rejected")}</dt>
        <dd className={run.rejectedCount > 0 ? styles.warningText : undefined}>
          {run.rejectedCount}
        </dd>
      </div>
      <div>
        <dt>{t("flows.run.duration")}</dt>
        <dd>{seconds === undefined ? t("flows.run.inProgress") : formatSeconds(seconds)}</dd>
      </div>
    </dl>
  );
}

/** The latest run of a flow in one environment. */
export function LatestRun({
  flowId,
  environment,
}: {
  flowId: string;
  environment: RunEnvironment;
}) {
  const t = useT();
  const runs = useQuery(runsQueryOptions(flowId, environment, 1));
  if (runs.isPending) return <Loading />;
  if (runs.isError) return <ErrorNotice error={runs.error} />;
  const run = runs.data.items[0];
  if (run === undefined) return <p className={styles.muted}>{t("flows.run.none")}</p>;
  return (
    <div className={styles.latestRun}>
      <p className={styles.muted}>
        <RunStatus status={run.status} /> {t("flows.run.latest", { version: run.version })}{" "}
        <DateTime iso={run.startedAt} />
      </p>
      <RunCounts run={run} />
    </div>
  );
}

/** Coverage as a `<meter>` (no inline style needed), with passed or failed. */
export function TestReportView({
  report,
  headingLevel = 3,
}: {
  report: FlowTestReport | null | undefined;
  headingLevel?: 2 | 3 | 4;
}) {
  const t = useT();
  const locale = useLocale();
  const meterId = useId();
  const Heading = (["h2", "h3", "h4"] as const)[headingLevel - 2] ?? "h3";
  if (report == null) {
    return (
      <section className={styles.report}>
        <Heading className={styles.h3}>{t("flows.report.title")}</Heading>
        <p className={styles.muted}>{t("flows.report.none")}</p>
      </section>
    );
  }
  const sufficient = sufficientReport(report);
  const percent = new Intl.NumberFormat(locale, { maximumFractionDigits: 1 }).format(
    report.coveragePercent,
  );
  return (
    <section className={styles.report}>
      <Heading className={styles.h3}>{t("flows.report.title")}</Heading>
      <p>
        <span
          className={`${styles.badge} ${report.passed ? styles.badgeSuccess : styles.badgeDanger}`}
        >
          {t(report.passed ? "flows.report.passed" : "flows.report.failed")}
        </span>{" "}
        {t("flows.report.tests", {
          run: report.testsRun,
          failed: report.testsFailed ?? 0,
        })}
      </p>
      <label htmlFor={meterId} className={styles.label}>
        {t("flows.report.coverage", { percent })}
      </label>
      <meter
        id={meterId}
        className={`${styles.meter} ${sufficient ? styles.meterOk : styles.meterLow}`}
        min={0}
        max={100}
        value={report.coveragePercent}
      >
        {t("flows.report.coverage", { percent })}
      </meter>
      <p className={sufficient ? styles.successText : styles.warningText}>
        {t(sufficient ? "flows.report.sufficient" : "flows.report.insufficient")}
      </p>
      {(report.uncoveredLines ?? []).length > 0 ? (
        <>
          <p className={styles.muted}>{t("flows.report.uncovered")}</p>
          <ul className={styles.list}>
            {(report.uncoveredLines ?? []).map((line) => (
              <li key={line} className={styles.mono}>
                {line}
              </li>
            ))}
          </ul>
        </>
      ) : null}
      {report.summary !== "" ? <pre className={styles.pre}>{report.summary}</pre> : null}
      <p className={styles.muted}>
        {t("flows.report.ranAt")} <DateTime iso={report.ranAt} />
      </p>
    </section>
  );
}

/** Why an action is disabled; the button points here with `aria-describedby`. */
export function BlockerList({ id, blockers }: { id: string; blockers: readonly Blocker[] }) {
  const t = useT();
  if (blockers.length === 0) return null;
  return (
    <ul id={id} className={styles.blockers}>
      {blockers.map((blocker) => (
        <li key={blocker.key}>{t(blocker.key, blocker.params)}</li>
      ))}
    </ul>
  );
}
