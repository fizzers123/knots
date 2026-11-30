import { useQuery, useQueryClient } from "@tanstack/react-query";
import { Link, useLocation, useParams } from "@tanstack/react-router";
import { useEffect, useId, useRef, useState } from "react";

import { DateTime } from "../findings/shared";
import type { SessionUser } from "../findings/sharedApi";
import { useLocale, useT } from "../i18n";
import {
  PromotionRefusedError,
  flowQueryOptions,
  testReportQueryOptions,
  useDeployToTest,
  usePromoteToProd,
  versionContentQueryOptions,
  type Flow,
  type FlowTestReport,
  type FlowVersion,
  type FlowVersionContent,
} from "./api";
import { PromotionChecklist, ScenarioResults, ShadowRuns, useScenarioNames } from "./ContentTests";
import {
  promotionGateQueryOptions,
  shadowRunsQueryOptions,
  type PromotionGate,
  type ShadowRun,
} from "./contentApi";
import {
  countingShadowRuns,
  fieldList,
  gateBlockers,
  mergeBlockers,
  shadowTotals,
} from "./contentChecks";
import { Dialog, NoteField } from "./Dialog";
import styles from "./Flows.module.css";
import { Notebook } from "./Notebook";
import {
  BlockerList,
  ErrorNotice,
  FlowGate,
  FullHash,
  Loading,
  ShortSha,
  TestReportView,
  VersionStatus,
} from "./parts";
import { FLOW_ID_RE, flowRoutePaths, parseVersion } from "./paths";
import {
  deployBlockers,
  promoteBlockers,
  versionOf,
  type Blocker,
  type ContentCheck,
} from "./permissions";
import { PROMOTE_HASH } from "./waiting";
import { PageTitle, useEmbedded } from "../capabilities/embed";

const NOTE_MAX = 2000;

/** The reviewed content is exactly the registered commit (both hashes and the SHA). */
export function contentMatchesVersion(
  content: FlowVersionContent | undefined,
  version: FlowVersion,
): boolean {
  return (
    content !== undefined &&
    content.commitSha === version.commitSha &&
    content.notebook.notebookSha256 === version.notebookSha256 &&
    content.testSha256 === version.testSha256
  );
}

function HashFacts({ version }: { version: FlowVersion }) {
  const t = useT();
  return (
    <dl className={styles.facts}>
      <dt>{t("flows.version.commit")}</dt>
      <dd>
        <FullHash value={version.commitSha} />
      </dd>
      <dt>{t("flows.version.notebookHash")}</dt>
      <dd>
        <FullHash value={version.notebookSha256} />
      </dd>
      <dt>{t("flows.version.testHash")}</dt>
      <dd>
        <FullHash value={version.testSha256} />
      </dd>
    </dl>
  );
}

function DeployDialog({
  flow,
  version,
  onClose,
}: {
  flow: Flow;
  version: FlowVersion;
  onClose: () => void;
}) {
  const t = useT();
  const deploy = useDeployToTest();
  const [note, setNote] = useState("");
  return (
    <Dialog
      title={t("flows.deploy.title", { name: flow.name, version: version.version })}
      description={
        <>
          <p>{t("flows.deploy.body")}</p>
          <HashFacts version={version} />
        </>
      }
      submitLabel={t("flows.deploy.action")}
      pending={deploy.isPending}
      onClose={onClose}
      onSubmit={() =>
        deploy.mutate(
          {
            flowId: flow.id,
            version: version.version,
            body: {
              commitSha: version.commitSha,
              ...(note.trim() === "" ? {} : { note: note.trim() }),
            },
          },
          { onSuccess: onClose },
        )
      }
    >
      <NoteField
        label={t("flows.deploy.note")}
        hint={t("flows.audited")}
        value={note}
        required={false}
        maxLength={NOTE_MAX}
        onChange={setNote}
      />
      {deploy.isError ? <ErrorNotice error={deploy.error} /> : null}
    </Dialog>
  );
}

function PromoteDialog({
  flow,
  version,
  report,
  gate,
  reviewedShadowRuns,
  onClose,
}: {
  flow: Flow;
  version: FlowVersion;
  report: FlowTestReport | null;
  gate: PromotionGate;
  /** The completed shadow runs against PROD whose diff the page showed (LIVE L8). */
  reviewedShadowRuns: readonly ShadowRun[];
  onClose: () => void;
}) {
  const t = useT();
  const locale = useLocale();
  const queryClient = useQueryClient();
  const promote = usePromoteToProd();
  const scenarios = gate.checks.find((check) => check.name === "scenarios");
  const shadow = gate.checks.find((check) => check.name === "shadow");
  const totals = shadowTotals(reviewedShadowRuns);
  const reviewedId = useId();
  const [note, setNote] = useState("");
  const [reviewed, setReviewed] = useState(false);
  const percent =
    report === null
      ? ""
      : new Intl.NumberFormat(locale, { maximumFractionDigits: 1 }).format(report.coveragePercent);
  return (
    <Dialog
      title={t("flows.promote.title", { name: flow.name, version: version.version })}
      description={
        <>
          <p>{t("flows.promote.body")}</p>
          <dl className={styles.facts}>
            <dt>{t("flows.version.branch")}</dt>
            <dd className={styles.mono}>{version.branch}</dd>
            <dt>{t("flows.version.author")}</dt>
            <dd>{version.author}</dd>
            <dt>{t("flows.version.coverage")}</dt>
            <dd>{t("flows.version.coverageValue", { percent })}</dd>
            <dt>{t("flows.gate.check.scenarios")}</dt>
            <dd>
              {t("flows.gate.evidence.scenarios", {
                passed: (scenarios?.scenarioIdsPassed ?? []).length,
                total:
                  (scenarios?.scenarioIdsPassed ?? []).length +
                  (scenarios?.scenarioIdsFailed ?? []).length +
                  (scenarios?.scenarioIdsMissing ?? []).length,
              })}
            </dd>
            <dt>{t("flows.gate.check.shadow")}</dt>
            <dd>
              {shadow?.waived === true
                ? t("flows.gate.evidence.shadowWaived")
                : `${t("flows.promote.shadowReviewed", {
                    count: reviewedShadowRuns.length,
                    batches: totals.batches,
                  })} ${t("flows.shadow.recordCounts", {
                    same: totals.same,
                    changed: totals.changed,
                    new: totals.new,
                    missing: totals.missing,
                  })}${
                    totals.fields.length > 0
                      ? ` ${t("flows.shadow.changedFields", { fields: fieldList(totals.fields) })}`
                      : ""
                  }`}
            </dd>
          </dl>
          <HashFacts version={version} />
        </>
      }
      submitLabel={t("flows.promote.action")}
      pending={promote.isPending}
      canSubmit={reviewed && note.trim() !== ""}
      onClose={onClose}
      onSubmit={() =>
        promote.mutate(
          {
            flowId: flow.id,
            version: version.version,
            body: {
              commitSha: version.commitSha,
              notebookSha256: version.notebookSha256,
              testSha256: version.testSha256,
              note: note.trim(),
              reviewedShadowRunIds: reviewedShadowRuns.map((run) => run.id),
            },
          },
          {
            onSuccess: onClose,
            onError: (error) => {
              if (error instanceof PromotionRefusedError) {
                queryClient.setQueryData(
                  promotionGateQueryOptions(flow.id, version.version).queryKey,
                  error.gate,
                );
              }
            },
          },
        )
      }
    >
      <div className={styles.checkboxField}>
        <input
          id={reviewedId}
          type="checkbox"
          checked={reviewed}
          required
          onChange={(event) => setReviewed(event.target.checked)}
        />
        <label htmlFor={reviewedId}>{t("flows.promote.reviewed")}</label>
      </div>
      <NoteField
        label={t("flows.promote.note")}
        hint={t("flows.audited")}
        value={note}
        required
        maxLength={NOTE_MAX}
        onChange={setNote}
      />
      {promote.isError ? <ErrorNotice error={promote.error} /> : null}
    </Dialog>
  );
}

function ActionButton({
  label,
  blockers,
  ready,
  onClick,
  focusWhenReady = false,
}: {
  label: string;
  blockers: readonly Blocker[];
  ready: boolean;
  onClick: () => void;
  /** Focus the button once it can be used (the "Review and promote" link's target). */
  focusWhenReady?: boolean;
}) {
  const id = useId();
  const blocked = blockers.length > 0;
  const buttonRef = useRef<HTMLButtonElement>(null);
  const usable = !blocked && ready;
  const focused = useRef(false);
  useEffect(() => {
    if (!focusWhenReady || !usable || focused.current) return;
    focused.current = true;
    buttonRef.current?.focus();
    buttonRef.current?.scrollIntoView?.({ block: "center" });
  }, [focusWhenReady, usable]);
  return (
    <div className={styles.action}>
      <button
        ref={buttonRef}
        type="button"
        className={`${styles.button} ${styles.primary}`}
        disabled={blocked || !ready}
        aria-describedby={blocked ? id : undefined}
        onClick={onClick}
      >
        {label}
      </button>
      <BlockerList id={id} blockers={blockers} />
    </div>
  );
}

function Actions({
  flow,
  version,
  report,
  content,
  contentFailed,
  user,
}: {
  flow: Flow;
  version: FlowVersion;
  report: FlowTestReport | null;
  content: FlowVersionContent | undefined;
  contentFailed: boolean;
  user: SessionUser;
}) {
  const t = useT();
  const headingId = useId();
  const [dialog, setDialog] = useState<"deploy" | "promote" | null>(null);
  const deploy = deployBlockers(version, report);
  const matches = contentMatchesVersion(content, version);
  const check: ContentCheck = contentFailed
    ? "failed"
    : content === undefined
      ? "pending"
      : matches
        ? "match"
        : "mismatch";
  const inTest = version.status === "in_test";
  const gate = useQuery({
    ...promotionGateQueryOptions(flow.id, version.version),
    enabled: inTest,
  });
  const shadowRuns = useQuery({
    ...shadowRunsQueryOptions(flow.id, version.version),
    enabled: inTest,
  });
  const names = useScenarioNames(flow.id, version.version);
  const local = promoteBlockers(version, report, user.id, check);
  const gateList = gate.data === undefined ? [] : gateBlockers(gate.data, names);
  const promote = mergeBlockers(
    inTest && gate.isError ? [...local, { key: "flows.gate.unavailable" }] : local,
    gateList,
  );
  const reviewed = countingShadowRuns(shadowRuns.data?.items ?? [], flow.prodVersion);
  const hash = useLocation({ select: (location) => location.hash });
  return (
    <section className={styles.panel} aria-labelledby={headingId}>
      <h2 id={headingId} className={styles.h2}>
        {t("flows.actions.title")}
      </h2>
      <p className={styles.muted}>{t("flows.actions.intro")}</p>
      <div className={styles.actions}>
        <ActionButton
          label={t("flows.deploy.action")}
          blockers={deploy}
          ready
          onClick={() => setDialog("deploy")}
        />
        <ActionButton
          label={t("flows.promote.action")}
          blockers={promote}
          ready={matches && (!inTest || (gate.isSuccess && !shadowRuns.isPending))}
          onClick={() => setDialog("promote")}
          focusWhenReady={hash === PROMOTE_HASH}
        />
      </div>
      {dialog === "deploy" ? (
        <DeployDialog flow={flow} version={version} onClose={() => setDialog(null)} />
      ) : null}
      {dialog === "promote" && gate.data !== undefined ? (
        <PromoteDialog
          flow={flow}
          version={version}
          report={report}
          gate={gate.data}
          reviewedShadowRuns={reviewed}
          onClose={() => setDialog(null)}
        />
      ) : null}
    </section>
  );
}

/**
 * One version's facts, notebook, test file and report. The dedicated report endpoint is
 * authoritative; the version record is the fallback. A refused promotion shows the gate's
 * checks as the server evaluated them.
 */
function VersionDetail({
  flowId,
  number,
  manage,
  user,
}: {
  flowId: string;
  number: number;
  manage: boolean;
  user: SessionUser;
}) {
  const t = useT();
  const flow = useQuery(flowQueryOptions(flowId));
  const content = useQuery(versionContentQueryOptions(flowId, number));
  const reportQuery = useQuery(testReportQueryOptions(flowId, number));
  const notebookId = useId();
  const testId = useId();
  if (flow.isPending) return <Loading />;
  if (flow.isError) return <ErrorNotice error={flow.error} />;
  const version = versionOf(flow.data, number);
  if (version === undefined) {
    return (
      <p role="alert" className={styles.notice}>
        {t("flows.error.notFound")}
      </p>
    );
  }
  const report = reportQuery.data ?? version.testReport ?? null;
  const mismatch = content.data !== undefined && !contentMatchesVersion(content.data, version);
  return (
    <>
      <PageTitle className={styles.h1}>
        {t("flows.version.title", { name: flow.data.name, version: version.version })}
      </PageTitle>
      <dl className={styles.facts}>
        <dt>{t("flows.version.status")}</dt>
        <dd>
          <VersionStatus status={version.status} />
        </dd>
        <dt>{t("flows.version.branch")}</dt>
        <dd className={styles.mono}>{version.branch}</dd>
        <dt>{t("flows.version.author")}</dt>
        <dd>{version.author}</dd>
        <dt>{t("flows.version.committed")}</dt>
        <dd>
          <DateTime iso={version.committedAt} />
        </dd>
        <dt>{t("flows.version.deployed")}</dt>
        <dd>
          {version.deployedBy != null
            ? t("flows.version.byWhom", { user: version.deployedBy })
            : t("flows.none")}{" "}
          <DateTime iso={version.deployedAt} />
        </dd>
        <dt>{t("flows.version.promoted")}</dt>
        <dd>
          {version.promotedBy != null
            ? t("flows.version.byWhom", { user: version.promotedBy })
            : t("flows.none")}{" "}
          <DateTime iso={version.promotedAt} />
        </dd>
      </dl>
      <HashFacts version={version} />
      {mismatch ? (
        <p role="alert" className={styles.alert}>
          {t("flows.blocker.hashMismatch")}
        </p>
      ) : null}
      <p>
        <Link
          to={flowRoutePaths.diff}
          params={{ flowId }}
          search={{
            ...(version.version > 1 ? { from: version.version - 1 } : {}),
            to: version.version,
          }}
        >
          {t("flows.diff.withPrevious")}
        </Link>{" "}
        <ShortSha sha={version.commitSha} />
      </p>

      {version.status === "in_test" ? (
        <PromotionChecklist flow={flow.data} version={version} report={report} />
      ) : null}

      {manage ? (
        <Actions
          flow={flow.data}
          version={version}
          report={report}
          content={content.data}
          contentFailed={content.isError}
          user={user}
        />
      ) : (
        <p className={styles.notice}>{t("flows.readOnly")}</p>
      )}

      <ScenarioResults flow={flow.data} version={version} manage={manage} />
      <ShadowRuns flow={flow.data} version={version} manage={manage} />

      <div className={styles.panel}>
        {reportQuery.isError && version.testReport == null ? (
          <ErrorNotice error={reportQuery.error} />
        ) : (
          <TestReportView report={report} headingLevel={2} />
        )}
      </div>

      <section className={styles.panel} aria-labelledby={notebookId}>
        <h2 id={notebookId} className={styles.h2}>
          {t("flows.notebook.title")}
        </h2>
        <p className={styles.muted}>{t("flows.notebook.readOnly")}</p>
        {content.isPending ? <Loading /> : null}
        {content.isError ? <ErrorNotice error={content.error} /> : null}
        {content.data !== undefined ? <Notebook cells={content.data.notebook.cells} /> : null}
      </section>

      <section className={styles.panel} aria-labelledby={testId}>
        <h2 id={testId} className={styles.h2}>
          {t("flows.test.title")}
        </h2>
        <p className={styles.mono}>{`${flow.data.repositoryPath}test_flow.py`}</p>
        {content.data !== undefined ? (
          <pre className={`${styles.pre} ${styles.code}`}>
            <code>{content.data.testSource}</code>
          </pre>
        ) : null}
      </section>
    </>
  );
}

/**
 * `/admin/flows/$flowId/versions/$version`: one commit of a flow as a reviewer reads it. The
 * notebook read-only, the test file, the test report with its coverage, and for platform
 * admins "Deploy to TEST" and "Promote to PROD". Promotion is four-eyes (NFR-05): the
 * commit's author never promotes it, and only a passing report at 100% coverage counts. The
 * promoter confirms the commit and both hashes; exactly those are sent back.
 */
export function VersionPage(props: { flowId?: string; version?: number } = {}) {
  const t = useT();
  const params: Record<string, unknown> = useParams({ strict: false });
  const raw = props.flowId ?? params.flowId;
  const flowId = typeof raw === "string" ? raw : "";
  const number = parseVersion(props.version ?? params.version);
  const embedded = useEmbedded();
  return (
    <div className={styles.page}>
      <p hidden={embedded}>
        {FLOW_ID_RE.test(flowId) ? (
          <Link to={flowRoutePaths.flow} params={{ flowId }}>
            {t("flows.back.flow")}
          </Link>
        ) : (
          <Link to={flowRoutePaths.list}>{t("flows.back.list")}</Link>
        )}
      </p>
      <FlowGate>
        {(access, user) =>
          FLOW_ID_RE.test(flowId) && number !== undefined ? (
            <VersionDetail
              flowId={flowId}
              number={number}
              manage={access === "manage"}
              user={user}
            />
          ) : (
            <>
              <PageTitle className={styles.h1}>{t("flows.page.title")}</PageTitle>
              <p role="alert" className={styles.notice}>
                {t("flows.error.notFound")}
              </p>
            </>
          )
        }
      </FlowGate>
    </div>
  );
}
