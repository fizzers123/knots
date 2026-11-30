import { useQuery } from "@tanstack/react-query";
import { Link, useParams } from "@tanstack/react-router";
import type { RunEnvironment } from "@vibesoar/contracts-ts";
import { useId, useState } from "react";

import { FlowInput } from "../connectors/links";
import { DateTime } from "../findings/shared";
import { useT } from "../i18n";
import {
  flowQueryOptions,
  runsQueryOptions,
  useToggleFlow,
  type Flow,
  type FlowVersion,
} from "./api";
import type { SessionUser } from "../findings/sharedApi";
import { Dialog, NoteField } from "./Dialog";
import styles from "./Flows.module.css";
import { FlowLayerCounts, FlowLayerFacts } from "./LayerParts";
import {
  EnabledBadge,
  ErrorNotice,
  FlowGate,
  LatestRun,
  Loading,
  RunCounts,
  RunStatus,
  ShortSha,
  TestReportView,
  VersionLink,
  VersionStatus,
} from "./parts";
import { FLOW_ID_RE, flowRoutePaths } from "./paths";
import { versionOf, versionsNewestFirst } from "./permissions";
import { ReprocessSection } from "./Reprocess";
import { PageTitle, useEmbedded } from "../capabilities/embed";

const REASON_MAX = 2000;

function EnvironmentCard({ flow, environment }: { flow: Flow; environment: RunEnvironment }) {
  const t = useT();
  const headingId = useId();
  const number = environment === "TEST" ? flow.testVersion : flow.prodVersion;
  const version = versionOf(flow, number);
  return (
    <section className={styles.envCard} aria-labelledby={headingId}>
      <h3 id={headingId} className={styles.h3}>
        {t(`flows.env.${environment}`)}
      </h3>
      <p className={styles.muted}>{t(`flows.env.${environment}.hint`)}</p>
      {number == null || version === undefined ? (
        <p>{t("flows.env.empty")}</p>
      ) : (
        <>
          <dl className={styles.facts}>
            <dt>{t("flows.version.label")}</dt>
            <dd>
              <VersionLink flowId={flow.id} version={version.version} />{" "}
              <VersionStatus status={version.status} />
            </dd>
            <dt>{t("flows.version.commit")}</dt>
            <dd>
              <ShortSha sha={version.commitSha} />
            </dd>
            <dt>{t("flows.version.branch")}</dt>
            <dd className={styles.mono}>{version.branch}</dd>
            <dt>{t("flows.version.author")}</dt>
            <dd>{version.author}</dd>
            <dt>{t("flows.version.deployed")}</dt>
            <dd>
              {version.deployedBy != null
                ? t("flows.version.byWhom", { user: version.deployedBy })
                : t("flows.none")}{" "}
              <DateTime iso={version.deployedAt} />
            </dd>
            {environment === "PROD" ? (
              <>
                <dt>{t("flows.version.promoted")}</dt>
                <dd>
                  {version.promotedBy != null
                    ? t("flows.version.byWhom", { user: version.promotedBy })
                    : t("flows.none")}{" "}
                  <DateTime iso={version.promotedAt} />
                </dd>
              </>
            ) : null}
          </dl>
          <TestReportView report={version.testReport} headingLevel={4} />
        </>
      )}
      <h4 className={styles.h4}>{t("flows.run.latestTitle")}</h4>
      <LatestRun flowId={flow.id} environment={environment} />
    </section>
  );
}

function VersionsTable({ flow }: { flow: Flow }) {
  const t = useT();
  const versions = versionsNewestFirst(flow);
  if (versions.length === 0) return <p className={styles.muted}>{t("flows.versions.empty")}</p>;
  return (
    <div className={styles.tableWrap}>
      <table className={styles.table}>
        <caption className={styles.caption}>{t("flows.versions.caption")}</caption>
        <thead>
          <tr>
            <th scope="col">{t("flows.version.label")}</th>
            <th scope="col">{t("flows.version.commit")}</th>
            <th scope="col">{t("flows.version.branch")}</th>
            <th scope="col">{t("flows.version.author")}</th>
            <th scope="col">{t("flows.version.committed")}</th>
            <th scope="col">{t("flows.version.status")}</th>
            <th scope="col">{t("flows.version.coverage")}</th>
          </tr>
        </thead>
        <tbody>
          {versions.map((version: FlowVersion) => (
            <tr key={version.version}>
              <th scope="row">
                <VersionLink flowId={flow.id} version={version.version} />
              </th>
              <td>
                <ShortSha sha={version.commitSha} />
              </td>
              <td className={styles.mono}>{version.branch}</td>
              <td>{version.author}</td>
              <td>
                <DateTime iso={version.committedAt} />
              </td>
              <td>
                <VersionStatus status={version.status} />
              </td>
              <td>
                {version.testReport == null
                  ? t("flows.report.none")
                  : t("flows.version.coverageValue", {
                      percent: version.testReport.coveragePercent,
                    })}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

function RunsSection({ flowId }: { flowId: string }) {
  const t = useT();
  const selectId = useId();
  const [environment, setEnvironment] = useState<RunEnvironment | "all">("all");
  const runs = useQuery(runsQueryOptions(flowId, environment === "all" ? undefined : environment));
  return (
    <>
      <div className={styles.toolbar}>
        <label htmlFor={selectId} className={styles.label}>
          {t("flows.runs.environment")}
        </label>
        <select
          id={selectId}
          className={styles.select}
          value={environment}
          onChange={(event) => {
            const value = event.target.value;
            setEnvironment(value === "TEST" || value === "PROD" ? value : "all");
          }}
        >
          <option value="all">{t("flows.runs.all")}</option>
          <option value="TEST">{t("flows.env.TEST")}</option>
          <option value="PROD">{t("flows.env.PROD")}</option>
        </select>
      </div>
      {runs.isPending ? <Loading /> : null}
      {runs.isError ? <ErrorNotice error={runs.error} /> : null}
      {runs.data?.items.length === 0 ? <p className={styles.muted}>{t("flows.run.none")}</p> : null}
      {runs.data !== undefined && runs.data.items.length > 0 ? (
        <div className={styles.tableWrap}>
          <table className={styles.table}>
            <caption className={styles.caption}>{t("flows.runs.caption")}</caption>
            <thead>
              <tr>
                <th scope="col">{t("flows.runs.started")}</th>
                <th scope="col">{t("flows.runs.env")}</th>
                <th scope="col">{t("flows.version.label")}</th>
                <th scope="col">{t("flows.runs.status")}</th>
                <th scope="col">{t("flows.runs.counts")}</th>
                <th scope="col">{t("flows.runs.errors")}</th>
              </tr>
            </thead>
            <tbody>
              {runs.data.items.map((run) => (
                <tr key={run.id}>
                  <th scope="row">
                    <DateTime iso={run.startedAt} />
                  </th>
                  <td>{t(`flows.env.${run.environment}`)}</td>
                  <td>
                    <VersionLink flowId={flowId} version={run.version} />
                  </td>
                  <td>
                    <RunStatus status={run.status} />
                  </td>
                  <td>
                    <RunCounts run={run} />
                  </td>
                  <td className={styles.text}>{run.errorSummary ?? ""}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ) : null}
      <p className={styles.muted}>{t("flows.runs.privacy")}</p>
    </>
  );
}

function ToggleControl({ flow }: { flow: Flow }) {
  const t = useT();
  const toggle = useToggleFlow();
  const [open, setOpen] = useState(false);
  const [reason, setReason] = useState("");
  const enable = !flow.enabled;
  const close = () => {
    setOpen(false);
    setReason("");
    toggle.reset();
  };
  return (
    <>
      <button
        type="button"
        className={`${styles.button} ${enable ? "" : styles.danger}`}
        onClick={() => setOpen(true)}
      >
        {t(enable ? "flows.toggle.enable" : "flows.toggle.disable")}
      </button>
      {toggle.isSuccess && !open ? (
        <p role="status" className={styles.successText}>
          {t(toggle.data.enabled ? "flows.toggle.enabledDone" : "flows.toggle.disabledDone")}
        </p>
      ) : null}
      {open ? (
        <Dialog
          title={t(enable ? "flows.toggle.enableTitle" : "flows.toggle.disableTitle", {
            name: flow.name,
          })}
          description={<p>{t(enable ? "flows.toggle.enableBody" : "flows.toggle.disableBody")}</p>}
          submitLabel={t(enable ? "flows.toggle.enable" : "flows.toggle.disable")}
          pending={toggle.isPending}
          canSubmit={reason.trim() !== ""}
          danger={!enable}
          onClose={close}
          onSubmit={() =>
            toggle.mutate(
              { flowId: flow.id, enable, reason: reason.trim() },
              { onSuccess: () => setOpen(false) },
            )
          }
        >
          <NoteField
            label={t("flows.toggle.reason")}
            hint={t("flows.audited")}
            value={reason}
            required
            maxLength={REASON_MAX}
            onChange={setReason}
          />
          {toggle.isError ? <ErrorNotice error={toggle.error} /> : null}
        </Dialog>
      ) : null}
    </>
  );
}

function FlowDetail({
  flowId,
  manage,
  user,
}: {
  flowId: string;
  manage: boolean;
  user: SessionUser;
}) {
  const t = useT();
  const flow = useQuery(flowQueryOptions(flowId));
  const sideId = useId();
  const versionsId = useId();
  const runsId = useId();
  if (flow.isPending) return <Loading />;
  if (flow.isError) return <ErrorNotice error={flow.error} />;
  const data = flow.data;
  const canCompare = data.testVersion != null && data.prodVersion != null;
  return (
    <>
      <PageTitle className={styles.h1}>{data.name}</PageTitle>
      {data.description !== undefined && data.description !== "" ? (
        <p className={styles.text}>{data.description}</p>
      ) : null}
      <dl className={styles.facts}>
        <dt>{t("flows.flow.stage")}</dt>
        <dd>{t(`flows.stage.${data.stage}`)}</dd>
        <FlowLayerFacts flow={data} />
        <dt>{t("flows.flow.source")}</dt>
        <dd className={styles.mono}>{data.sourceId ?? t("flows.none")}</dd>
        <dt>{t("flows.flow.repository")}</dt>
        <dd className={styles.mono}>{data.repositoryPath}</dd>
        <dt>{t("flows.list.enabled")}</dt>
        <dd>
          <EnabledBadge enabled={data.enabled} />
        </dd>
      </dl>
      <FlowInput sourceId={data.sourceId} roles={user.roles} />
      {manage ? (
        <div className={styles.toolbar}>
          <ToggleControl flow={data} />
        </div>
      ) : (
        <p className={styles.notice}>{t("flows.readOnly")}</p>
      )}

      <section className={styles.panel} aria-labelledby={sideId}>
        <div className={styles.panelHeader}>
          <h2 id={sideId} className={styles.h2}>
            {t("flows.env.title")}
          </h2>
          {canCompare ? (
            <Link
              to={flowRoutePaths.diff}
              params={{ flowId: data.id }}
              search={{ from: data.prodVersion ?? undefined, to: data.testVersion ?? undefined }}
            >
              {t("flows.diff.compareProdTest")}
            </Link>
          ) : null}
        </div>
        <div className={styles.sideBySide}>
          <EnvironmentCard flow={data} environment="TEST" />
          <EnvironmentCard flow={data} environment="PROD" />
        </div>
      </section>

      <section className={styles.panel} aria-labelledby={versionsId}>
        <div className={styles.panelHeader}>
          <h2 id={versionsId} className={styles.h2}>
            {t("flows.versions.title")}
          </h2>
          {(data.versions ?? []).length > 1 ? (
            <Link to={flowRoutePaths.diff} params={{ flowId: data.id }}>
              {t("flows.diff.open")}
            </Link>
          ) : null}
        </div>
        <VersionsTable flow={data} />
      </section>

      <section className={styles.panel} aria-labelledby={runsId}>
        <h2 id={runsId} className={styles.h2}>
          {t("flows.runs.title")}
        </h2>
        <RunsSection flowId={data.id} />
      </section>

      <FlowLayerCounts flow={data} />
      <ReprocessSection flow={data} roles={user.roles} userId={user.id} />
    </>
  );
}

/**
 * `/admin/flows/$flowId`: one flow with TEST and PROD side by side, every version (commit),
 * the recent runs per environment (counts only), and enable or disable with a reason that
 * the API keeps in the audit trail. LY-021: its input and output layer, the counts per layer
 * of its source, and reprocessing of rejected items for a Silver flow. CN-030: the input
 * connector and request, linked to the connector page.
 */
export function FlowPage(props: { flowId?: string } = {}) {
  const t = useT();
  const params: Record<string, unknown> = useParams({ strict: false });
  const raw = props.flowId ?? params.flowId;
  const flowId = typeof raw === "string" ? raw : "";
  const embedded = useEmbedded();
  return (
    <div className={styles.page}>
      {embedded ? null : (
        <p>
          <Link to={flowRoutePaths.list}>{t("flows.back.list")}</Link>
        </p>
      )}
      <FlowGate>
        {(access, user) =>
          FLOW_ID_RE.test(flowId) ? (
            <FlowDetail flowId={flowId} manage={access === "manage"} user={user} />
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
