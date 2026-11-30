import { useQuery } from "@tanstack/react-query";
import { Link, useParams } from "@tanstack/react-router";
import { useId } from "react";

import { useLocale, useT } from "../i18n";
import { actionQueryOptions, versionQueryOptions, type ConnectorActionDetail } from "./api";
import { scriptTestPath } from "./compiled";
import { Documents } from "./HowItCalls";
import { Chips, ConnectorGate, ErrorNotice, Loading, VersionLink, styles } from "./parts";
import { actionIdOf, connectorIdOf, connectorRoutePaths } from "./paths";
import { PageTitle, useEmbedded } from "../capabilities/embed";

function KindContract({ detail }: { detail: ConnectorActionDetail }) {
  const t = useT();
  const headingId = useId();
  const kind = detail.kind;
  return (
    <section className={styles.panel} aria-labelledby={headingId}>
      <h2 id={headingId} className={styles.h2}>
        {t("connectors.action.contractTitle")}
      </h2>
      <p className={styles.muted}>{t("connectors.action.contractIntro")}</p>
      <dl className={styles.facts}>
        <dt>{t("connectors.action.capability")}</dt>
        <dd>{t(`capability.${kind.capability}`)}</dd>
        <dt>{t("connectors.action.riskFloor")}</dt>
        <dd>{t(`connectors.risk.${kind.riskFloor}`)}</dd>
        <dt>{t("connectors.action.blastCeiling")}</dt>
        <dd>
          {kind.blastRadiusCeiling == null
            ? t("connectors.action.noCeiling")
            : t("connectors.action.targets", { count: kind.blastRadiusCeiling })}
        </dd>
        <dt>{t("connectors.action.dryRunModes")}</dt>
        <dd>{kind.dryRunModes.map((mode) => t(`connectors.dryRun.${mode}`)).join(", ")}</dd>
        <dt>{t("connectors.action.requiresDryRun")}</dt>
        <dd>{t(kind.requiresDryRun ? "connectors.yes" : "connectors.no")}</dd>
        <dt>{t("connectors.action.writesPerTarget")}</dt>
        <dd>{kind.writesPerTarget}</dd>
        <dt>{t("connectors.action.timeoutCeiling")}</dt>
        <dd>{t("connectors.action.seconds", { seconds: kind.timeoutCeilingSeconds })}</dd>
        <dt>{t("connectors.action.tier0")}</dt>
        <dd>{t(kind.tier0 === true ? "connectors.action.tier0Yes" : "connectors.no")}</dd>
      </dl>
      <h3 className={styles.h3}>{t("connectors.action.paramsSchema")}</h3>
      <pre className={styles.pre}>{JSON.stringify(kind.paramsSchema, null, 2)}</pre>
    </section>
  );
}

function ScriptText({ detail }: { detail: ConnectorActionDetail }) {
  const t = useT();
  const version = detail.version;
  const files = useQuery({
    ...versionQueryOptions(detail.connectorId, version ?? 1),
    enabled: version != null && detail.scriptPath != null,
  });
  if (detail.scriptPath == null || version == null) return null;
  if (files.isPending) return <Loading />;
  if (files.isError) return <ErrorNotice error={files.error} />;
  const testPath = scriptTestPath(detail.scriptPath);
  const shown = (files.data.documents ?? []).filter(
    (document) => document.path === detail.scriptPath || document.path === testPath,
  );
  return (
    <>
      <h3 className={styles.h3}>{t("connectors.action.scriptTitle")}</h3>
      <Documents documents={shown} headingLevel={4} />
    </>
  );
}

function Implementation({ detail }: { detail: ConnectorActionDetail }) {
  const t = useT();
  const locale = useLocale();
  const headingId = useId();
  return (
    <section className={styles.panel} aria-labelledby={headingId}>
      <h2 id={headingId} className={styles.h2}>
        {t("connectors.action.implementationTitle")}
      </h2>
      <dl className={styles.facts}>
        <dt>{t("connectors.action.implementation")}</dt>
        <dd>
          {detail.implementation == null
            ? t("connectors.action.code")
            : t(
                `connectors.implementation.${detail.implementation === "script" ? "script" : "request"}`,
              )}
          {detail.version != null ? (
            <>
              {" "}
              <VersionLink connectorId={detail.connectorId} version={detail.version} />
            </>
          ) : null}
        </dd>
        <dt>{t("connectors.calls.request")}</dt>
        <dd>
          <Chips values={detail.requestNames ?? []} label={t("connectors.calls.request")} />
        </dd>
        <dt>{t("connectors.action.dryRun")}</dt>
        <dd>
          {detail.dryRunMode == null
            ? t("connectors.none")
            : t(`connectors.dryRun.${detail.dryRunMode}`)}
        </dd>
        <dt>{t("connectors.action.effectiveRisk")}</dt>
        <dd>{t(`connectors.risk.${detail.effectiveRiskClass}`)}</dd>
        <dt>{t("connectors.action.effectiveBlast")}</dt>
        <dd>
          {detail.effectiveBlastRadiusLimit == null
            ? t("connectors.action.noCeiling")
            : t("connectors.action.targets", { count: detail.effectiveBlastRadiusLimit })}
        </dd>
        {detail.scriptPath != null ? (
          <>
            <dt>{t("connectors.action.script")}</dt>
            <dd className={styles.mono}>{detail.scriptPath}</dd>
            <dt>{t("connectors.action.coverage")}</dt>
            <dd>
              {detail.scriptCoveragePercent == null
                ? t("connectors.none")
                : t("connectors.tests.coverageValue", {
                    percent: new Intl.NumberFormat(locale, { maximumFractionDigits: 1 }).format(
                      detail.scriptCoveragePercent,
                    ),
                  })}
            </dd>
          </>
        ) : null}
      </dl>
      <ScriptText detail={detail} />
    </section>
  );
}

function Usage({ detail }: { detail: ConnectorActionDetail }) {
  const t = useT();
  const headingId = useId();
  const locale = useLocale();
  const counts = detail.runCounts ?? [];
  return (
    <section className={styles.panel} aria-labelledby={headingId}>
      <h2 id={headingId} className={styles.h2}>
        {t("connectors.action.usageTitle")}
      </h2>
      <dl className={styles.facts}>
        <dt>{t("connectors.action.playbooks")}</dt>
        <dd>
          <Chips values={detail.playbookIds ?? []} label={t("connectors.action.playbooks")} />
        </dd>
        <dt>{t("connectors.action.rules")}</dt>
        <dd>
          <Chips values={detail.automationRuleIds ?? []} label={t("connectors.action.rules")} />
        </dd>
        <dt>{t("connectors.action.runs")}</dt>
        <dd>
          {counts.length === 0
            ? t("connectors.action.noRuns")
            : counts
                .map((count) =>
                  t("connectors.action.runCount", {
                    status: t(`connectors.runStatus.${count.status}`),
                    count: count.count,
                  }),
                )
                .join(", ")}
        </dd>
        <dt>{t("connectors.action.median")}</dt>
        <dd>
          {detail.medianDurationMs == null
            ? t("connectors.none")
            : t("connectors.action.medianValue", {
                seconds: new Intl.NumberFormat(locale, { maximumFractionDigits: 1 }).format(
                  detail.medianDurationMs / 1000,
                ),
              })}
        </dd>
      </dl>
      <p className={styles.muted}>{t("connectors.action.privacy")}</p>
    </section>
  );
}

function ActionDetail({ connectorId, actionId }: { connectorId: string; actionId: string }) {
  const t = useT();
  const action = useQuery(actionQueryOptions(connectorId, actionId));
  return (
    <>
      <PageTitle className={styles.h1}>
        {t("connectors.action.title", { action: actionId, id: connectorId })}
      </PageTitle>
      {action.isPending ? <Loading /> : null}
      {action.isError ? <ErrorNotice error={action.error} /> : null}
      {action.data !== undefined ? (
        <>
          <KindContract detail={action.data} />
          <Implementation detail={action.data} />
          <Usage detail={action.data} />
        </>
      ) : null}
    </>
  );
}

/**
 * /admin/connectors/$connectorId/actions/$actionId: one action of the version PROD runs
 * (ADR 0018 section 7). The kind's contract as data from code (params schema, risk floor,
 * blast-radius ceiling, dry-run modes, writes per target, timeout); the implementation (the
 * request, or the script as read-only text with its test and coverage); the effective risk
 * class and blast radius; the playbooks and automation rules that use it; recent runs as
 * counts by status (never a target, a parameter or a work item).
 */
export function ActionPage(props: { connectorId?: string; actionId?: string } = {}) {
  const t = useT();
  const params: Record<string, unknown> = useParams({ strict: false });
  const connectorId = connectorIdOf(props.connectorId ?? params.connectorId);
  const actionId = actionIdOf(props.actionId ?? params.actionId);
  const embedded = useEmbedded();
  return (
    <div className={styles.page}>
      {connectorId !== undefined && !embedded ? (
        <p>
          <Link to={connectorRoutePaths.connector} params={{ connectorId }}>
            {t("connectors.back.connector", { id: connectorId })}
          </Link>
        </p>
      ) : null}
      <ConnectorGate>
        {() =>
          connectorId !== undefined && actionId !== undefined ? (
            <ActionDetail connectorId={connectorId} actionId={actionId} />
          ) : (
            <>
              <PageTitle className={styles.h1}>{t("connectors.page.title")}</PageTitle>
              <p role="alert" className={styles.notice}>
                {t("connectors.error.notFound")}
              </p>
            </>
          )
        }
      </ConnectorGate>
    </div>
  );
}
