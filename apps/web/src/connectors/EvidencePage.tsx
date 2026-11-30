import { useQuery } from "@tanstack/react-query";
import { Link, useParams } from "@tanstack/react-router";
import { useId, type ReactNode } from "react";

import { DateTime } from "../findings/shared";
import { useT } from "../i18n";
import { evidenceQueryOptions, type ConnectorEvidence } from "./api";
import { StructuralDiff, TextDiff } from "./Diff";
import { GateChecklist } from "./Gate";
import {
  ConnectorGate,
  ErrorNotice,
  FullHash,
  Loading,
  PlainText,
  VersionStatus,
  styles,
} from "./parts";
import { connectorIdOf, connectorRoutePaths, versionOf } from "./paths";
import { ChecksList, ScenarioRunsTable, ShadowRunsTable, TestRunsTable } from "./Runs";
import { PageTitle, useEmbedded } from "../capabilities/embed";

function Section({ title, children }: { title: string; children: ReactNode }) {
  const headingId = useId();
  return (
    <section className={styles.panel} aria-labelledby={headingId}>
      <h2 id={headingId} className={styles.h2}>
        {title}
      </h2>
      {children}
    </section>
  );
}

/** Saves the bundle as JSON in the browser; nothing leaves the page. */
function DownloadButton({ evidence }: { evidence: ConnectorEvidence }) {
  const t = useT();
  const download = () => {
    if (typeof URL.createObjectURL !== "function") return;
    const blob = new Blob([JSON.stringify(evidence, null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const anchor = document.createElement("a");
    anchor.href = url;
    anchor.download = `connector-evidence-${evidence.version.connectorId}-v${String(evidence.version.version)}.json`;
    anchor.click();
    URL.revokeObjectURL(url);
  };
  return (
    <button type="button" className={styles.button} onClick={download}>
      {t("connectors.evidence.download")}
    </button>
  );
}

function Bundle({ evidence }: { evidence: ConnectorEvidence }) {
  const t = useT();
  const version = evidence.version;
  return (
    <>
      <p className={styles.muted}>
        {t("connectors.evidence.generated")} <DateTime iso={evidence.generatedAt} />
      </p>
      <div className={styles.toolbar}>
        <DownloadButton evidence={evidence} />
      </div>
      <Section title={t("connectors.evidence.versionTitle")}>
        <dl className={styles.facts}>
          <dt>{t("connectors.version.status")}</dt>
          <dd>
            <VersionStatus status={version.status} />
          </dd>
          <dt>{t("connectors.version.commit")}</dt>
          <dd>
            {version.commitSha == null ? (
              t("connectors.origin.baseline")
            ) : (
              <FullHash value={version.commitSha} />
            )}
          </dd>
          <dt>{t("connectors.version.contentHash")}</dt>
          <dd>
            <FullHash value={version.contentSha256} />
          </dd>
          <dt>{t("connectors.version.author")}</dt>
          <dd>{version.authorId}</dd>
          <dt>{t("connectors.version.deployed")}</dt>
          <dd>{version.deployedBy ?? t("connectors.none")}</dd>
          <dt>{t("connectors.version.promoted")}</dt>
          <dd>{version.promotedBy ?? t("connectors.none")}</dd>
          <dt>{t("connectors.version.justification")}</dt>
          <dd data-fact="justification">
            <PlainText value={evidence.justification ?? version.justification} />
          </dd>
        </dl>
      </Section>
      <Section title={t("connectors.diff.title")}>
        {evidence.diff == null ? (
          <p className={styles.muted}>{t("connectors.evidence.noDiff")}</p>
        ) : (
          <>
            <h3 className={styles.h3}>{t("connectors.diff.structural")}</h3>
            <StructuralDiff diff={evidence.diff} />
            <h3 className={styles.h3}>{t("connectors.diff.text")}</h3>
            <TextDiff diff={evidence.diff} />
          </>
        )}
      </Section>
      <Section title={t("connectors.checks.title")}>
        <ChecksList checks={evidence.checks ?? []} />
      </Section>
      <Section title={t("connectors.tests.runsTitle")}>
        <TestRunsTable runs={evidence.testRuns ?? []} />
      </Section>
      <Section title={t("connectors.scenarios.title")}>
        <ScenarioRunsTable runs={evidence.scenarioRuns ?? []} />
      </Section>
      <Section title={t("connectors.shadow.title")}>
        <ShadowRunsTable runs={evidence.shadowRuns ?? []} />
      </Section>
      <Section title={t("connectors.evidence.approvalsTitle")}>
        {(evidence.approvals ?? []).length === 0 ? (
          <p className={styles.muted}>{t("connectors.none")}</p>
        ) : (
          <ul className={styles.list}>
            {(evidence.approvals ?? []).map((approval, index) => (
              <li key={index}>
                {t("connectors.evidence.approval", {
                  approver: approval.approverId ?? "",
                  decision: t(`connectors.decision.${approval.decision ?? "approve"}`),
                })}{" "}
                <DateTime iso={approval.decidedAt} />
              </li>
            ))}
          </ul>
        )}
      </Section>
      <Section title={t("connectors.gate.title")}>
        {evidence.gate == null ? (
          <p className={styles.muted}>{t("connectors.evidence.noGate")}</p>
        ) : (
          <GateChecklist gate={evidence.gate} />
        )}
      </Section>
      <Section title={t("connectors.evidence.activationsTitle")}>
        {(evidence.activations ?? []).length === 0 ? (
          <p className={styles.muted}>{t("connectors.none")}</p>
        ) : (
          <ul className={styles.list}>
            {(evidence.activations ?? []).map((activation) => (
              <li key={activation.id}>
                {t("connectors.evidence.activation", {
                  kind: t(`connectors.activation.${activation.kind}`),
                  by: activation.activatedBy,
                  from: activation.fromVersion ?? "",
                })}{" "}
                <DateTime iso={activation.activatedAt} />
              </li>
            ))}
          </ul>
        )}
      </Section>
      <Section title={t("connectors.evidence.loadsTitle")}>
        {(evidence.loads ?? []).length === 0 ? (
          <p className={styles.muted}>{t("connectors.none")}</p>
        ) : (
          <ul className={styles.list}>
            {(evidence.loads ?? []).map((load) => (
              <li key={`${load.processInstance}:${load.loadedAt}`}>
                <code className={styles.mono}>{load.processInstance}</code>{" "}
                {t(`connectors.load.${load.status}`)} <DateTime iso={load.loadedAt} />
              </li>
            ))}
          </ul>
        )}
      </Section>
      <Section title={t("connectors.evidence.canariesTitle")}>
        <p>{t("connectors.evidence.canaries", { count: (evidence.canaryRunIds ?? []).length })}</p>
      </Section>
    </>
  );
}

function Evidence({ connectorId, number }: { connectorId: string; number: number }) {
  const t = useT();
  const evidence = useQuery(evidenceQueryOptions(connectorId, number));
  return (
    <>
      <PageTitle className={styles.h1}>
        {t("connectors.evidence.title", { id: connectorId, version: number })}
      </PageTitle>
      <p className={styles.notice}>{t("connectors.evidence.audited")}</p>
      {evidence.isPending ? <Loading /> : null}
      {evidence.isError ? <ErrorNotice error={evidence.error} /> : null}
      {evidence.data !== undefined ? <Bundle evidence={evidence.data} /> : null}
    </>
  );
}

/**
 * /admin/connectors/$connectorId/versions/$version/evidence: the evidence bundle of one
 * version for internal audit (ADR 0018 section 5, step 11): commit and author, the
 * structural diff, the checks, test, scenario and shadow runs, the approvals with their
 * times, the gate as the promoter passed it, the justification, the activations, the
 * processes that loaded it and the canaries. Reading it is audited
 * (`connector.evidence_read`), so it is fetched only on this page. Auditors and platform
 * admins; read only.
 */
export function EvidencePage(props: { connectorId?: string; version?: number } = {}) {
  const t = useT();
  const params: Record<string, unknown> = useParams({ strict: false });
  const connectorId = connectorIdOf(props.connectorId ?? params.connectorId);
  const number = versionOf(props.version ?? params.version);
  const embedded = useEmbedded();
  return (
    <div className={styles.page}>
      {connectorId !== undefined && number !== undefined && !embedded ? (
        <p>
          <Link to={connectorRoutePaths.version} params={{ connectorId, version: String(number) }}>
            {t("connectors.back.version", { version: number })}
          </Link>
        </p>
      ) : null}
      <ConnectorGate>
        {(access) =>
          !access.evidence ? (
            <p role="alert" className={styles.notice}>
              {t("connectors.evidence.forbidden")}
            </p>
          ) : connectorId !== undefined && number !== undefined ? (
            <Evidence connectorId={connectorId} number={number} />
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
