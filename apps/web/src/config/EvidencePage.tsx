import { useQuery } from "@tanstack/react-query";
import { useParams } from "@tanstack/react-router";
import type { ConfigDomainId } from "@vibesoar/contracts-ts";
import type { ReactNode } from "react";

import { DateTime } from "../findings/shared";
import type { SessionUser } from "../findings/sharedApi";
import { useT } from "../i18n";
import { buttonClassName, Window, type WindowIconKind } from "../ui";
import { mayReadEvidence } from "./access";
import { evidenceExportUrl, evidenceQueryOptions, type ConfigEvidence } from "./api";
import styles from "./Config.module.css";
import { ImpactSummary } from "./ImpactPage";
import { shadowTotals } from "./lifecycle";
import {
  activationText,
  ConfigGate,
  ConfigPageHeader,
  ErrorNotice,
  FullHash,
  GateChecklist,
  JustificationText,
  Loading,
  ShortSha,
  VersionStatus,
} from "./parts";
import { parseDomain, parseVersion, versionHref } from "./paths";

/** One part of the bundle as a window; `id` is the part's fixed name, never a record value. */
function Section({
  id,
  title,
  icon,
  children,
}: {
  id: string;
  title: string;
  icon: WindowIconKind;
  children: ReactNode;
}) {
  return (
    <Window id={`config-evidence.${id}`} title={title} icon={icon}>
      {children}
    </Window>
  );
}

function Exports({ domain, version }: { domain: ConfigDomainId; version: number }) {
  const t = useT();
  const name = `knots-config-${domain}-v${String(version)}`;
  return (
    <ul className={styles.nav}>
      <li>
        <a
          className={buttonClassName()}
          href={evidenceExportUrl(domain, version, "json")}
          download={`${name}.json`}
        >
          {t("config.evidence.export.json")}
        </a>
      </li>
      <li>
        <a
          className={buttonClassName()}
          href={evidenceExportUrl(domain, version, "markdown")}
          download={`${name}.md`}
        >
          {t("config.evidence.export.markdown")}
        </a>
      </li>
      <li>
        <a
          className={buttonClassName()}
          href={evidenceExportUrl(domain, version, "html")}
          target="_blank"
          rel="noopener noreferrer"
        >
          {t("config.evidence.export.html")}
        </a>
      </li>
    </ul>
  );
}

function Bundle({ evidence }: { evidence: ConfigEvidence }) {
  const t = useT();
  const v = evidence.version;
  const approvals = evidence.approvals ?? [];
  const activations = evidence.activations ?? [];
  const loads = evidence.loads ?? [];
  const runs = evidence.accessTestRuns ?? [];
  const shadow = evidence.shadowEvaluations ?? [];
  const totals = shadowTotals(shadow);
  return (
    <>
      <Section id="version" title={t("config.evidence.version")} icon="seal">
        <dl className={styles.facts}>
          <dt>{t("config.version.status")}</dt>
          <dd>
            <VersionStatus status={v.status} />
          </dd>
          <dt>{t("config.version.commit")}</dt>
          <dd>
            <ShortSha sha={v.commitSha} />
          </dd>
          <dt>{t("config.version.author")}</dt>
          <dd>{v.authorId}</dd>
          <dt>{t("config.version.deployed")}</dt>
          <dd>
            {v.deployedBy ?? t("config.none")} <DateTime iso={v.deployedAt} />
          </dd>
          <dt>{t("config.version.promoted")}</dt>
          <dd>
            {v.promotedBy ?? t("config.none")} <DateTime iso={v.promotedAt} />
          </dd>
          <dt>{t("config.version.justification")}</dt>
          <dd>
            <JustificationText text={evidence.justification ?? v.justification} />
          </dd>
          <dt>{t("config.version.compiledHash")}</dt>
          <dd>
            <FullHash value={v.compiledSha256} />
          </dd>
          <dt>{t("config.evidence.generated")}</dt>
          <dd>
            <DateTime iso={evidence.generatedAt} />
          </dd>
        </dl>
      </Section>
      <Section id="diff" title={t("config.evidence.diff")} icon="layers">
        <p>
          {evidence.diff != null
            ? t("config.evidence.diffLines", {
                count: (evidence.diff.lines ?? []).length,
                against: evidence.diff.againstVersion,
              })
            : t("config.none")}
        </p>
      </Section>
      <Section id="checks" title={t("config.checks.title")} icon="list">
        <ul className={styles.list}>
          {(evidence.checks ?? []).map((check) => (
            <li key={check.kind}>
              {t("config.evidence.checkLine", {
                kind: t(`config.checks.kind.${check.kind}`),
                result: t(check.passed ? "config.checks.passed" : "config.checks.failed", {
                  count: check.failureCount ?? 0,
                }),
              })}
            </li>
          ))}
        </ul>
        <p>{t("config.evidence.runs", { count: runs.length })}</p>
      </Section>
      <Section id="impact" title={t("config.impact.titleShort")} icon="key">
        {evidence.impact != null ? (
          <ImpactSummary impact={evidence.impact} />
        ) : (
          <p>{t("config.none")}</p>
        )}
      </Section>
      <Section id="shadow" title={t("config.shadow.title")} icon="chart">
        <p>
          {t("config.promote.shadow", {
            count: shadow.length,
            decisions: totals.decisions,
            same: totals.same,
            allowed: totals.newlyAllowed,
            denied: totals.newlyDenied,
          })}
        </p>
      </Section>
      <Section id="approvals" title={t("config.evidence.approvals")} icon="decide">
        {approvals.length === 0 ? <p>{t("config.none")}</p> : null}
        <ul className={styles.list}>
          {approvals.map((approval, index) => (
            <li key={index}>
              {t("config.evidence.approval", {
                approver: approval.approverId ?? "",
                decision: approval.decision ?? "",
              })}{" "}
              <DateTime iso={approval.decidedAt} />
              {approval.note != null && approval.note !== "" ? (
                <span className={styles.text}>{` — ${approval.note}`}</span>
              ) : null}
            </li>
          ))}
        </ul>
      </Section>
      {evidence.gate != null ? (
        <Section id="gate" title={t("config.evidence.gate")} icon="steps">
          <GateChecklist gate={evidence.gate} />
        </Section>
      ) : null}
      <Section id="activations" title={t("config.evidence.activations")} icon="history">
        {activations.length === 0 ? <p>{t("config.none")}</p> : null}
        <ul className={styles.list}>
          {activations.map((activation) => (
            <li key={activation.id}>
              {activationText(activation, t)} <DateTime iso={activation.activatedAt} />
            </li>
          ))}
        </ul>
      </Section>
      <Section id="loads" title={t("config.evidence.loads")} icon="plug">
        {loads.length === 0 ? <p>{t("config.none")}</p> : null}
        <ul className={styles.list}>
          {loads.map((load) => (
            <li key={load.processInstance}>
              <span className={styles.mono}>{load.processInstance}</span>{" "}
              {t(`config.loads.status.${load.status}`)} <DateTime iso={load.loadedAt} />
            </li>
          ))}
        </ul>
      </Section>
    </>
  );
}

function Evidence({
  domain,
  number,
  user,
}: {
  domain: ConfigDomainId;
  number: number;
  user: SessionUser;
}) {
  const t = useT();
  const allowed = mayReadEvidence(user.roles);
  const evidence = useQuery({ ...evidenceQueryOptions(domain, number), enabled: allowed });
  if (!allowed) {
    return (
      <p role="alert" className={styles.notice}>
        {t("config.evidence.forbidden")}
      </p>
    );
  }
  return (
    <>
      <p className={styles.muted}>{t("config.evidence.intro")}</p>
      <Exports domain={domain} version={number} />
      {evidence.isPending ? <Loading /> : null}
      {evidence.isError ? <ErrorNotice error={evidence.error} /> : null}
      {evidence.data !== undefined ? <Bundle evidence={evidence.data} /> : null}
    </>
  );
}

/**
 * /admin/access-config/$domain/versions/$version/evidence: the evidence bundle of one
 * version for internal audit (CF-024; auditors and platform admins, every read audited).
 * The version and its justification, the checks, both suites' runs, the impact totals and
 * hash, the shadow evaluations, the owner approvals, the gate as the promoter passed it,
 * the activations and the processes that loaded it. Ids, hashes, counts and reason codes
 * only; free text (the justification, notes) as text. Exports as JSON, markdown or the
 * sanitized printable page. Workstation look (RD-025): a page header with the breadcrumb
 * of the sidebar, each part of the bundle a window.
 */
export function EvidencePage() {
  const t = useT();
  const params: Record<string, unknown> = useParams({ strict: false });
  const domain = parseDomain(params.domain);
  const number = parseVersion(params.version);
  return (
    <div className={styles.page}>
      <ConfigPageHeader
        trail={
          domain !== undefined && number !== undefined
            ? [
                { label: t(`config.domain.${domain}`) },
                {
                  label: t("config.crumb.version", { version: number }),
                  href: versionHref(domain, number),
                },
                { label: t("config.nav.evidence") },
              ]
            : [{ label: t("config.nav.evidence") }]
        }
        title={t("config.evidence.title", { version: number ?? 0 })}
      />
      <ConfigGate>
        {(_access, user) =>
          domain !== undefined && number !== undefined ? (
            <Evidence domain={domain} number={number} user={user} />
          ) : (
            <p role="alert" className={styles.notice}>
              {t("config.error.notFound")}
            </p>
          )
        }
      </ConfigGate>
    </div>
  );
}
