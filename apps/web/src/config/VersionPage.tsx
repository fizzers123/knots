import { useQuery } from "@tanstack/react-query";
import { Link, useParams } from "@tanstack/react-router";
import type { ConfigDomainId } from "@vibesoar/contracts-ts";
import { useId, useState } from "react";

import { DateTime } from "../findings/shared";
import type { SessionUser } from "../findings/sharedApi";
import { useT } from "../i18n";
import { meQueryOptions } from "../ticket/queries";
import { Button, buttonClassName, DataTable, Window } from "../ui";
import { mayApproveOwner, mayMarkDegraded, mayReadEvidence, type ConfigAccess } from "./access";
import {
  domainsQueryOptions,
  gateQueryOptions,
  impactQueryOptions,
  shadowQueryOptions,
  testRunsQueryOptions,
  useStartTestRun,
  versionQueryOptions,
  type ConfigVersion,
  type ConfigVersionDetail,
  type PromotionGate,
} from "./api";
import styles from "./Config.module.css";
import { DegradeDialog, DeployDialog, OwnerApproveDialog, PromoteDialog } from "./dialogs";
import {
  blockingChecks,
  emergencyPossible,
  ownStake,
  reviewableShadow,
  rollbackTarget,
  versionSteps,
} from "./lifecycle";
import {
  BreakGlassBanner,
  ConfigGate,
  ConfigPageHeader,
  ErrorNotice,
  FullHash,
  GateChecklist,
  JustificationText,
  Loading,
  ReadFailed,
  VersionStatus,
} from "./parts";
import { configRoutePaths, parseDomain, parseVersion } from "./paths";
import { RollbackDialog } from "./RollbackDialog";
import { ShadowChart } from "./ShadowChart";

interface Blocker {
  key: string;
  params?: Readonly<Record<string, string | number>>;
}

/** Why a step is not available; each reason once, read out with its button. */
function BlockerList({ id, blockers }: { id: string; blockers: readonly Blocker[] }) {
  const t = useT();
  const keys = [...new Set(blockers.map((blocker) => blocker.key))];
  if (keys.length === 0) return null;
  return (
    <ul id={id} className={styles.blockers}>
      {keys.map((key) => (
        <li key={key}>{t(key, blockers.find((blocker) => blocker.key === key)?.params)}</li>
      ))}
    </ul>
  );
}

function Facts({ version }: { version: ConfigVersion }) {
  const t = useT();
  return (
    <Window id="config-version.facts" title={t("config.version.facts")} icon="summary">
      <FactList version={version} />
    </Window>
  );
}

function FactList({ version }: { version: ConfigVersion }) {
  const t = useT();
  return (
    <dl className={styles.facts}>
      <dt>{t("config.version.status")}</dt>
      <dd>
        <VersionStatus status={version.status} />
      </dd>
      <dt>{t("config.version.origin")}</dt>
      <dd>{t(`config.origin.${version.origin ?? "commit"}`)}</dd>
      <dt>{t("config.version.author")}</dt>
      <dd>{version.authorId}</dd>
      <dt>{t("config.version.contributors")}</dt>
      <dd>{(version.contributorIds ?? []).join(", ") || t("config.none")}</dd>
      <dt>{t("config.version.committed")}</dt>
      <dd>
        <DateTime iso={version.committedAt} />
      </dd>
      <dt>{t("config.version.deployed")}</dt>
      <dd>
        {version.deployedBy != null
          ? t("config.version.byWhom", { user: version.deployedBy })
          : t("config.none")}{" "}
        <DateTime iso={version.deployedAt} />
      </dd>
      <dt>{t("config.version.justification")}</dt>
      <dd>
        <JustificationText text={version.justification} />
      </dd>
      <dt>{t("config.version.promoted")}</dt>
      <dd>
        {version.promotedBy != null
          ? t("config.version.byWhom", { user: version.promotedBy })
          : t("config.none")}{" "}
        <DateTime iso={version.promotedAt} />
      </dd>
      {version.restorePrevious != null ? (
        <>
          <dt>{t("config.version.restorePrevious")}</dt>
          <dd>{t(`config.promote.restore.${version.restorePrevious}`)}</dd>
        </>
      ) : null}
      {version.degradedAt != null ? (
        <>
          <dt>{t("config.version.degraded")}</dt>
          <dd>
            <DateTime iso={version.degradedAt} />
          </dd>
        </>
      ) : null}
      {version.emergency === true ? (
        <>
          <dt>{t("config.version.emergency")}</dt>
          <dd>{t("config.version.emergency.yes")}</dd>
        </>
      ) : null}
      <dt>{t("config.version.commit")}</dt>
      <dd>
        <FullHash value={version.commitSha} />
      </dd>
      <dt>{t("config.version.contentHash")}</dt>
      <dd>
        <FullHash value={version.contentSha256} />
      </dd>
      <dt>{t("config.version.compiledHash")}</dt>
      <dd>
        <FullHash value={version.compiledSha256} />
      </dd>
    </dl>
  );
}

function Checks({ detail }: { detail: ConfigVersionDetail }) {
  const t = useT();
  const checks = detail.checks ?? [];
  return (
    <Window id="config-version.checks" title={t("config.checks.title")} icon="seal">
      {checks.length === 0 ? <p className={styles.muted}>{t("config.checks.none")}</p> : null}
      <ul className={styles.checklist}>
        {checks.map((check) => (
          <li
            key={check.kind}
            className={styles.check}
            data-outcome={check.passed ? "passed" : "failed"}
          >
            <span className={styles.checkMark} aria-hidden="true">
              {check.passed ? "✓" : "✗"}
            </span>
            <div className={styles.checkBody}>
              <p className={styles.checkTitle}>{t(`config.checks.kind.${check.kind}`)}</p>
              <p className={styles.checkOutcome}>
                {t(check.passed ? "config.checks.passed" : "config.checks.failed", {
                  count: check.failureCount ?? 0,
                })}{" "}
                <DateTime iso={check.checkedAt} />
              </p>
              {(check.failures ?? []).length > 0 ? (
                <ul className={styles.list}>
                  {(check.failures ?? []).map((failure, index) => (
                    <li key={index} className={styles.failureText}>
                      <code className={styles.mono}>{failure.path ?? failure.caseId}</code>{" "}
                      {t("config.checks.reason", { reason: failure.reason })}
                      {failure.guardrail != null
                        ? ` ${t("config.checks.guardrail", { id: failure.guardrail })}`
                        : ""}
                    </li>
                  ))}
                </ul>
              ) : null}
            </div>
          </li>
        ))}
      </ul>
    </Window>
  );
}

function Suites({
  domain,
  version,
  manage,
}: {
  domain: ConfigDomainId;
  version: ConfigVersion;
  manage: boolean;
}) {
  const t = useT();
  const runs = useQuery(testRunsQueryOptions(domain, version.version));
  const start = useStartTestRun();
  const compiled = version.compiledSha256 ?? undefined;
  return (
    <Window
      id="config-version.suites"
      title={t("config.suites.title")}
      icon="rule"
      actions={
        manage && compiled !== undefined ? (
          <Button
            disabled={start.isPending}
            onClick={() =>
              start.mutate({ domain, version: version.version, compiledSha256: compiled })
            }
          >
            {start.isPending ? t("config.suites.running") : t("config.suites.run")}
          </Button>
        ) : undefined
      }
    >
      <p className={styles.muted}>{t("config.suites.intro")}</p>
      {start.isError ? <ErrorNotice error={start.error} /> : null}
      {runs.isPending ? <Loading /> : null}
      {runs.isError ? <ErrorNotice error={runs.error} /> : null}
      {runs.data !== undefined && runs.data.length === 0 ? (
        <p className={styles.muted}>{t("config.suites.none")}</p>
      ) : null}
      {runs.data !== undefined && runs.data.length > 0 ? (
        <DataTable label={t("config.suites.caption")}>
          <thead>
            <tr>
              <th scope="col">{t("config.suites.started")}</th>
              <th scope="col">{t("config.suites.environment")}</th>
              <th scope="col">{t("config.suites.status")}</th>
              <th scope="col">{t("config.suites.guardrails")}</th>
              <th scope="col">{t("config.suites.cases")}</th>
              <th scope="col">{t("config.suites.caseIds")}</th>
            </tr>
          </thead>
          <tbody>
            {runs.data.map((run) => (
              <tr key={run.id}>
                <td>
                  <DateTime iso={run.startedAt} />
                </td>
                <td>{t(`config.suites.environment.${run.environment}`)}</td>
                <td>{t(`config.suites.status.${run.status}`)}</td>
                <td>
                  {t("config.suites.guardrailCounts", {
                    decisions: run.guardrailDecisions ?? 0,
                    failures: run.guardrailFailures ?? 0,
                  })}
                </td>
                <td>
                  {t("config.suites.caseCounts", {
                    passed: run.casesPassed ?? 0,
                    total: run.casesTotal ?? 0,
                    failed: run.casesFailed ?? 0,
                  })}
                </td>
                <td>
                  {[
                    ["failed", run.failedCaseIds],
                    ["removed", run.removedCaseIds],
                    ["changed", run.changedCaseIds],
                  ].map(([kind, ids]) =>
                    Array.isArray(ids) && ids.length > 0 ? (
                      <p key={String(kind)} className={styles.mono}>
                        {t(`config.suites.ids.${String(kind)}`, { ids: ids.join(", ") })}
                      </p>
                    ) : null,
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </DataTable>
      ) : null}
    </Window>
  );
}

function ActionButton({
  label,
  blockers,
  ready,
  onClick,
}: {
  label: string;
  blockers: readonly Blocker[];
  ready: boolean;
  onClick: () => void;
}) {
  const id = useId();
  const blocked = blockers.length > 0;
  return (
    <div className={styles.action}>
      <Button
        variant="primary"
        disabled={blocked || !ready}
        aria-describedby={blocked ? id : undefined}
        onClick={onClick}
      >
        {label}
      </Button>
      <BlockerList id={id} blockers={blockers} />
    </div>
  );
}

type DialogKind = "deploy" | "owner" | "promote" | "degrade" | "rollback";

/**
 * The gate asks for the owner team on any gain and on a changed case expectation
 * (CF-T4), so a narrowing whose access suite changed is approved like a gain.
 */
function gateAsksForOwnerApproval(gate: PromotionGate | undefined): boolean {
  return (
    gate?.checks.some(
      (check) => check.name === "owner_approval" && !check.passed && check.waived !== true,
    ) === true
  );
}

function Steps({
  domain,
  version,
  access,
  user,
}: {
  domain: ConfigDomainId;
  version: ConfigVersion;
  access: Exclude<ConfigAccess, "none">;
  user: SessionUser;
}) {
  const t = useT();
  const [dialog, setDialog] = useState<DialogKind | null>(null);
  const steps = versionSteps(version);
  const inTest = version.status === "in_test";
  const domains = useQuery(domainsQueryOptions);
  const gate = useQuery({ ...gateQueryOptions(domain, version.version), enabled: inTest });
  const impact = useQuery({ ...impactQueryOptions(domain, version.version), enabled: inTest });
  const shadow = useQuery({ ...shadowQueryOptions(domain, version.version), enabled: inTest });
  const current = domains.data?.find((entry) => entry.domain === domain);
  const reviewed = reviewableShadow(shadow.data ?? [], current?.prod?.version);
  const manage = access === "manage";
  const stake = ownStake(version, user.id);

  const deployBlockers: Blocker[] = [];
  if (!steps.deploy) deployBlockers.push({ key: "config.blocker.notValidated" });

  const ownerBlockers: Blocker[] = [];
  if (!steps.approveOwner && !gateAsksForOwnerApproval(gate.data)) {
    ownerBlockers.push({ key: "config.blocker.noGain" });
  }
  if (stake !== undefined) ownerBlockers.push({ key: "config.refusal.owner_is_author" });
  if (impact.isError) ownerBlockers.push({ key: "config.blocker.impactUnavailable" });

  const promoteBlockers: Blocker[] = [];
  if (!inTest) promoteBlockers.push({ key: "config.blocker.notInTest" });
  if (inTest && gate.isError) promoteBlockers.push({ key: "config.blocker.gateUnavailable" });
  if (inTest && impact.isError) promoteBlockers.push({ key: "config.blocker.impactUnavailable" });
  if (gate.data !== undefined) {
    for (const check of blockingChecks(gate.data, emergencyPossible(impact.data))) {
      promoteBlockers.push({
        key: check.refusal != null ? `config.refusal.${check.refusal}` : "config.gate.refused",
      });
    }
  }

  const degradeBlockers: Blocker[] = steps.markDegraded
    ? []
    : [{ key: "config.blocker.notInProd" }];
  const target = current === undefined ? undefined : rollbackTarget(current);
  const canRollback = manage && target !== undefined && target.from === version.version;
  const showOwner = mayApproveOwner(user.roles) && inTest;

  return (
    <Window id="config-version.steps" title={t("config.steps.title")} icon="steps" initiallyActive>
      <p className={styles.muted}>{t("config.steps.intro")}</p>
      {inTest && gate.data !== undefined ? <GateChecklist gate={gate.data} /> : null}
      {inTest && gate.isPending ? <Loading /> : null}
      <div className={styles.actions}>
        {manage ? (
          <ActionButton
            label={t("config.deploy.action")}
            blockers={deployBlockers}
            ready
            onClick={() => setDialog("deploy")}
          />
        ) : null}
        {showOwner ? (
          <ActionButton
            label={t("config.owner.action")}
            blockers={ownerBlockers}
            ready={impact.isSuccess}
            onClick={() => setDialog("owner")}
          />
        ) : null}
        {manage ? (
          <ActionButton
            label={t("config.promote.action")}
            blockers={promoteBlockers}
            ready={!inTest || (gate.isSuccess && impact.isSuccess && !shadow.isPending)}
            onClick={() => setDialog("promote")}
          />
        ) : null}
        {mayMarkDegraded(user.roles) ? (
          <ActionButton
            label={t("config.degrade.action")}
            blockers={degradeBlockers}
            ready
            onClick={() => setDialog("degrade")}
          />
        ) : null}
        {canRollback ? (
          <ActionButton
            label={t("config.rollback.action")}
            blockers={[]}
            ready
            onClick={() => setDialog("rollback")}
          />
        ) : null}
      </div>
      {!manage && !showOwner && !mayMarkDegraded(user.roles) ? (
        <p className={styles.notice}>{t("config.readOnly")}</p>
      ) : null}
      {dialog === "deploy" ? (
        <DeployDialog domain={domain} version={version} onClose={() => setDialog(null)} />
      ) : null}
      {dialog === "owner" && impact.data !== undefined ? (
        <OwnerApproveDialog
          domain={domain}
          version={version}
          impact={impact.data}
          onClose={() => setDialog(null)}
        />
      ) : null}
      {dialog === "promote" && gate.data !== undefined && impact.data !== undefined ? (
        <PromoteDialog
          domain={domain}
          version={version}
          gate={gate.data}
          impact={impact.data}
          reviewedShadow={reviewed}
          onClose={() => setDialog(null)}
        />
      ) : null}
      {dialog === "degrade" ? (
        <DegradeDialog domain={domain} version={version} onClose={() => setDialog(null)} />
      ) : null}
      {dialog === "rollback" && target !== undefined ? (
        <RollbackDialog domain={domain} target={target} onClose={() => setDialog(null)} />
      ) : null}
    </Window>
  );
}

function Documents({ detail }: { detail: ConfigVersionDetail }) {
  const t = useT();
  const documents = detail.documents ?? [];
  return (
    <Window id="config-version.documents" title={t("config.documents.title")} icon="code">
      <p className={styles.muted}>{t("config.documents.intro")}</p>
      {documents.length === 0 ? <p className={styles.muted}>{t("config.documents.none")}</p> : null}
      {documents.map((document) => (
        <details key={document.path}>
          <summary className={styles.mono}>{document.path}</summary>
          <p className={styles.muted}>
            {t("config.documents.hash")} <FullHash value={document.sha256} />
          </p>
          <pre className={styles.pre}>
            <code>{document.text}</code>
          </pre>
        </details>
      ))}
    </Window>
  );
}

function VersionDetail({
  domain,
  number,
  access,
  user,
}: {
  domain: ConfigDomainId;
  number: number;
  access: Exclude<ConfigAccess, "none">;
  user: SessionUser;
}) {
  const detail = useQuery(versionQueryOptions(domain, number));
  if (detail.isPending) return <Loading />;
  if (detail.isError) return <ReadFailed error={detail.error} access={access} />;
  const version = detail.data.version;
  return (
    <>
      <BreakGlassBanner domain={domain} roles={user.roles} />
      <div className={styles.columns}>
        <div className={styles.stack}>
          <Facts version={version} />
          <Checks detail={detail.data} />
        </div>
        <Steps domain={domain} version={version} access={access} user={user} />
      </div>
      <Suites domain={domain} version={version} manage={access === "manage"} />
      {version.status !== "draft" &&
      version.status !== "invalid" &&
      version.status !== "validated" ? (
        <ShadowChart domain={domain} version={number} />
      ) : null}
      <Documents detail={detail.data} />
    </>
  );
}

/**
 * The version's status chip and its other pages (diff, impact report, simulation,
 * evidence) for the page header. It reads the version the page's gate fetched and renders
 * nothing before: it never asks the API itself.
 */
function useVersionHeader(domain: ConfigDomainId, number: number) {
  const t = useT();
  const me = useQuery({ ...meQueryOptions, enabled: false });
  const detail = useQuery({ ...versionQueryOptions(domain, number), enabled: false });
  const version = detail.data?.version;
  const roles = me.data?.user.roles ?? [];
  if (version === undefined) return { chips: undefined, actions: undefined };
  const params = { domain, version: String(number) };
  const link = buttonClassName();
  return {
    chips: <VersionStatus status={version.status} />,
    actions: (
      <>
        {version.status !== "draft" && version.status !== "invalid" ? (
          <Link className={link} to={configRoutePaths.diff} params={params}>
            {t("config.nav.diff")}
          </Link>
        ) : null}
        {version.wider != null || version.status === "in_test" ? (
          <Link className={link} to={configRoutePaths.impact} params={params}>
            {t("config.nav.impact")}
          </Link>
        ) : null}
        <Link className={link} to={configRoutePaths.simulation} params={{ domain }}>
          {t("config.nav.simulation")}
        </Link>
        {mayReadEvidence(roles) ? (
          <Link className={link} to={configRoutePaths.evidence} params={params}>
            {t("config.nav.evidence")}
          </Link>
        ) : null}
      </>
    ),
  };
}

function VersionHeader({ domain, number }: { domain: ConfigDomainId; number: number }) {
  const t = useT();
  const { chips, actions } = useVersionHeader(domain, number);
  const name = t(`config.domain.${domain}`);
  return (
    <ConfigPageHeader
      trail={[{ label: name }, { label: t("config.crumb.version", { version: number }) }]}
      title={t("config.version.title", { domain: name, version: number })}
      chips={chips}
      actions={actions}
    />
  );
}

/**
 * /admin/access-config/$domain/versions/$version: one version as a reviewer reads it. Its
 * facts and hashes, the justification (text only), the validation checks with schema
 * paths and case ids, both suites (guardrails in code, the bank's access suite), the
 * shadow evaluation chart, the promotion gate for the caller, and the steps the caller may
 * take: deploy to TEST, owner approval, promote, mark degraded, roll back. Workstation
 * look (RD-025, ADR 0020): a page header with the breadcrumb of the sidebar and the
 * version's pages as its actions, and each part a window.
 */
export function VersionPage() {
  const t = useT();
  const params: Record<string, unknown> = useParams({ strict: false });
  const domain = parseDomain(params.domain);
  const number = parseVersion(params.version);
  return (
    <div className={styles.page}>
      {domain !== undefined && number !== undefined ? (
        <VersionHeader domain={domain} number={number} />
      ) : (
        <ConfigPageHeader trail={[]} title={t("config.page.title")} />
      )}
      <ConfigGate>
        {(access, user) =>
          domain !== undefined && number !== undefined ? (
            <VersionDetail domain={domain} number={number} access={access} user={user} />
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
