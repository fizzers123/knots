import { useQuery } from "@tanstack/react-query";
import { useState } from "react";

import { flowsQueryOptions } from "../flows/api";
import { useStartShadowRun } from "../flows/contentApi";
import { useLocale, useT } from "../i18n";
import { Button, Chip, DataTable, InAppLink, Warning, Window } from "../ui";
import {
  gateQueryOptions,
  notebookVersionQueryOptions,
  type Notebook,
  type NotebookGate,
  type NotebookGateCheck,
  type NotebookVersion,
} from "./api";
import styles from "./Capabilities.module.css";
import {
  DegradeDialog,
  DeployDialog,
  OwnerApproveDialog,
  PromoteDialog,
  RollbackDialog,
} from "./dialogs";
import { shortSha, utcTime } from "./format";
import { ErrorNotice, Loading, refusalKey, type CapabilityAccess } from "./parts";
import { fileName, notebookHref, type CapabilityName } from "./paths";
import { LintPanel } from "./lint";
import { ShadowWaiverPanel, WAIVER_KINDS } from "./waiver";
import { versionLabel } from "./windows";

/**
 * The kinds whose versions are a flow's (ND13): their shadow is a flow shadow run, started
 * by a second platform admin (LR-2: not the author or the deployer) on the flow that holds
 * the notebook's versions.
 */
const FLOW_KINDS: ReadonlySet<string> = new Set(["silver", "gold", "decide", "enrich"]);

/** The author `knots`: a KNOTS release, whose deployer is the first pair of eyes (NB-025). */
export const RELEASE_AUTHOR = "knots";

export function newestFirst(notebook: Notebook): NotebookVersion[] {
  return [...(notebook.versions ?? [])].sort((a, b) => b.version - a.version);
}

/** Why `userId` may not promote `version`, as catalog keys (the API checks it again). */
export function promoteBlockers(version: NotebookVersion, userId: string): string[] {
  const blockers: string[] = [];
  if (version.status !== "in_test") blockers.push("capabilities.blocker.notInTest");
  if (version.author === userId) blockers.push("capabilities.refusal.own_commit");
  if (version.deployedBy === userId) blockers.push("capabilities.refusal.own_deployment");
  return blockers;
}

/**
 * What a gate check found. AN-048: a waived read shadow reads "read shadow waived", with
 * both people, never "passed" alone. AN-071: the lint check counts blocking findings,
 * waived ones and warnings.
 */
function CheckEvidence({ check, gate }: { check: NotebookGateCheck; gate: NotebookGate }) {
  const t = useT();
  const parts: string[] = [];
  if (check.waived === true) parts.push(t(`capabilities.gate.waived.${check.name}`));
  if (check.waiver != null) {
    parts.push(
      t(check.passed ? "capabilities.gate.waiver" : "capabilities.gate.waiverStale", {
        requested: check.waiver.requestedBy,
        approved: check.waiver.approvedBy,
      }),
    );
  }
  if (check.shadowReviewed != null) {
    parts.push(
      t("capabilities.gate.shadowCount", {
        reviewed: check.shadowReviewed,
        required: check.shadowRequired ?? gate.shadowRequired ?? 3,
        kind: t(`capabilities.shadowKind.${gate.shadowKind}`),
      }),
    );
  }
  if ((check.shadowMissing ?? 0) > 0) {
    parts.push(t("capabilities.gate.shadowMissing", { count: check.shadowMissing ?? 0 }));
  }
  const failedTests = check.failedTestIds ?? [];
  if (failedTests.length > 0) {
    parts.push(t("capabilities.gate.failedTests", { tests: failedTests.join(", ") }));
  }
  const failedScenarios = check.scenarioIdsFailed ?? [];
  if (failedScenarios.length > 0) {
    parts.push(t("capabilities.gate.failedScenarios", { scenarios: failedScenarios.join(", ") }));
  }
  const missingScenarios = check.scenarioIdsMissing ?? [];
  if (missingScenarios.length > 0) {
    parts.push(t("capabilities.gate.missingScenarios", { scenarios: missingScenarios.join(", ") }));
  }
  const requests = check.requestNames ?? [];
  if (requests.length > 0) {
    parts.push(t("capabilities.gate.requests", { requests: requests.join(", ") }));
  }
  const dependencies = check.dependencies ?? [];
  if (dependencies.length > 0) {
    parts.push(t("capabilities.gate.dependencies", { count: dependencies.length }));
  }
  if (check.lint != null) {
    parts.push(
      t("capabilities.gate.lint", {
        blocking: check.lint.blocking,
        waived: check.lint.waived ?? 0,
        warnings: check.lint.warnings,
      }),
    );
  }
  if (parts.length === 0) return null;
  return <span className={styles.small}>{parts.join(" · ")}</span>;
}

/** The checklist of the kind's checks, in order, each with its translated refusal. */
export function GateChecklist({ gate }: { gate: NotebookGate }) {
  const t = useT();
  return (
    <section className={styles.gate} aria-labelledby={`gate-${String(gate.version)}`}>
      <h3 id={`gate-${String(gate.version)}`} className={styles.miniHeading}>
        {t("capabilities.gate.title")}
      </h3>
      <p className={gate.allowed ? styles.ok : undefined}>
        {gate.allowed ? t("capabilities.gate.allowed") : t("capabilities.gate.refused")}
      </p>
      <ol className={styles.checks}>
        {gate.checks.map((check) => (
          <li key={check.name} data-passed={check.passed}>
            <span aria-hidden="true">{check.passed ? "✓" : "✗"}</span>{" "}
            <span>{t(`capabilities.check.${check.name}`)}</span>{" "}
            <span className={styles.visuallyHiddenText}>
              {check.passed ? t("capabilities.gate.passed") : t("capabilities.gate.failed")}
            </span>
            {check.refusal == null ? null : (
              <span className={styles.refusal}>
                {t(refusalKey(check.refusal) ?? "capabilities.error.conflict")}
              </span>
            )}
            <CheckEvidence check={check} gate={gate} />
          </li>
        ))}
      </ol>
    </section>
  );
}

function Facts({ version }: { version: NotebookVersion }) {
  const t = useT();
  const locale = useLocale();
  const now = new Date();
  const report = version.testReport;
  return (
    <dl className={styles.facts}>
      <dt>{t("capabilities.version.commit")}</dt>
      {version.origin === "baseline" ? (
        <dd>{t("capabilities.version.shippedBaseline")}</dd>
      ) : (
        <dd className={styles.mono} title={version.commitSha}>
          {shortSha(version.commitSha)}
        </dd>
      )}
      <dt>{t("capabilities.version.author")}</dt>
      <dd>{version.author}</dd>
      {(version.assistedBy ?? []).length === 0 ? null : (
        <>
          <dt>{t("capabilities.version.assistance")}</dt>
          <dd data-fact="assisted">
            {(version.assistedBy ?? []).map((assistant) => (
              <Chip key={assistant} title={t("capabilities.version.assistedTitle")}>
                {t(`capabilities.version.assisted.${assistant}`)}
              </Chip>
            ))}
          </dd>
        </>
      )}
      {version.deployedBy == null ? null : (
        <>
          <dt>{t("capabilities.version.deployedBy")}</dt>
          <dd>
            {version.deployedBy}
            {version.deployedAt == null ? null : ` · ${utcTime(version.deployedAt, locale, now)}`}
          </dd>
        </>
      )}
      {version.promotedBy == null ? null : (
        <>
          <dt>{t("capabilities.version.promotedBy")}</dt>
          <dd>
            {version.promotedBy}
            {version.promotedAt == null ? null : ` · ${utcTime(version.promotedAt, locale, now)}`}
          </dd>
        </>
      )}
      <dt>{t("capabilities.version.testFact")}</dt>
      <dd>
        {report == null
          ? t("capabilities.version.notTested")
          : t("capabilities.version.coverage", {
              coverage: report.coveragePercent ?? 0,
              run: report.testsRun ?? 0,
            })}
      </dd>
      {version.justification == null ? null : (
        <>
          <dt>{t("capabilities.version.justification")}</dt>
          <dd data-fact="justification">{version.justification}</dd>
        </>
      )}
      {version.degradedAt == null ? null : (
        <>
          <dt>{t("capabilities.version.degradedAt")}</dt>
          <dd>{utcTime(version.degradedAt, locale, now)}</dd>
        </>
      )}
    </dl>
  );
}

type DialogKind = "deploy" | "owner" | "promote" | "degrade" | "rollback";

/**
 * The list (getNotebook) carries no test, requests or code hash of a request notebook
 * (Bronze, requests, Act): they are read from git at the commit. The owner approval and
 * the promotion bind them, so their dialogs get the version as its page reads it.
 */
function useVersionAsItsPageReadsIt(
  capability: CapabilityName,
  stem: string,
  version: number,
  enabled: boolean,
) {
  return useQuery({
    ...notebookVersionQueryOptions(capability, stem, version),
    enabled,
    retry: false,
  });
}

function VersionCard({
  capability,
  stem,
  notebook,
  version,
  access,
  userId,
}: {
  capability: CapabilityName;
  stem: string;
  notebook: Notebook;
  version: NotebookVersion;
  access: CapabilityAccess;
  userId: string;
}) {
  const t = useT();
  const file = fileName(stem);
  const [dialog, setDialog] = useState<DialogKind | null>(null);
  const [refused, setRefused] = useState<NotebookGate | undefined>(undefined);
  const inTest = version.status === "in_test";
  const gate = useQuery({
    ...gateQueryOptions(capability, stem, version.version),
    enabled: inTest,
    retry: false,
  });
  const shownGate = refused ?? gate.data;
  const detail = useVersionAsItsPageReadsIt(
    capability,
    stem,
    version.version,
    inTest && (dialog === "owner" || dialog === "promote"),
  );
  const bound = detail.data?.version;
  const release = version.author === RELEASE_AUTHOR;
  const blockers = promoteBlockers(version, userId);
  const canPromote = access.manage && blockers.length === 0 && shownGate?.allowed === true;
  const flowKind = FLOW_KINDS.has(notebook.kind);
  const flows = useQuery({
    ...flowsQueryOptions,
    enabled: flowKind && inTest && access.manage && blockers.length === 0,
  });
  const flowId = flows.data?.find((flow) => flow.notebookId === notebook.id)?.id;
  const shadowCheck = shownGate?.checks.find((check) => check.name === "shadow");
  const startShadow = useStartShadowRun();
  const canShadow =
    flowId !== undefined && shadowCheck !== undefined && shadowCheck.passed !== true;
  const deployable = version.status === "validated";
  const ownerNeeded =
    inTest &&
    (version.ownerApprovalRequired === true || shownGate?.ownerApprovalRequired === true) &&
    shownGate?.checks.find((check) => check.name === "owner_approval")?.passed !== true;
  const target = { capability, stem, file };
  const address = { capability, stem };
  return (
    <article
      className={styles.versionCard}
      data-environment={version.environment}
      aria-label={versionLabel(t, version)}
    >
      <p className={styles.cardHead}>
        <Chip shape="box" mono dashed={version.environment !== "PROD"}>
          {versionLabel(t, version)}
        </Chip>{" "}
        <strong>{t(`capabilities.status.${version.status}`)}</strong>
        {version.status === "degraded" ? (
          <>
            {" "}
            <Warning>{t("capabilities.status.degraded")}</Warning>
          </>
        ) : null}
      </p>
      <Facts version={version} />
      {release ? <p className={styles.small}>{t("capabilities.version.release")}</p> : null}
      {inTest ? (
        gate.isPending && refused === undefined ? (
          <Loading />
        ) : gate.isError && refused === undefined ? (
          <ErrorNotice error={gate.error} />
        ) : shownGate === undefined ? null : (
          <GateChecklist gate={shownGate} />
        )
      ) : null}
      {inTest && WAIVER_KINDS.has(notebook.kind) ? (
        <ShadowWaiverPanel {...target} version={version} access={access} userId={userId} />
      ) : null}
      {inTest || version.status === "validated" ? (
        <LintPanel {...target} version={version} access={access} userId={userId} />
      ) : null}
      <div className={styles.toolbar}>
        <InAppLink
          href={notebookHref(address, { view: "version", version: version.version })}
          className={styles.link}
        >
          {t("capabilities.version.open", { version: version.version })}
        </InAppLink>
        {access.evidence && (version.environment === "PROD" || version.status === "retired") ? (
          <InAppLink
            href={notebookHref(address, { view: "evidence", version: version.version })}
            className={styles.link}
          >
            {t("capabilities.evidence.open")}
          </InAppLink>
        ) : null}
        {access.manage && deployable ? (
          <Button onClick={() => setDialog("deploy")}>{t("capabilities.deploy.button")}</Button>
        ) : null}
        {access.approveOwner && ownerNeeded ? (
          <Button onClick={() => setDialog("owner")}>{t("capabilities.owner.button")}</Button>
        ) : null}
        {access.manage && inTest ? (
          <Button
            variant="primary"
            disabled={!canPromote}
            aria-describedby={canPromote ? undefined : `promote-why-${String(version.version)}`}
            onClick={() => setDialog("promote")}
          >
            {t("capabilities.promote.button")}
          </Button>
        ) : null}
        {access.manage && inTest && blockers.length === 0 && canShadow ? (
          <Button
            disabled={startShadow.isPending || startShadow.isSuccess}
            onClick={() =>
              startShadow.mutate(
                { flowId, version: version.version, commitSha: version.commitSha },
                { onSettled: () => void gate.refetch() },
              )
            }
          >
            {t("capabilities.shadow.start")}
          </Button>
        ) : null}
        {access.degrade && version.status === "in_prod" ? (
          <Button onClick={() => setDialog("degrade")}>{t("capabilities.degrade.button")}</Button>
        ) : null}
        {access.manage && version.status === "degraded" && notebook.rollbackVersion != null ? (
          <Button onClick={() => setDialog("rollback")}>
            {t("capabilities.rollback.button", { version: notebook.rollbackVersion })}
          </Button>
        ) : null}
      </div>
      {startShadow.isSuccess ? (
        <p role="status" className={styles.small}>
          {t("capabilities.shadow.started")}
        </p>
      ) : null}
      {startShadow.isError ? <ErrorNotice error={startShadow.error} /> : null}
      {access.manage && inTest && !canPromote ? (
        <p id={`promote-why-${String(version.version)}`} className={styles.small}>
          {blockers.length > 0
            ? `${blockers.map((key) => t(key)).join(" ")} ${t("capabilities.promote.whoCan")}`
            : t("capabilities.promote.gateFirst")}
        </p>
      ) : null}
      {dialog === "deploy" ? (
        <DeployDialog {...target} version={version} onClose={() => setDialog(null)} />
      ) : null}
      {(dialog === "owner" || dialog === "promote") && bound === undefined ? (
        detail.isError ? (
          <ErrorNotice error={detail.error} />
        ) : (
          <Loading />
        )
      ) : null}
      {dialog === "owner" && bound !== undefined ? (
        <OwnerApproveDialog {...target} version={bound} onClose={() => setDialog(null)} />
      ) : null}
      {dialog === "promote" && bound !== undefined ? (
        <PromoteDialog
          {...target}
          version={bound}
          gate={shownGate}
          onClose={() => setDialog(null)}
          onRefused={(next) => {
            setRefused(next);
            setDialog(null);
          }}
        />
      ) : null}
      {dialog === "degrade" ? (
        <DegradeDialog {...target} version={version} onClose={() => setDialog(null)} />
      ) : null}
      {dialog === "rollback" && notebook.rollbackVersion != null ? (
        <RollbackDialog
          {...target}
          from={version.version}
          to={notebook.rollbackVersion}
          onClose={() => setDialog(null)}
        />
      ) : null}
    </article>
  );
}

/**
 * A notebook's versions with their gates (NB-015, mockup screen 7): PROD, the version in
 * TEST with its promotion checklist, and the newer commits, each with the step its state
 * allows and who may take it. Four-eyes is visible: the author and the deployer cannot
 * promote, and the button says who can. Every refusal shows its translated reason.
 *
 * PROD, TEST and the newer commits as cards; every version in a table below.
 */
export function VersionsWindow({
  capability,
  stem,
  notebook,
  access,
  userId,
}: {
  capability: CapabilityName;
  stem: string;
  notebook: Notebook;
  access: CapabilityAccess;
  userId: string;
}) {
  const t = useT();
  const locale = useLocale();
  const versions = newestFirst(notebook);
  const prod = versions.find((v) => v.environment === "PROD");
  const test = versions.find((v) => v.environment === "TEST");
  const newer = versions.filter(
    (v) =>
      v.environment !== "TEST" &&
      v.environment !== "PROD" &&
      (prod === undefined || v.version > prod.version) &&
      (test === undefined || v.version > test.version) &&
      v.status !== "retired",
  );
  const cards = [
    ...newer.slice(0, 2),
    ...(test === undefined ? [] : [test]),
    ...(prod === undefined ? [] : [prod]),
  ];
  const shown = new Set(cards.map((version) => version.version));
  const earlier = versions.filter((version) => !shown.has(version.version));
  const now = new Date();
  return (
    <Window id="notebook.versions" title={t("capabilities.versions.title")} icon="history">
      {cards.length === 0 ? (
        <p className={styles.muted}>{t("capabilities.versions.none")}</p>
      ) : (
        <div className={styles.versionCards}>
          {cards.map((version) => (
            <VersionCard
              key={version.version}
              capability={capability}
              stem={stem}
              notebook={notebook}
              version={version}
              access={access}
              userId={userId}
            />
          ))}
        </div>
      )}
      {earlier.length > 0 ? (
        <DataTable label={t("capabilities.versions.caption")} density="tight" stack>
          <thead>
            <tr>
              <th scope="col">{t("capabilities.versions.version")}</th>
              <th scope="col">{t("capabilities.versions.status")}</th>
              <th scope="col">{t("capabilities.version.commit")}</th>
              <th scope="col">{t("capabilities.version.author")}</th>
              <th scope="col">{t("capabilities.versions.committed")}</th>
            </tr>
          </thead>
          <tbody>
            {earlier.map((version) => (
              <tr key={version.version}>
                <td data-label={t("capabilities.versions.version")}>
                  <InAppLink
                    href={notebookHref(
                      { capability, stem },
                      { view: "version", version: version.version },
                    )}
                    className={styles.link}
                  >
                    {t("capabilities.version.other", { version: version.version })}
                  </InAppLink>
                </td>
                <td data-label={t("capabilities.versions.status")}>
                  {t(`capabilities.status.${version.status}`)}
                </td>
                <td data-label={t("capabilities.version.commit")} className={styles.mono}>
                  {version.origin === "baseline"
                    ? t("capabilities.version.shippedBaseline")
                    : shortSha(version.commitSha)}
                </td>
                <td data-label={t("capabilities.version.author")}>
                  {version.author}
                  {(version.assistedBy ?? []).map((assistant) => (
                    <span key={assistant}>
                      {" · "}
                      {t(`capabilities.version.assisted.${assistant}`)}
                    </span>
                  ))}
                </td>
                <td data-label={t("capabilities.versions.committed")}>
                  {utcTime(version.committedAt, locale, now)}
                </td>
              </tr>
            ))}
          </tbody>
        </DataTable>
      ) : null}
    </Window>
  );
}
