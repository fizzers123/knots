import { useQuery } from "@tanstack/react-query";
import { Link, useParams, useSearch } from "@tanstack/react-router";
import { useId, useState } from "react";

import { DateTime } from "../findings/shared";
import type { SessionUser } from "../findings/sharedApi";
import { Dialog, NoteField } from "../flows/Dialog";
import { useT } from "../i18n";
import {
  ConnectorPromotionRefusedError,
  definitionsQueryOptions,
  gateQueryOptions,
  shadowRunsQueryOptions,
  useApproveOwner,
  useDeployToTest,
  usePromote,
  useStartScenarioRuns,
  useStartTestRun,
  versionQueryOptions,
  versionsQueryOptions,
  type GateData,
  type ConnectorShadowRun,
  type ConnectorVersion,
} from "./api";
import { readCompiled } from "./compiled";
import { changesText } from "./ConnectorPage";
import { DiffPanel } from "./Diff";
import { CheckboxField, JustificationField } from "./fields";
import { GateChecklist, PromotionGatePanel } from "./Gate";
import { HowItCalls } from "./HowItCalls";
import { NOTE_MAX, cleanJustification, justificationProblem } from "./justification";
import {
  BlockerList,
  ConnectorGate,
  ErrorNotice,
  FullHash,
  Loading,
  PlainText,
  VersionStatus,
  css,
  styles,
} from "./parts";
import { connectorIdOf, connectorRoutePaths, versionOf } from "./paths";
import {
  ownerApprovalBlockers,
  promoteBlockers,
  type Blocker,
  type ConnectorAccess,
} from "./permissions";
import { TestsPanel } from "./Runs";
import { PageTitle, useEmbedded } from "../capabilities/embed";

function HashFacts({ version }: { version: ConnectorVersion }) {
  const t = useT();
  return (
    <dl className={styles.facts}>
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
      <dt>{t("connectors.version.compiledHash")}</dt>
      <dd>
        {version.compiledSha256 == null ? (
          t("connectors.none")
        ) : (
          <FullHash value={version.compiledSha256} />
        )}
      </dd>
      {(version.scriptHashes ?? []).map((script) => (
        <div key={script.actionId}>
          <dt>{t("connectors.version.scriptHash", { action: script.actionId })}</dt>
          <dd>
            <FullHash value={script.sha256} />{" "}
            <span className={styles.muted}>{t("connectors.version.scriptTestHash")}</span>{" "}
            <FullHash value={script.testSha256} />
          </dd>
        </div>
      ))}
    </dl>
  );
}

function PeopleFacts({ version }: { version: ConnectorVersion }) {
  const t = useT();
  return (
    <dl className={styles.facts}>
      <dt>{t("connectors.version.origin")}</dt>
      <dd>{t(`connectors.origin.${version.origin ?? "commit"}`)}</dd>
      <dt>{t("connectors.version.author")}</dt>
      <dd>{version.authorId}</dd>
      <dt>{t("connectors.version.contributors")}</dt>
      <dd>{(version.contributorIds ?? []).join(", ") || t("connectors.none")}</dd>
      <dt>{t("connectors.version.committed")}</dt>
      <dd>
        <DateTime iso={version.committedAt} />
      </dd>
      <dt>{t("connectors.version.deployed")}</dt>
      <dd>
        {version.deployedBy != null
          ? t("connectors.version.byWhom", { user: version.deployedBy })
          : t("connectors.none")}{" "}
        <DateTime iso={version.deployedAt} />
      </dd>
      <dt>{t("connectors.version.justification")}</dt>
      <dd data-fact="justification">
        <PlainText value={version.justification} />
      </dd>
      <dt>{t("connectors.version.promoted")}</dt>
      <dd>
        {version.promotedBy != null
          ? t("connectors.version.byWhom", { user: version.promotedBy })
          : t("connectors.none")}{" "}
        <DateTime iso={version.promotedAt} />
      </dd>
      {version.restorePrevious != null ? (
        <>
          <dt>{t("connectors.version.restorePrevious")}</dt>
          <dd>{t(`connectors.restore.${version.restorePrevious}`)}</dd>
        </>
      ) : null}
      <dt>{t("connectors.version.changes")}</dt>
      <dd>{changesText(t, version)}</dd>
    </dl>
  );
}

function DeployDialog({ version, onClose }: { version: ConnectorVersion; onClose: () => void }) {
  const t = useT();
  const deploy = useDeployToTest();
  const [justification, setJustification] = useState("");
  const [touched, setTouched] = useState(false);
  const [note, setNote] = useState("");
  const valid = justificationProblem(justification) === undefined;
  return (
    <Dialog
      title={t("connectors.deploy.title", { id: version.connectorId, version: version.version })}
      description={
        <>
          <p>{t("connectors.deploy.body")}</p>
          <HashFacts version={version} />
        </>
      }
      submitLabel={t("connectors.deploy.action")}
      pending={deploy.isPending}
      canSubmit={valid}
      onClose={onClose}
      onSubmit={() => {
        setTouched(true);
        if (!valid || version.commitSha == null) return;
        deploy.mutate(
          {
            connectorId: version.connectorId,
            version: version.version,
            body: {
              commitSha: version.commitSha,
              contentSha256: version.contentSha256,
              justification: cleanJustification(justification),
              ...(note.trim() === "" ? {} : { note: note.trim() }),
            },
          },
          { onSuccess: onClose },
        );
      }}
    >
      <JustificationField
        value={justification}
        touched={touched || justification !== ""}
        onChange={setJustification}
      />
      <NoteField
        label={t("connectors.deploy.note")}
        value={note}
        required={false}
        maxLength={NOTE_MAX}
        onChange={setNote}
      />
      {deploy.isError ? <ErrorNotice error={deploy.error} /> : null}
    </Dialog>
  );
}

function OwnerDialog({ version, onClose }: { version: ConnectorVersion; onClose: () => void }) {
  const t = useT();
  const approve = useApproveOwner();
  const [note, setNote] = useState("");
  const [reviewed, setReviewed] = useState(false);
  return (
    <Dialog
      title={t("connectors.owner.title", { id: version.connectorId, version: version.version })}
      description={
        <>
          <p>{t("connectors.owner.body")}</p>
          <HashFacts version={version} />
        </>
      }
      submitLabel={t("connectors.owner.action")}
      pending={approve.isPending}
      canSubmit={reviewed && note.trim() !== ""}
      onClose={onClose}
      onSubmit={() => {
        if (version.compiledSha256 == null) return;
        approve.mutate(
          {
            connectorId: version.connectorId,
            version: version.version,
            body: {
              contentSha256: version.contentSha256,
              compiledSha256: version.compiledSha256,
              scriptHashes: version.scriptHashes ?? [],
              note: note.trim(),
            },
          },
          { onSuccess: onClose },
        );
      }}
    >
      <NoteField
        label={t("connectors.owner.note")}
        hint={t("connectors.audited")}
        value={note}
        required
        maxLength={NOTE_MAX}
        onChange={setNote}
      />
      <CheckboxField
        label={t("connectors.owner.reviewed")}
        checked={reviewed}
        onChange={setReviewed}
      />
      {approve.isError ? <ErrorNotice error={approve.error} /> : null}
    </Dialog>
  );
}

/** The completed shadow runs against the version PROD runs now: what the promoter saw. */
export function reviewedShadowRuns(
  runs: readonly ConnectorShadowRun[] | undefined,
  prodVersion: number | undefined,
): ConnectorShadowRun[] {
  if (runs === undefined || prodVersion === undefined) return [];
  return runs.filter((run) => run.status === "completed" && run.prodVersion === prodVersion);
}

function PromoteDialog({
  version,
  reviewed,
  onRefused,
  onClose,
}: {
  version: ConnectorVersion;
  reviewed: readonly ConnectorShadowRun[];
  onRefused: (gate: GateData) => void;
  onClose: () => void;
}) {
  const t = useT();
  const promote = usePromote();
  const restoreId = useId();
  const [justification, setJustification] = useState("");
  const [touched, setTouched] = useState(false);
  const [note, setNote] = useState("");
  const [restore, setRestore] = useState<"allowed" | "blocked">("allowed");
  const [checked, setChecked] = useState(false);
  const missing = reviewed.reduce((sum, run) => sum + (run.read?.missing ?? 0), 0);
  const [missingConfirmed, setMissingConfirmed] = useState(false);
  const valid =
    justificationProblem(justification) === undefined &&
    note.trim() !== "" &&
    checked &&
    (missing === 0 || missingConfirmed);
  const refused =
    promote.error instanceof ConnectorPromotionRefusedError ? promote.error : undefined;
  return (
    <Dialog
      title={t("connectors.promote.title", { id: version.connectorId, version: version.version })}
      description={
        <>
          <p>{t("connectors.promote.body")}</p>
          <HashFacts version={version} />
          <p>{t("connectors.promote.shadowReviewed", { count: reviewed.length, missing })}</p>
        </>
      }
      submitLabel={t("connectors.promote.action")}
      pending={promote.isPending}
      canSubmit={valid}
      danger
      onClose={onClose}
      onSubmit={() => {
        setTouched(true);
        if (!valid || version.commitSha == null || version.compiledSha256 == null) return;
        promote.mutate(
          {
            connectorId: version.connectorId,
            version: version.version,
            body: {
              commitSha: version.commitSha,
              contentSha256: version.contentSha256,
              compiledSha256: version.compiledSha256,
              scriptHashes: version.scriptHashes ?? [],
              reviewedShadowRunIds: reviewed.map((run) => run.id),
              missingConfirmed: missing > 0 && missingConfirmed,
              justification: cleanJustification(justification),
              restorePrevious: restore,
              note: note.trim(),
            },
          },
          {
            onSuccess: onClose,
            onError: (error) => {
              if (error instanceof ConnectorPromotionRefusedError) onRefused(error.gate);
            },
          },
        );
      }}
    >
      <JustificationField
        value={justification}
        touched={touched || justification !== ""}
        onChange={setJustification}
      />
      <fieldset className={css.radioGroup} aria-describedby={restoreId}>
        <legend className={css.legend}>{t("connectors.promote.restore")}</legend>
        <p id={restoreId} className={styles.muted}>
          {t("connectors.promote.restoreHint")}
        </p>
        {(["allowed", "blocked"] as const).map((value) => (
          <label key={value} className={css.inputLine}>
            <input
              type="radio"
              name="restore-previous"
              value={value}
              checked={restore === value}
              onChange={() => setRestore(value)}
            />
            {t(`connectors.restore.${value}`)}
          </label>
        ))}
      </fieldset>
      <NoteField
        label={t("connectors.promote.note")}
        hint={t("connectors.audited")}
        value={note}
        required
        maxLength={NOTE_MAX}
        onChange={setNote}
      />
      {missing > 0 ? (
        <CheckboxField
          label={t("connectors.promote.missingConfirm", { missing })}
          checked={missingConfirmed}
          onChange={setMissingConfirmed}
        />
      ) : null}
      <CheckboxField
        label={t("connectors.promote.reviewed")}
        checked={checked}
        onChange={setChecked}
      />
      {promote.isError ? <ErrorNotice error={promote.error} /> : null}
      {refused !== undefined ? <GateChecklist gate={refused.gate} /> : null}
    </Dialog>
  );
}

type Open = "deploy" | "owner" | "promote" | undefined;

function Controls({
  version,
  access,
  user,
  gate,
  reviewed,
  onRefused,
}: {
  version: ConnectorVersion;
  access: ConnectorAccess;
  user: SessionUser;
  gate: GateData | undefined;
  reviewed: readonly ConnectorShadowRun[];
  onRefused: (gate: GateData) => void;
}) {
  const t = useT();
  const [open, setOpen] = useState<Open>(undefined);
  const promoteId = useId();
  const ownerId = useId();
  const tests = useStartTestRun();
  const scenarios = useStartScenarioRuns();
  const target = { connectorId: version.connectorId, version: version.version };

  const promoteBlocks: Blocker[] = promoteBlockers(version, user.id);
  if (gate !== undefined && !gate.allowed && promoteBlocks.length === 0) {
    promoteBlocks.push({ key: "connectors.blocker.gate" });
  }
  const ownerBlocks = ownerApprovalBlockers(version, user.id);
  const canDeploy = access.manage && version.status === "validated" && version.commitSha != null;
  const canTest = access.manage && version.compiledSha256 != null && version.status !== "invalid";
  const canScenarios = access.manage && version.status === "in_test" && version.commitSha != null;
  const showPromote = access.manage && version.status === "in_test";
  const showOwner =
    access.approveOwner && version.status === "in_test" && version.ownerApprovalRequired === true;
  if (!canDeploy && !canTest && !canScenarios && !showPromote && !showOwner) return null;
  return (
    <div className={styles.toolbar}>
      {canDeploy ? (
        <button
          type="button"
          className={`${styles.button} ${styles.primary}`}
          onClick={() => setOpen("deploy")}
        >
          {t("connectors.deploy.action")}
        </button>
      ) : null}
      {canTest && version.compiledSha256 != null ? (
        <button
          type="button"
          className={styles.button}
          disabled={tests.isPending}
          onClick={() => tests.mutate({ ...target, compiledSha256: version.compiledSha256 ?? "" })}
        >
          {t("connectors.tests.start")}
        </button>
      ) : null}
      {canScenarios ? (
        <button
          type="button"
          className={styles.button}
          disabled={scenarios.isPending}
          onClick={() => scenarios.mutate({ ...target, commitSha: version.commitSha ?? "" })}
        >
          {t("connectors.scenarios.start")}
        </button>
      ) : null}
      {showOwner ? (
        <>
          <button
            type="button"
            className={styles.button}
            disabled={ownerBlocks.length > 0}
            aria-describedby={ownerBlocks.length > 0 ? ownerId : undefined}
            onClick={() => setOpen("owner")}
          >
            {t("connectors.owner.action")}
          </button>
          <BlockerList id={ownerId} blockers={ownerBlocks} />
        </>
      ) : null}
      {showPromote ? (
        <>
          <button
            type="button"
            className={`${styles.button} ${styles.primary}`}
            disabled={promoteBlocks.length > 0}
            aria-describedby={promoteBlocks.length > 0 ? promoteId : undefined}
            onClick={() => setOpen("promote")}
          >
            {t("connectors.promote.action")}
          </button>
          <BlockerList id={promoteId} blockers={promoteBlocks} />
        </>
      ) : null}
      {tests.isSuccess ? (
        <p role="status" className={styles.successText}>
          {t("connectors.tests.queued")}
        </p>
      ) : null}
      {tests.isError ? <ErrorNotice error={tests.error} /> : null}
      {scenarios.isSuccess ? (
        <p role="status" className={styles.successText}>
          {t("connectors.scenarios.queued", { count: scenarios.data.length })}
        </p>
      ) : null}
      {scenarios.isError ? <ErrorNotice error={scenarios.error} /> : null}
      {open === "deploy" ? (
        <DeployDialog version={version} onClose={() => setOpen(undefined)} />
      ) : null}
      {open === "owner" ? (
        <OwnerDialog version={version} onClose={() => setOpen(undefined)} />
      ) : null}
      {open === "promote" ? (
        <PromoteDialog
          version={version}
          reviewed={reviewed}
          onRefused={onRefused}
          onClose={() => setOpen(undefined)}
        />
      ) : null}
    </div>
  );
}

function VersionDetail({
  connectorId,
  number,
  access,
  user,
}: {
  connectorId: string;
  number: number;
  access: ConnectorAccess;
  user: SessionUser;
}) {
  const t = useT();
  const search = useSearch({ strict: false });
  const against = typeof search.against === "string" ? search.against : "prod";
  const detail = useQuery(versionQueryOptions(connectorId, number));
  const versions = useQuery({ ...versionsQueryOptions(connectorId), enabled: access.read });
  const definitions = useQuery({ ...definitionsQueryOptions, enabled: access.read });
  const inTest = detail.data?.version.status === "in_test";
  const gate = useQuery({
    ...gateQueryOptions(connectorId, number),
    enabled: access.read && inTest,
  });
  const shadow = useQuery({ ...shadowRunsQueryOptions(connectorId, number), enabled: inTest });
  const [refusedGate, setRefusedGate] = useState<GateData | undefined>(undefined);
  const factsId = useId();
  if (detail.isPending) return <Loading />;
  if (detail.isError) {
    return (
      <>
        <PageTitle className={styles.h1}>
          {t("connectors.version.title", { id: connectorId, version: number })}
        </PageTitle>
        <ErrorNotice error={detail.error} />
      </>
    );
  }
  const version = detail.data.version;
  const prodVersion = definitions.data?.find((d) => d.connectorId === connectorId)?.prod?.version;
  const reviewed = reviewedShadowRuns(shadow.data, prodVersion);
  const view = readCompiled(detail.data.compiled);
  const choices = (versions.data?.items ?? []).map((item) => item.version);
  const showDiff =
    version.compiledSha256 != null && !(version.status === "in_prod" && against === "prod");
  return (
    <>
      <PageTitle className={styles.h1}>
        {t("connectors.version.title", { id: connectorId, version: version.version })}{" "}
        <VersionStatus status={version.status} />
      </PageTitle>
      {access.read ? null : <p className={styles.notice}>{t("connectors.owner.reviewOnly")}</p>}
      {access.evidence && version.status !== "draft" ? (
        <p>
          <Link
            to={connectorRoutePaths.evidence}
            params={{ connectorId, version: String(version.version) }}
          >
            {t("connectors.evidence.open")}
          </Link>
        </p>
      ) : null}
      <section className={styles.panel} aria-labelledby={factsId}>
        <h2 id={factsId} className={styles.h2}>
          {t("connectors.version.factsTitle")}
        </h2>
        <PeopleFacts version={version} />
        <HashFacts version={version} />
        <Controls
          version={version}
          access={access}
          user={user}
          gate={refusedGate ?? gate.data}
          reviewed={reviewed}
          onRefused={setRefusedGate}
        />
      </section>
      {access.read && inTest && version.commitSha != null && version.compiledSha256 != null ? (
        <PromotionGatePanel
          connectorId={connectorId}
          version={version.version}
          override={refusedGate}
        />
      ) : null}
      {showDiff ? (
        <DiffPanel
          connectorId={connectorId}
          version={version.version}
          against={against}
          choices={choices}
        />
      ) : null}
      <TestsPanel
        connectorId={connectorId}
        version={version.version}
        checks={detail.data.checks ?? []}
      />
      {view !== undefined ? (
        <HowItCalls view={view} connectorId={connectorId} documents={detail.data.documents ?? []} />
      ) : null}
    </>
  );
}

/**
 * /admin/connectors/$connectorId/versions/$version: one version as a reviewer reads it.
 * Commit, hashes, who wrote, deployed and promoted it, the justification (text, never
 * HTML); the promotion gate; the changes against PROD or another version; the tests,
 * scenarios and shadow; "how KNOTS calls it" and the files read only. Platform admins
 * deploy to TEST (with a justification) and promote (another admin, four-eyes); an
 * approver of the owner team approves an action change (K5). The API decides.
 */
export function VersionPage(props: { connectorId?: string; version?: number } = {}) {
  const t = useT();
  const params: Record<string, unknown> = useParams({ strict: false });
  const connectorId = connectorIdOf(props.connectorId ?? params.connectorId);
  const number = versionOf(props.version ?? params.version);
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
      <ConnectorGate ownerReview>
        {(access, user) =>
          connectorId !== undefined && number !== undefined ? (
            <VersionDetail connectorId={connectorId} number={number} access={access} user={user} />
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
