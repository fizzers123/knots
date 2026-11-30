import { useQuery } from "@tanstack/react-query";
import { Link, useParams } from "@tanstack/react-router";
import { useId, useState } from "react";

import { linkableFlowId, topologyQueryOptions } from "../admin/topology";
import { DateTime } from "../findings/shared";
import type { SessionUser } from "../findings/sharedApi";
import { Dialog, NoteField } from "../flows/Dialog";
import { flowRoutePaths } from "../flows/paths";
import { useT, type Translate } from "../i18n";
import {
  asOfQueryOptions,
  definitionsQueryOptions,
  useEmergencyStop,
  useMarkDegraded,
  useResume,
  useRollback,
  versionQueryOptions,
  versionsQueryOptions,
  type ConnectorDefinition,
  type ConnectorVersion,
} from "./api";
import { readCompiled } from "./compiled";
import { HowItCalls } from "./HowItCalls";
import { NOTE_MAX } from "./justification";
import {
  BlockerList,
  ConnectorGate,
  ErrorNotice,
  Loading,
  ShortSha,
  StopBanner,
  VersionLink,
  VersionStatus,
  css,
  styles,
} from "./parts";
import { connectorIdOf, connectorRoutePaths } from "./paths";
import type { ConnectorAccess } from "./permissions";
import { PageTitle, useEmbedded } from "../capabilities/embed";

type Step = "stop" | "resume" | "degrade" | "rollback";

/** The four life cycle steps of this page; each needs a reason the audit trail keeps. */
function StepDialog({
  step,
  definition,
  onClose,
}: {
  step: Step;
  definition: ConnectorDefinition;
  onClose: () => void;
}) {
  const t = useT();
  const stop = useEmergencyStop();
  const resume = useResume();
  const degrade = useMarkDegraded();
  const rollback = useRollback();
  const mutation = { stop, resume, degrade, rollback }[step];
  const [reason, setReason] = useState("");
  const connectorId = definition.connectorId;
  const prod = definition.prod;
  const submit = () => {
    const text = reason.trim();
    const done = { onSuccess: onClose };
    if (step === "stop") stop.mutate({ connectorId, body: { reason: text } }, done);
    else if (step === "resume" && definition.stopped != null) {
      resume.mutate(
        { connectorId, body: { stopActivationId: definition.stopped.activationId, reason: text } },
        done,
      );
    } else if (step === "degrade" && prod != null) {
      degrade.mutate({ connectorId, version: prod.version, body: { reason: text } }, done);
    } else if (step === "rollback" && prod != null && definition.rollbackVersion != null) {
      rollback.mutate(
        {
          connectorId,
          body: { fromVersion: prod.version, toVersion: definition.rollbackVersion, reason: text },
        },
        done,
      );
    }
  };
  return (
    <Dialog
      title={t(`connectors.${step}.title`, {
        id: connectorId,
        version: prod?.version ?? "",
        to: definition.rollbackVersion ?? "",
      })}
      description={<p>{t(`connectors.${step}.body`)}</p>}
      submitLabel={t(`connectors.${step}.action`)}
      pending={mutation.isPending}
      canSubmit={reason.trim() !== ""}
      danger={step === "stop" || step === "degrade"}
      onClose={onClose}
      onSubmit={submit}
    >
      <NoteField
        label={t("connectors.step.reason")}
        hint={t("connectors.audited")}
        value={reason}
        required
        maxLength={NOTE_MAX}
        onChange={setReason}
      />
      {mutation.isError ? <ErrorNotice error={mutation.error} /> : null}
    </Dialog>
  );
}

function Controls({
  definition,
  access,
  user,
}: {
  definition: ConnectorDefinition;
  access: ConnectorAccess;
  user: SessionUser;
}) {
  const t = useT();
  const [open, setOpen] = useState<Step | undefined>(undefined);
  const resumeHintId = useId();
  const stopped = definition.stopped;
  const prod = definition.prod;
  const ownStop = stopped != null && stopped.stoppedBy === user.id;
  const buttons: { step: Step; label: string; danger: boolean; disabled?: boolean }[] = [];
  if (access.stop && stopped == null) {
    buttons.push({ step: "stop", label: t("connectors.stop.action"), danger: true });
  }
  if (access.stop && stopped != null) {
    buttons.push({
      step: "resume",
      label: t("connectors.resume.action"),
      danger: false,
      disabled: ownStop,
    });
  }
  if (access.markDegraded && prod?.status === "in_prod") {
    buttons.push({ step: "degrade", label: t("connectors.degrade.action"), danger: true });
  }
  if (access.manage && prod?.status === "degraded" && definition.rollbackVersion != null) {
    buttons.push({
      step: "rollback",
      label: t("connectors.rollback.actionTo", { version: definition.rollbackVersion }),
      danger: false,
    });
  }
  if (buttons.length === 0) return null;
  return (
    <div className={styles.toolbar}>
      {buttons.map((button) => (
        <button
          key={button.step}
          type="button"
          className={`${styles.button} ${button.danger ? styles.danger : ""}`}
          disabled={button.disabled === true}
          aria-describedby={button.step === "resume" && ownStop ? resumeHintId : undefined}
          onClick={() => setOpen(button.step)}
        >
          {button.label}
        </button>
      ))}
      {ownStop && access.stop ? (
        <BlockerList id={resumeHintId} blockers={[{ key: "connectors.blocker.samePerson" }]} />
      ) : null}
      {open !== undefined ? (
        <StepDialog step={open} definition={definition} onClose={() => setOpen(undefined)} />
      ) : null}
    </div>
  );
}

function VersionsTable({ connectorId }: { connectorId: string }) {
  const t = useT();
  const versions = useQuery(versionsQueryOptions(connectorId));
  if (versions.isPending) return <Loading />;
  if (versions.isError) return <ErrorNotice error={versions.error} />;
  const items = versions.data.items;
  if (items.length === 0) return <p className={styles.muted}>{t("connectors.versions.empty")}</p>;
  return (
    <div className={styles.tableWrap}>
      <table className={styles.table}>
        <caption className={styles.caption}>{t("connectors.versions.caption")}</caption>
        <thead>
          <tr>
            <th scope="col">{t("connectors.version.label")}</th>
            <th scope="col">{t("connectors.version.origin")}</th>
            <th scope="col">{t("connectors.version.commit")}</th>
            <th scope="col">{t("connectors.version.author")}</th>
            <th scope="col">{t("connectors.version.committed")}</th>
            <th scope="col">{t("connectors.version.status")}</th>
            <th scope="col">{t("connectors.version.changes")}</th>
          </tr>
        </thead>
        <tbody>
          {items.map((version: ConnectorVersion) => (
            <tr key={version.version}>
              <th scope="row">
                <VersionLink connectorId={connectorId} version={version.version} />
              </th>
              <td>{t(`connectors.origin.${version.origin ?? "commit"}`)}</td>
              <td>
                {version.commitSha == null ? (
                  t("connectors.none")
                ) : (
                  <ShortSha sha={version.commitSha} />
                )}
              </td>
              <td>{version.authorId}</td>
              <td>
                <DateTime iso={version.committedAt} />
              </td>
              <td>
                <VersionStatus status={version.status} />
              </td>
              <td>{changesText(t, version)}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

type ChangeFlags = Pick<
  ConnectorVersion,
  "readsChanged" | "actionsChanged" | "ownerApprovalRequired"
>;

export function changesText(t: Translate, version: ChangeFlags): string {
  if (version.readsChanged == null) return t("connectors.changes.unknown");
  const parts: string[] = [];
  if (version.readsChanged) parts.push(t("connectors.changes.reads"));
  if (version.actionsChanged) parts.push(t("connectors.changes.actions"));
  if (version.ownerApprovalRequired) parts.push(t("connectors.changes.owner"));
  return parts.length === 0 ? t("connectors.changes.none") : parts.join(", ");
}

function Overview({
  definition,
  roles,
}: {
  definition: ConnectorDefinition;
  roles: readonly string[];
}) {
  const t = useT();
  const topology = useQuery(topologyQueryOptions(false));
  const node = topology.data?.nodes.find((candidate) => candidate.id === definition.connectorId);
  return (
    <dl className={styles.facts}>
      <dt>{t("connectors.overview.product")}</dt>
      <dd>{definition.product}</dd>
      <dt>{t("connectors.overview.capabilities")}</dt>
      <dd>{definition.capabilities.map((c) => t(`capability.${c}`)).join(", ")}</dd>
      <dt>{t("connectors.list.role")}</dt>
      <dd>{t(`connectors.role.${definition.role}`)}</dd>
      {definition.instanceHost != null && roles.includes("platform_admin") ? (
        <>
          <dt>{t("connectors.list.instance")}</dt>
          <dd className={styles.mono}>{definition.instanceHost}</dd>
        </>
      ) : null}
      <dt>{t("connectors.list.loaded")}</dt>
      <dd>
        {t("connectors.list.loadedValue", {
          loaded: definition.loadedBy,
          processes: definition.processes,
        })}
      </dd>
      <dt>{t("connectors.overview.flows")}</dt>
      <dd>
        {node === undefined || node.flows.length === 0 ? (
          t("connectors.none")
        ) : (
          <ul className={styles.list}>
            {node.flows.map((flow) => {
              const linked = linkableFlowId(roles, flow.flowId);
              return (
                <li key={flow.flowId}>
                  {linked === undefined ? (
                    <code className={styles.mono}>{flow.flowId}</code>
                  ) : (
                    <Link to={flowRoutePaths.flow} params={{ flowId: linked }}>
                      <code className={styles.mono}>{linked}</code>
                    </Link>
                  )}
                </li>
              );
            })}
          </ul>
        )}
      </dd>
    </dl>
  );
}

/** "How KNOTS calls it" for the version PROD runs, with its actions on the overview. */
function ProdDefinition({ connectorId, version }: { connectorId: string; version: number }) {
  const t = useT();
  const detail = useQuery(versionQueryOptions(connectorId, version));
  if (detail.isPending) return <Loading />;
  if (detail.isError) return <ErrorNotice error={detail.error} />;
  const view = readCompiled(detail.data.compiled);
  if (view === undefined)
    return <p className={styles.muted}>{t("connectors.calls.notCompiled")}</p>;
  return (
    <HowItCalls view={view} connectorId={connectorId} documents={detail.data.documents ?? []} />
  );
}

function AsOf({ connectorId }: { connectorId: string }) {
  const t = useT();
  const inputId = useId();
  const headingId = useId();
  const [local, setLocal] = useState("");
  const [asked, setAsked] = useState<string | undefined>(undefined);
  const answer = useQuery({
    ...asOfQueryOptions(connectorId, asked ?? ""),
    enabled: asked !== undefined,
  });
  const ask = () => {
    const at = new Date(local);
    if (Number.isNaN(at.getTime())) return;
    setAsked(at.toISOString());
  };
  return (
    <section className={styles.panel} aria-labelledby={headingId}>
      <h2 id={headingId} className={styles.h2}>
        {t("connectors.asOf.title")}
      </h2>
      <p className={styles.muted}>{t("connectors.asOf.intro")}</p>
      <form
        className={styles.toolbar}
        noValidate
        onSubmit={(event) => {
          event.preventDefault();
          ask();
        }}
      >
        <label htmlFor={inputId} className={styles.label}>
          {t("connectors.asOf.at")}
        </label>
        <input
          id={inputId}
          className={css.input}
          type="datetime-local"
          value={local}
          onChange={(event) => setLocal(event.target.value)}
        />
        <button type="submit" className={styles.button} disabled={local === ""}>
          {t("connectors.asOf.action")}
        </button>
      </form>
      {asked !== undefined && answer.isPending ? <Loading /> : null}
      {answer.isError ? <ErrorNotice error={answer.error} /> : null}
      {answer.data !== undefined ? (
        <p role="status" data-as-of={answer.data.version ?? "none"}>
          {answer.data.version == null
            ? t("connectors.asOf.none")
            : t(
                answer.data.stopped === true ? "connectors.asOf.stopped" : "connectors.asOf.value",
                {
                  version: answer.data.version,
                  kind: t(`connectors.activation.${answer.data.activation?.kind ?? "promote"}`),
                  by: answer.data.activation?.activatedBy ?? "",
                },
              )}
        </p>
      ) : null}
    </section>
  );
}

function ConnectorDetail({
  connectorId,
  access,
  user,
}: {
  connectorId: string;
  access: ConnectorAccess;
  user: SessionUser;
}) {
  const t = useT();
  const definitions = useQuery(definitionsQueryOptions);
  const envId = useId();
  const versionsId = useId();
  if (definitions.isPending) return <Loading />;
  if (definitions.isError) return <ErrorNotice error={definitions.error} />;
  const definition = definitions.data.find((candidate) => candidate.connectorId === connectorId);
  if (definition === undefined) {
    return (
      <>
        <PageTitle className={styles.h1}>{t("connectors.page.title")}</PageTitle>
        <p role="alert" className={styles.notice}>
          {t("connectors.error.notFound")}
        </p>
      </>
    );
  }
  return (
    <>
      <PageTitle className={styles.h1}>
        {t("connectors.connector.title", { product: definition.product, id: connectorId })}
      </PageTitle>
      <StopBanner definition={definition} />
      <Overview definition={definition} roles={user.roles} />
      <Controls definition={definition} access={access} user={user} />

      <section className={styles.panel} aria-labelledby={envId}>
        <h2 id={envId} className={styles.h2}>
          {t("connectors.env.title")}
        </h2>
        <dl className={styles.facts}>
          <dt>{t("connectors.env.PROD")}</dt>
          <dd>
            {definition.prod == null ? (
              t("connectors.none")
            ) : (
              <>
                <VersionLink connectorId={connectorId} version={definition.prod.version} />{" "}
                <VersionStatus status={definition.prod.status} />
              </>
            )}
          </dd>
          <dt>{t("connectors.env.TEST")}</dt>
          <dd>
            {definition.test == null ? (
              t("connectors.none")
            ) : (
              <>
                <VersionLink connectorId={connectorId} version={definition.test.version} />{" "}
                <Link
                  to={connectorRoutePaths.version}
                  params={{ connectorId, version: String(definition.test.version) }}
                  search={{ against: "prod" }}
                  hash="changes"
                >
                  {t("connectors.diff.compareProdTest")}
                </Link>
              </>
            )}
          </dd>
        </dl>
      </section>

      <section className={styles.panel} aria-labelledby={versionsId}>
        <h2 id={versionsId} className={styles.h2}>
          {t("connectors.versions.title")}
        </h2>
        <VersionsTable connectorId={connectorId} />
      </section>

      {definition.prod != null ? (
        <ProdDefinition connectorId={connectorId} version={definition.prod.version} />
      ) : null}
      {access.evidence ? <AsOf connectorId={connectorId} /> : null}
    </>
  );
}

/**
 * /admin/connectors/$connectorId: one connector definition. Overview (product,
 * capabilities, role, the flows that read it, the actions), PROD and TEST, the emergency
 * stop and resume (K18), mark degraded and rollback, every version, "how KNOTS calls it"
 * for the version PROD runs, and for internal audit "which version was in force at …".
 */
export function ConnectorPage(props: { connectorId?: string } = {}) {
  const t = useT();
  const params: Record<string, unknown> = useParams({ strict: false });
  const connectorId = connectorIdOf(props.connectorId ?? params.connectorId);
  const embedded = useEmbedded();
  return (
    <div className={styles.page}>
      {embedded ? null : (
        <p>
          <Link to={connectorRoutePaths.list}>{t("connectors.back.list")}</Link>
        </p>
      )}
      <ConnectorGate>
        {(access, user) =>
          connectorId !== undefined ? (
            <ConnectorDetail connectorId={connectorId} access={access} user={user} />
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
