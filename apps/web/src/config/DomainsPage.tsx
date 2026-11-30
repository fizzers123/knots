import { useQuery } from "@tanstack/react-query";
import { Link } from "@tanstack/react-router";
import type { ConfigDomainId } from "@vibesoar/contracts-ts";
import { useState } from "react";

import { DateTime } from "../findings/shared";
import type { SessionUser } from "../findings/sharedApi";
import { useT } from "../i18n";
import { Button, buttonClassName, DataTable, Window } from "../ui";
import { mayReadEvidence, type ConfigAccess } from "./access";
import {
  domainsQueryOptions,
  useSyncVersions,
  versionsQueryOptions,
  type ConfigDomain,
} from "./api";
import styles from "./Config.module.css";
import { editorRoutePath } from "./editor/paths";
import { rollbackTarget } from "./lifecycle";
import {
  BreakGlassBanner,
  ConfigGate,
  ConfigPageHeader,
  ErrorNotice,
  Loading,
  ReadFailed,
  ShortSha,
  VersionLink,
  VersionStatus,
} from "./parts";
import { configRoutePaths } from "./paths";
import { RollbackDialog } from "./RollbackDialog";

function Processes({ domain }: { domain: ConfigDomain }) {
  const t = useT();
  const loads = domain.loads ?? [];
  return (
    <>
      <p className={domain.loadedBy === domain.processes ? styles.successText : styles.warningText}>
        {t("config.domain.loadedBy", { loaded: domain.loadedBy, count: domain.processes })}
      </p>
      {loads.length > 0 ? (
        <DataTable label={t("config.loads.caption")} density="tight">
          <thead>
            <tr>
              <th scope="col">{t("config.loads.process")}</th>
              <th scope="col">{t("config.loads.kind")}</th>
              <th scope="col">{t("config.loads.version")}</th>
              <th scope="col">{t("config.loads.status")}</th>
              <th scope="col">{t("config.loads.lastSeen")}</th>
            </tr>
          </thead>
          <tbody>
            {loads.map((load) => (
              <tr key={load.processInstance}>
                <td className={styles.mono}>{load.processInstance}</td>
                <td>{t(`config.loads.kind.${load.processKind}`)}</td>
                <td>{t("config.version.short", { version: load.version })}</td>
                <td>
                  {t(`config.loads.status.${load.status}`)}
                  {load.refusal != null ? ` (${t(`config.loads.refusal.${load.refusal}`)})` : ""}
                </td>
                <td>
                  <DateTime iso={load.lastSeenAt} />
                </td>
              </tr>
            ))}
          </tbody>
        </DataTable>
      ) : null}
    </>
  );
}

/** The matrix editor writes access rules only; other domains are edited in git. */
const MATRIX_EDITOR_DOMAIN = "rbac";

function DomainCard({
  domain,
  access,
  user,
}: {
  domain: ConfigDomain;
  access: Exclude<ConfigAccess, "none">;
  user: SessionUser;
}) {
  const t = useT();
  const sync = useSyncVersions();
  const [rollback, setRollback] = useState(false);
  const target = rollbackTarget(domain);
  const id = domain.domain;
  return (
    <Window
      id={`config.domain.${id}`}
      title={t(`config.domain.${id}`)}
      icon="key"
      initiallyActive
      actions={
        access === "manage" ? (
          <>
            <Button disabled={sync.isPending} onClick={() => sync.mutate(id)}>
              {sync.isPending ? t("config.sync.pending") : t("config.sync.action")}
            </Button>
            {id === MATRIX_EDITOR_DOMAIN ? (
              <Link className={buttonClassName()} to={editorRoutePath} params={{ domain: id }}>
                {t("config.editor.open")}
              </Link>
            ) : null}
          </>
        ) : undefined
      }
    >
      <p className={styles.muted}>{t(`config.domain.${id}.intro`)}</p>
      <BreakGlassBanner domain={id} roles={user.roles} />
      {sync.isError ? <ErrorNotice error={sync.error} /> : null}
      <p className={styles.liveRegion} role="status">
        {sync.isSuccess
          ? t("config.sync.done", { count: (sync.data.registered ?? []).length })
          : ""}
      </p>
      {domain.upgradePending === true ? (
        <p className={styles.notice}>{t("config.domain.upgradePending")}</p>
      ) : null}
      <div className={styles.sideBySide}>
        {(["prod", "test"] as const).map((stage) => {
          const ref = domain[stage] ?? undefined;
          return (
            <div key={stage} className={styles.envCard}>
              <h3 className={styles.h3}>{t(`config.stage.${stage}`)}</h3>
              {ref === undefined ? (
                <p className={styles.muted}>{t(`config.stage.${stage}.none`)}</p>
              ) : (
                <dl className={styles.facts}>
                  <dt>{t("config.version.label")}</dt>
                  <dd>
                    <VersionLink domain={id} version={ref.version} />
                  </dd>
                  <dt>{t("config.version.status")}</dt>
                  <dd>
                    <VersionStatus status={ref.status} />
                  </dd>
                  <dt>{t("config.version.commit")}</dt>
                  <dd>
                    <ShortSha sha={ref.commitSha} />
                  </dd>
                </dl>
              )}
            </div>
          );
        })}
      </div>
      <Processes domain={domain} />
      {target !== undefined ? (
        <div className={styles.alert}>
          <p>{t("config.rollback.offered", target)}</p>
          {access === "manage" ? (
            <Button onClick={() => setRollback(true)}>{t("config.rollback.action")}</Button>
          ) : null}
        </div>
      ) : null}
      {rollback && target !== undefined ? (
        <RollbackDialog domain={id} target={target} onClose={() => setRollback(false)} />
      ) : null}
      <ul className={styles.nav}>
        <li>
          <Link to={configRoutePaths.simulation} params={{ domain: id }}>
            {t("config.nav.simulation")}
          </Link>
        </li>
        {mayReadEvidence(user.roles) ? (
          <li>
            <Link to={configRoutePaths.asOf} params={{ domain: id }}>
              {t("config.nav.asOf")}
            </Link>
          </li>
        ) : null}
      </ul>
      <Versions domain={id} />
    </Window>
  );
}

/** Every version of a domain, a window inside the domain's window. */
function Versions({ domain }: { domain: ConfigDomainId }) {
  const t = useT();
  return (
    <Window
      id={`config.versions.${domain}`}
      title={t("config.versions.title")}
      icon="history"
      headingLevel={3}
      flush
    >
      <VersionsTable domain={domain} />
    </Window>
  );
}

function VersionsTable({ domain }: { domain: ConfigDomainId }) {
  const t = useT();
  const versions = useQuery(versionsQueryOptions(domain));
  if (versions.isPending) return <Loading />;
  if (versions.isError) return <ErrorNotice error={versions.error} />;
  const items = versions.data.items;
  return (
    <DataTable label={t("config.versions.caption")}>
      <thead>
        <tr>
          <th scope="col">{t("config.version.label")}</th>
          <th scope="col">{t("config.version.status")}</th>
          <th scope="col">{t("config.version.commit")}</th>
          <th scope="col">{t("config.version.author")}</th>
          <th scope="col">{t("config.version.committed")}</th>
          <th scope="col">{t("config.version.change")}</th>
        </tr>
      </thead>
      <tbody>
        {items.length === 0 ? (
          <tr>
            <td colSpan={6} className={styles.muted}>
              {t("config.versions.empty")}
            </td>
          </tr>
        ) : null}
        {items.map((version) => (
          <tr key={version.id}>
            <td>
              <VersionLink domain={domain} version={version.version} />
            </td>
            <td>
              <VersionStatus status={version.status} />
            </td>
            <td>
              <ShortSha sha={version.commitSha} />
            </td>
            <td>{version.authorId}</td>
            <td>
              <DateTime iso={version.committedAt} />
            </td>
            <td>
              {version.wider == null
                ? t("config.none")
                : t(
                    version.wider && version.narrower
                      ? "config.change.both"
                      : version.wider
                        ? "config.change.wider"
                        : version.narrower
                          ? "config.change.narrower"
                          : "config.change.none",
                  )}
            </td>
          </tr>
        ))}
      </tbody>
    </DataTable>
  );
}

function Domains({ access, user }: { access: Exclude<ConfigAccess, "none">; user: SessionUser }) {
  const domains = useQuery(domainsQueryOptions);
  if (domains.isPending) return <Loading />;
  if (domains.isError) return <ReadFailed error={domains.error} access={access} />;
  return (
    <>
      {domains.data.map((domain) => (
        <DomainCard key={domain.domain} domain={domain} access={access} user={user} />
      ))}
    </>
  );
}

/**
 * /admin/access-config: every configuration domain with the version PROD runs and the one
 * in TEST, "loaded by n of n processes" with each process, the rollback a degraded PROD
 * version offers, and every version of the domain with its status. Platform admins sync
 * new commits here; the break-glass banner shows for platform admins and auditors.
 * Workstation look (RD-025, ADR 0020): a page header whose breadcrumb follows the sidebar,
 * one window per domain, and its versions in a window inside it.
 */
export function DomainsPage() {
  const t = useT();
  return (
    <div className={styles.page}>
      <ConfigPageHeader
        trail={[]}
        title={t("config.page.title")}
        description={<p>{t("config.page.intro")}</p>}
      />
      <ConfigGate>{(access, user) => <Domains access={access} user={user} />}</ConfigGate>
    </div>
  );
}
