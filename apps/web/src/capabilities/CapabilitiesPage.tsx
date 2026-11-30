import { useQuery } from "@tanstack/react-query";
import { useMemo } from "react";

import { CanaryList } from "../admin/CanaryHealth";
import { definitionsQueryOptions } from "../connectors/api";
import { StopBanner } from "../connectors/parts";
import { FlowsWaitingForPromotion } from "../flows/waiting";
import type { SessionUser } from "../findings/sharedApi";
import { useLocale, useT } from "../i18n";
import { Button, Chip, DataTable, InAppLink, PageHeader, Warning, Window } from "../ui";
import {
  capabilitiesQueryOptions,
  useSyncAll,
  type CapabilitySummary,
  type SyncResults,
} from "./api";
import styles from "./Capabilities.module.css";
import { span, shortSha, utcTime } from "./format";
import { AccessGate, ErrorNotice, Loading, refusalKey, type CapabilityAccess } from "./parts";
import { capabilityHref, capabilityRoutePaths } from "./paths";

/** Product names by source id, from the connector definitions when the caller reads them. */
export function useProducts(enabled: boolean): ReadonlyMap<string, string> {
  const definitions = useQuery({ ...definitionsQueryOptions, enabled });
  return useMemo(
    () => new Map((definitions.data ?? []).map((d) => [d.connectorId, d.product])),
    [definitions.data],
  );
}

export function HealthCell({ summary }: { summary: CapabilitySummary }) {
  const t = useT();
  const degraded = summary.degradedSourceIds ?? [];
  switch (summary.health) {
    case "ok":
      return <span className={styles.ok}>{t("capabilities.health.ok")}</span>;
    case "no_datasets":
      return <span className={styles.none}>{t("capabilities.health.no_datasets")}</span>;
    default:
      return (
        <span className={styles.stack}>
          <Warning>{t(`capabilities.health.${summary.health}`)}</Warning>
          {degraded.length > 0 ? (
            <span className={styles.small}>
              {t("capabilities.health.sources", { sources: degraded.join(", ") })}
            </span>
          ) : null}
        </span>
      );
  }
}

export function FreshnessCell({ summary }: { summary: CapabilitySummary }) {
  const t = useT();
  const freshness = summary.freshness;
  if (freshness == null) return <span>{t("capabilities.none")}</span>;
  return (
    <span className={styles.stack}>
      <span>
        {freshness.ageSeconds == null
          ? t("capabilities.freshness.unknown")
          : span(freshness.ageSeconds, t)}{" "}
        <span className={styles.muted}>
          {t("capabilities.freshness.target", { target: span(freshness.targetSeconds, t) })}
        </span>
      </span>
      <span>
        <span className={styles.mono}>{freshness.dataset}</span>{" "}
        {freshness.status === "late" ? <Warning>{t("capabilities.freshness.late")}</Warning> : null}
      </span>
    </span>
  );
}

function NotebookCounts({ summary }: { summary: CapabilitySummary }) {
  const t = useT();
  const prod = summary.notebooksInProd ?? 0;
  const newer = summary.notebooksNewerInTest ?? 0;
  const testOnly = summary.notebooksTestOnly ?? 0;
  if (prod + newer + testOnly === 0) return <span>{t("capabilities.list.noNotebooks")}</span>;
  return (
    <span className={styles.chips}>
      {prod > 0 ? (
        <Chip shape="box" mono>
          {t("capabilities.list.inProd", { count: prod })}
        </Chip>
      ) : null}
      {newer > 0 ? (
        <Chip shape="box" mono dashed>
          {t("capabilities.list.newerInTest", { count: newer })}
        </Chip>
      ) : null}
      {testOnly > 0 ? (
        <Chip shape="box" mono dashed>
          {t("capabilities.list.testOnly", { count: testOnly })}
        </Chip>
      ) : null}
    </span>
  );
}

function Products({
  summary,
  products,
}: {
  summary: CapabilitySummary;
  products: ReadonlyMap<string, string>;
}) {
  const t = useT();
  const home = summary.sourceIds ?? [];
  const inputs = summary.inputSourceIds ?? [];
  if (home.length + inputs.length === 0) return <span>{t("capabilities.list.noProducts")}</span>;
  const name = (id: string) => products.get(id) ?? id;
  return (
    <span>
      <strong>{home.length + inputs.length}</strong>
      {" · "}
      {[
        ...home.map(name),
        ...inputs.map((id) => t("capabilities.list.readSilver", { product: name(id) })),
      ].join(", ")}
    </span>
  );
}

function CapabilityRow({
  summary,
  products,
}: {
  summary: CapabilitySummary;
  products: ReadonlyMap<string, string>;
}) {
  const t = useT();
  const teams = summary.teamIds ?? [];
  const datasets = summary.datasets ?? [];
  return (
    <tr>
      <td data-label={t("capabilities.list.capability")}>
        <span className={styles.stack}>
          <InAppLink href={capabilityHref(summary.capability)} className={styles.capabilityLink}>
            {t(`capability.${summary.capability}`)}
          </InAppLink>
          {teams.length > 0 ? <span className={styles.small}>{teams.join(", ")}</span> : null}
        </span>
      </td>
      <td data-label={t("capabilities.list.datasets")}>
        {datasets.length === 0 ? (
          <span className={styles.muted}>{t("capabilities.list.noDatasets")}</span>
        ) : (
          <span className={styles.chips}>
            {datasets.map((dataset) => (
              <Chip key={dataset} shape="box" mono>
                {dataset}
              </Chip>
            ))}
          </span>
        )}
      </td>
      <td data-label={t("capabilities.list.products")}>
        <Products summary={summary} products={products} />
      </td>
      <td data-label={t("capabilities.list.health")}>
        <HealthCell summary={summary} />
      </td>
      <td data-label={t("capabilities.list.freshness")}>
        <FreshnessCell summary={summary} />
      </td>
      <td data-label={t("capabilities.list.notebooks")}>
        <NotebookCounts summary={summary} />
      </td>
    </tr>
  );
}

/** "3 new flow versions registered", per part, and what the notebook sync refused. */
export function SyncResult({ result }: { result: SyncResults }) {
  const t = useT();
  const refused = result.notebooks?.refused ?? [];
  const head = result.flows?.headCommitSha ?? result.notebooks?.headCommitSha;
  return (
    <div role="status" className={styles.status}>
      <p>
        {result.flows === undefined
          ? null
          : `${t("capabilities.sync.flows", { count: result.flows.registered?.length ?? 0 })} `}
        {result.connectors === undefined
          ? null
          : `${t("capabilities.sync.connectors", { count: result.connectors.registered?.length ?? 0 })} `}
        {result.notebooks === undefined
          ? null
          : t("capabilities.sync.notebooks", { count: result.notebooks.registered?.length ?? 0 })}
        {head === undefined ? null : (
          <>
            {" "}
            {t("capabilities.sync.head")}{" "}
            <span className={styles.mono} title={head}>
              {shortSha(head)}
            </span>
          </>
        )}
      </p>
      {refused.length > 0 ? (
        <ul className={styles.refusedList} aria-label={t("capabilities.sync.refusedLabel")}>
          {refused.map((item) => (
            <li key={`${item.path}-${item.reason}`}>
              <span className={styles.mono}>{item.path}</span>
              {": "}
              {t(refusalKey(item.reason) ?? "capabilities.error.conflict")}
            </li>
          ))}
        </ul>
      ) : null}
    </div>
  );
}

export function SyncButton() {
  const t = useT();
  const sync = useSyncAll();
  return (
    <div className={styles.syncControl}>
      <Button disabled={sync.isPending} onClick={() => sync.mutate()}>
        {sync.isPending ? t("capabilities.sync.pending") : t("capabilities.sync.action")}
      </Button>
      <div aria-live="polite" className={styles.liveRegion}>
        {sync.isSuccess ? <SyncResult result={sync.data} /> : null}
      </div>
      {sync.isError ? <ErrorNotice error={sync.error} /> : null}
    </div>
  );
}

function StoppedSources({ access }: { access: CapabilityAccess }) {
  const definitions = useQuery({ ...definitionsQueryOptions, enabled: access.read });
  const stopped = (definitions.data ?? []).filter((definition) => definition.stopped != null);
  if (stopped.length === 0) return null;
  return (
    <div className={styles.banners}>
      {stopped.map((definition) => (
        <StopBanner key={definition.connectorId} definition={definition} />
      ))}
    </div>
  );
}

function List({ access, user }: { access: CapabilityAccess; user: SessionUser }) {
  const t = useT();
  const locale = useLocale();
  const list = useQuery(capabilitiesQueryOptions);
  const products = useProducts(access.read);
  const now = new Date();
  const asOf = utcTime(now.toISOString(), locale, now);
  const summaries = list.data ?? [];
  const productCount = new Set(summaries.flatMap((s) => s.sourceIds ?? [])).size;
  const notebookCount = summaries.reduce(
    (sum, s) => sum + (s.notebooksInProd ?? 0) + (s.notebooksTestOnly ?? 0),
    0,
  );
  return (
    <>
      <PageHeader
        breadcrumbs={[
          { label: t("shell.nav.platform") },
          { label: t("capabilities.title"), href: capabilityRoutePaths.list },
        ]}
        title={t("capabilities.title")}
        actions={access.manage ? <SyncButton /> : undefined}
        description={
          <>
            {t("capabilities.list.intro")}{" "}
            {list.data === undefined
              ? null
              : t("capabilities.list.counts", {
                  capabilities: summaries.length,
                  products: productCount,
                  notebooks: notebookCount,
                  time: asOf,
                })}
          </>
        }
      />
      {access.manage ? null : <p className={styles.notice}>{t("capabilities.readOnly")}</p>}
      <StoppedSources access={access} />
      <Window
        id="capabilities.list"
        title={t("capabilities.title")}
        icon="list"
        note={t("capabilities.list.note", { time: asOf })}
        initiallyActive
      >
        {list.isPending ? <Loading /> : null}
        {list.isError ? <ErrorNotice error={list.error} /> : null}
        {list.data !== undefined ? (
          <>
            <DataTable label={t("capabilities.list.caption")} stack>
              <thead>
                <tr>
                  <th scope="col">{t("capabilities.list.capability")}</th>
                  <th scope="col">{t("capabilities.list.datasets")}</th>
                  <th scope="col">{t("capabilities.list.products")}</th>
                  <th scope="col">{t("capabilities.list.health")}</th>
                  <th scope="col">{t("capabilities.list.freshness")}</th>
                  <th scope="col">{t("capabilities.list.notebooks")}</th>
                </tr>
              </thead>
              <tbody>
                {summaries.map((summary) => (
                  <CapabilityRow key={summary.capability} summary={summary} products={products} />
                ))}
              </tbody>
            </DataTable>
            <p className={styles.footnote}>{t("capabilities.list.footnote")}</p>
          </>
        ) : null}
      </Window>
      {access.manage ? <FlowsWaitingForPromotion /> : null}
      {user.roles.includes("platform_admin") || user.roles.includes("soc_lead") ? (
        <Window id="capabilities.canaries" title={t("admin.canary.title")} icon="seal">
          <p className={styles.muted}>{t("admin.canary.intro")}</p>
          <CanaryList roles={user.roles} compact />
        </Window>
      ) : null}
    </>
  );
}

/**
 * Platform › Capabilities (NB-070, ADR 0021 section 8, mockup screen 5): one row per
 * capability with the Gold datasets it promises, the products feeding it, health with ▲
 * and words, freshness against the target, and the state of its notebooks. Sync from
 * repository (platform admins), the stopped sources and the PROD canaries sit here too,
 * because the Sources, Connectors and Flows pages redirect here.
 */
export function CapabilitiesPage() {
  return (
    <div className={styles.page}>
      <AccessGate>{(access, user) => <List access={access} user={user} />}</AccessGate>
    </div>
  );
}
