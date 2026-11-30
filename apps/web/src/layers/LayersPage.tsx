import { useQuery } from "@tanstack/react-query";
import { useId, useMemo, useState, type ReactNode } from "react";

import { capabilitiesQueryOptions } from "../capabilities/api";
import { compactCount, dayLabel } from "../capabilities/format";
import { capabilityHref, capabilityRoutePaths, type CapabilityName } from "../capabilities/paths";

import styles from "../admin/Admin.module.css";
import { LoadFailed, NoAccess, Pending } from "../admin/parts";
import { DateTime } from "../findings/shared";
import { Dialog, NoteField } from "../flows/Dialog";
import { meQueryOptions } from "../home/queries";
import { useLocale, useT } from "../i18n";
import { DataTable, InAppLink, PageHeader, Window, type WindowIconKind } from "../ui";
import { mayDeactivateBackend, maySeeLayers } from "./access";
import {
  BACKEND_ID_RE,
  backendQueryOptions,
  backendsQueryOptions,
  bronzeStatsQueryOptions,
  layersErrorKey,
  layerStatusQueryOptions,
  statsWindow,
  STATS_DAYS,
  useDeactivateBackend,
  type BronzeStatsDay,
  type LayerBackend,
  type LayerBackendSummary,
  type LayerStatus,
} from "./api";
import { formatBytes, layerKey, type Layer } from "./format";
import { JustificationField, justificationAccepted } from "./JustificationField";
import css from "./Layers.module.css";

const REASON_MAX = 2000;

function useNumber(): (value: number) => string {
  const locale = useLocale();
  const format = useMemo(() => new Intl.NumberFormat(locale), [locale]);
  return (value) => format.format(value);
}

function useBytes(): (value: number) => string {
  const locale = useLocale();
  return (value) => formatBytes(value, locale);
}

/** A window id from a title: lower case, dashes (never a record value). */
function windowId(title: string): string {
  return (
    title
      .toLowerCase()
      .replace(/[^a-z0-9]+/g, "-")
      .replace(/^-|-$/g, "") || "section"
  );
}

function Section({
  title,
  intro,
  level = 2,
  icon = "layers",
  children,
}: {
  title: string;
  intro?: string;
  /** 3 inside a layer's window (BD-007). */
  level?: 2 | 3;
  icon?: WindowIconKind;
  children: ReactNode;
}) {
  const id = useId();
  if (level === 2) {
    return (
      <Window id={`pipeline.${windowId(title)}`} title={title} icon={icon}>
        {intro === undefined ? null : <p className={styles.muted}>{intro}</p>}
        {children}
      </Window>
    );
  }
  const Heading = "h3";
  return (
    <section className={css.section} aria-labelledby={id}>
      <Heading id={id} className={styles.h3}>
        {title}
      </Heading>
      {intro === undefined ? null : <p className={styles.muted}>{intro}</p>}
      {children}
    </section>
  );
}

/**
 * A layer's part of the page (BD-007): headed by its name, "Bronze", "Silver" or "Gold",
 * with what the layer holds as the explanation, then what the page counts of it.
 */
function LayerSection({ layer, children }: { layer: Layer; children: ReactNode }) {
  const t = useT();
  return (
    <Window
      id={`pipeline.layer-${layer}`}
      title={t(layerKey(layer))}
      icon="layers"
      initiallyActive={layer === "bronze"}
    >
      <div className={`${css.layer} ${css[`layer-${layer}`] ?? ""}`} data-layer={layer}>
        <p className={styles.muted}>{t(`layers.layer.${layer}.hint`)}</p>
        {children}
      </div>
    </Window>
  );
}

/** Each source's home capability, from `listCapabilities` (the same three readers). */
function useHomes(): ReadonlyMap<string, CapabilityName> {
  const list = useQuery({ ...capabilitiesQueryOptions, retry: false });
  return useMemo(() => {
    const homes = new Map<string, CapabilityName>();
    for (const summary of list.data ?? []) {
      for (const source of summary.sourceIds ?? []) homes.set(source, summary.capability);
    }
    return homes;
  }, [list.data]);
}

/** A source id, linked to its Bronze card on its capability page (ADR 0021 section 8). */
function SourceLink({
  sourceId,
  homes,
}: {
  sourceId: string;
  homes: ReadonlyMap<string, CapabilityName>;
}) {
  const home = homes.get(sourceId);
  if (home === undefined) return <>{sourceId}</>;
  return <InAppLink href={`${capabilityHref(home)}#source-${sourceId}`}>{sourceId}</InAppLink>;
}

/**
 * The grid of the mockup: sources down, grouped under their capability, the window's UTC
 * days across, the total on the right; ▲ where the byte budget dropped payloads.
 */
function BronzeGrid() {
  const t = useT();
  const locale = useLocale();
  const homes = useHomes();
  const window = useMemo(() => statsWindow(new Date()), []);
  const stats = useQuery(bronzeStatsQueryOptions(window));
  if (stats.isPending) return <Pending />;
  if (stats.isError) return <Failed error={stats.error} onRetry={() => void stats.refetch()} />;
  const days = [...new Set((stats.data.days ?? []).map((d) => d.day))].sort();
  if (days.length === 0) return <p className={styles.muted}>{t("layers.daily.empty")}</p>;
  const cell = new Map((stats.data.days ?? []).map((d) => [`${d.sourceId}|${d.day}`, d]));
  const sources = [...new Set((stats.data.days ?? []).map((d) => d.sourceId))];
  const groups = new Map<string, string[]>();
  for (const source of sources) {
    const home = homes.get(source) ?? "";
    groups.set(home, [...(groups.get(home) ?? []), source].sort());
  }
  const order = [...groups.keys()].sort((a, b) =>
    a === "" ? 1 : b === "" ? -1 : a.localeCompare(b),
  );
  const total = (source: string) =>
    days.reduce((sum, day) => sum + (cell.get(`${source}|${day}`)?.items ?? 0), 0);
  return (
    <DataTable label={t("layers.grid.caption", { days: days.length })} density="tight">
      <thead>
        <tr>
          <th scope="col">{t("layers.sources.source")}</th>
          {days.map((day) => (
            <th key={day} scope="col" data-align="end">
              {dayLabel(day, locale)}
            </th>
          ))}
          <th scope="col" data-align="end">
            {t("layers.grid.total", { days: days.length })}
          </th>
        </tr>
      </thead>
      {order.map((home) => (
        <tbody key={home === "" ? "-" : home}>
          <tr>
            <th scope="rowgroup" colSpan={days.length + 2}>
              {home === "" ? (
                t("layers.grid.noCapability")
              ) : (
                <InAppLink href={capabilityHref(home as CapabilityName)}>
                  {t(`capability.${home}`)}
                </InAppLink>
              )}
            </th>
          </tr>
          {(groups.get(home) ?? []).map((source) => (
            <tr key={source} data-source={source}>
              <th scope="row">
                <SourceLink sourceId={source} homes={homes} />
              </th>
              {days.map((day) => {
                const value = cell.get(`${source}|${day}`);
                const dropped = (value?.droppedBudget ?? 0) > 0;
                return (
                  <td key={day} data-align="end" className={dropped ? css.warning : undefined}>
                    {dropped ? <span aria-hidden="true">▲ </span> : null}
                    {compactCount(value?.items ?? 0, locale)}
                    {dropped ? (
                      <span className="visually-hidden"> {t("layers.grid.dropped")}</span>
                    ) : null}
                  </td>
                );
              })}
              <td data-align="end">
                <strong>{compactCount(total(source), locale)}</strong>
              </td>
            </tr>
          ))}
        </tbody>
      ))}
    </DataTable>
  );
}

function Failed({ error, onRetry }: { error: unknown; onRetry: () => void }) {
  const t = useT();
  return <LoadFailed message={t(layersErrorKey(error))} onRetry={onRetry} />;
}

function Hash({ value }: { value: string | null | undefined }) {
  if (value == null) return null;
  return (
    <code className={styles.mono} title={value}>
      {value.slice(0, 12)}
    </code>
  );
}

function BackendsTable({ backends }: { backends: readonly LayerBackendSummary[] }) {
  const t = useT();
  const number = useNumber();
  return (
    <div className={styles.tableWrap}>
      <table className={styles.table}>
        <caption className={css.caption}>{t("layers.backends.caption")}</caption>
        <thead>
          <tr>
            <th scope="col">{t("layers.backends.backend")}</th>
            <th scope="col">{t("layers.backends.state")}</th>
            <th scope="col">{t("layers.backends.capabilities")}</th>
            <th scope="col">{t("layers.backends.cap")}</th>
            <th scope="col">{t("layers.backends.version")}</th>
            <th scope="col">{t("layers.backends.shipping")}</th>
          </tr>
        </thead>
        <tbody>
          {backends.map((backend) => (
            <tr key={backend.id} data-backend={backend.id}>
              <th scope="row">
                <span className={styles.mono}>{backend.id}</span>{" "}
                <span className={styles.muted}>
                  {t(backend.builtin ? "layers.backends.builtin" : "layers.backends.external")}
                </span>
              </th>
              <td>
                <span className={`${backend.active ? styles.badgeSuccess : styles.badgeNeutral}`}>
                  {t(backend.active ? "layers.backends.active" : "layers.backends.inactive")}
                </span>
                {backend.activatedAt == null ? null : (
                  <span className={styles.muted}>
                    {" "}
                    <DateTime iso={backend.activatedAt} />
                  </span>
                )}
              </td>
              <td>
                {(backend.capabilities ?? []).length === 0
                  ? t("layers.none")
                  : (backend.capabilities ?? [])
                      .map((capability) => t(`layers.capability.${capability}`))
                      .join(", ")}
              </td>
              <td>{t(`layers.classification.${backend.classificationCap ?? "cid"}`)}</td>
              <td>
                {backend.adapterVersion == null ? (
                  t("layers.none")
                ) : (
                  <span className={styles.mono}>{backend.adapterVersion}</span>
                )}{" "}
                <Hash value={backend.configurationSha256} />
              </td>
              <td>
                {backend.builtin
                  ? t("layers.backends.local")
                  : t("layers.backends.lag", {
                      lag:
                        backend.shipLagSeconds == null
                          ? t("layers.notCounted")
                          : t("layers.seconds", { count: backend.shipLagSeconds }),
                      unshipped: number(backend.unshippedItems ?? 0),
                    })}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

function Retention({ status }: { status: LayerStatus }) {
  const t = useT();
  const bytes = useBytes();
  const { retention } = status;
  return (
    <dl className={css.facts}>
      <div>
        <dt>{t("layers.retention.unlinked")}</dt>
        <dd>{t("layers.days", { count: retention.unlinkedDays ?? 14 })}</dd>
      </div>
      <div>
        <dt>{t("layers.retention.linked")}</dt>
        <dd>{t("layers.retention.linkedValue")}</dd>
      </div>
      <div>
        <dt>{t("layers.retention.testing")}</dt>
        <dd>{t("layers.days", { count: retention.testingDays ?? 2 })}</dd>
      </div>
      <div>
        <dt>{t("layers.retention.seals")}</dt>
        <dd>{t("layers.years", { count: retention.sealYears ?? 10 })}</dd>
      </div>
      <div>
        <dt>{t("layers.retention.budget")}</dt>
        <dd>{bytes(retention.maxBytesPerSourceDay ?? 2 * 1024 ** 3)}</dd>
      </div>
    </dl>
  );
}

function Integrity({ status }: { status: LayerStatus }) {
  const t = useT();
  const number = useNumber();
  const { seals } = status;
  const failed = (seals.failedHours ?? 0) > 0 || (status.integrityFailures ?? 0) > 0;
  return (
    <>
      <dl className={css.facts}>
        <div data-fact="sealed">
          <dt>{t("layers.seals.sealed")}</dt>
          <dd>{number(seals.sealedHours ?? 0)}</dd>
        </div>
        <div data-fact="verified">
          <dt>{t("layers.seals.verified")}</dt>
          <dd>{number(seals.verifiedHours ?? 0)}</dd>
        </div>
        <div data-fact="failed">
          <dt>{t("layers.seals.failed")}</dt>
          <dd>{number(seals.failedHours ?? 0)}</dd>
        </div>
        <div>
          <dt>{t("layers.seals.last")}</dt>
          <dd>
            {seals.lastSealedAt == null ? t("layers.none") : <DateTime iso={seals.lastSealedAt} />}
          </dd>
        </div>
        <div data-fact="integrity">
          <dt>{t("layers.integrity.failures")}</dt>
          <dd>{number(status.integrityFailures ?? 0)}</dd>
        </div>
        <div data-fact="evidence">
          <dt>{t("layers.evidence.items")}</dt>
          <dd>{number(status.evidenceItems ?? 0)}</dd>
        </div>
      </dl>
      <p className={failed ? css.warning : styles.muted}>
        {t(failed ? "layers.integrity.failedNote" : "layers.integrity.okNote")}
      </p>
    </>
  );
}

type SourceCounts = NonNullable<LayerStatus["sources"]>[number];

/** The window's sources, in id order. */
function useSources(status: LayerStatus): readonly SourceCounts[] {
  return useMemo(
    () => [...(status.sources ?? [])].sort((a, b) => a.sourceId.localeCompare(b.sourceId)),
    [status.sources],
  );
}

/** Bronze: what the intake kept per source, its size and the payloads the budget dropped. */
function BronzeSourcesTable({ status }: { status: LayerStatus }) {
  const t = useT();
  const number = useNumber();
  const bytes = useBytes();
  const sources = useSources(status);
  const homes = useHomes();
  if (sources.length === 0) return <p className={styles.muted}>{t("layers.sources.empty")}</p>;
  return (
    <div className={styles.tableWrap}>
      <table className={styles.table}>
        <caption className={css.caption}>{t("layers.bronze.caption")}</caption>
        <thead>
          <tr>
            <th scope="col">{t("layers.sources.source")}</th>
            <th scope="col">{t("layers.sources.ceiling")}</th>
            <th scope="col">{t("layers.sources.bronze")}</th>
            <th scope="col">{t("layers.sources.size")}</th>
            <th scope="col">{t("layers.sources.dropped")}</th>
          </tr>
        </thead>
        <tbody>
          {sources.map((source) => (
            <tr key={source.sourceId} data-source={source.sourceId}>
              <th scope="row" className={styles.mono}>
                <SourceLink sourceId={source.sourceId} homes={homes} />
              </th>
              <td>{t(`layers.classification.${source.classification}`)}</td>
              {source.bronzeEnabled ? (
                <>
                  <td>{number(source.bronzeItems ?? 0)}</td>
                  <td>{bytes(source.bronzeBytes ?? 0)}</td>
                  <td className={(source.droppedBudget ?? 0) > 0 ? css.warning : undefined}>
                    {number(source.droppedBudget ?? 0)}
                  </td>
                </>
              ) : (
                <td colSpan={3} className={styles.muted}>
                  {t("layers.sources.notRecorded")}
                </td>
              )}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

/** Silver: what the Silver flow made of each source's Bronze items. */
function SilverSourcesTable({ status }: { status: LayerStatus }) {
  const t = useT();
  const number = useNumber();
  const sources = useSources(status);
  const homes = useHomes();
  if (sources.length === 0) return <p className={styles.muted}>{t("layers.sources.empty")}</p>;
  return (
    <div className={styles.tableWrap}>
      <table className={styles.table}>
        <caption className={css.caption}>{t("layers.silver.caption")}</caption>
        <thead>
          <tr>
            <th scope="col">{t("layers.sources.source")}</th>
            <th scope="col">{t("layers.silver.signals")}</th>
            <th scope="col">{t("layers.silver.ignored")}</th>
            <th scope="col">{t("layers.silver.rejected")}</th>
            <th scope="col">{t("layers.silver.duplicates")}</th>
          </tr>
        </thead>
        <tbody>
          {sources.map((source) => (
            <tr key={source.sourceId} data-source={source.sourceId}>
              <th scope="row" className={styles.mono}>
                <SourceLink sourceId={source.sourceId} homes={homes} />
              </th>
              <td data-count="signals">{number(source.silverSignals ?? 0)}</td>
              <td data-count="ignored">{number(source.ignored ?? 0)}</td>
              <td data-count="rejected">{number(source.rejected ?? 0)}</td>
              <td data-count="duplicates">{number(source.duplicates ?? 0)}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

/** Gold: the work items each source's signals opened or joined. */
function GoldSourcesTable({ status }: { status: LayerStatus }) {
  const t = useT();
  const number = useNumber();
  const sources = useSources(status);
  const homes = useHomes();
  if (sources.length === 0) return <p className={styles.muted}>{t("layers.sources.empty")}</p>;
  return (
    <div className={styles.tableWrap}>
      <table className={styles.table}>
        <caption className={css.caption}>{t("layers.gold.caption")}</caption>
        <thead>
          <tr>
            <th scope="col">{t("layers.sources.source")}</th>
            <th scope="col">{t("layers.gold.opened")}</th>
            <th scope="col">{t("layers.gold.joined")}</th>
          </tr>
        </thead>
        <tbody>
          {sources.map((source) => (
            <tr key={source.sourceId} data-source={source.sourceId}>
              <th scope="row" className={styles.mono}>
                <SourceLink sourceId={source.sourceId} homes={homes} />
              </th>
              <td data-count="opened">{number(source.goldOpened ?? 0)}</td>
              <td data-count="joined">{number(source.goldJoined ?? 0)}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

function Gaps({ status }: { status: LayerStatus }) {
  const t = useT();
  const number = useNumber();
  const gaps = status.gaps ?? [];
  if (gaps.length === 0) return <p className={styles.muted}>{t("layers.gaps.none")}</p>;
  return (
    <div className={styles.tableWrap}>
      <table className={styles.table}>
        <caption className={css.caption}>{t("layers.gaps.caption")}</caption>
        <thead>
          <tr>
            <th scope="col">{t("layers.gaps.day")}</th>
            <th scope="col">{t("layers.backends.backend")}</th>
            <th scope="col">{t("layers.sources.source")}</th>
            <th scope="col">{t("layers.gaps.count")}</th>
          </tr>
        </thead>
        <tbody>
          {gaps.map((gap) => (
            <tr key={`${gap.backendId}-${gap.sourceId}-${gap.day}`}>
              <th scope="row">{gap.day}</th>
              <td className={styles.mono}>{gap.backendId}</td>
              <td className={styles.mono}>{gap.sourceId}</td>
              <td className={css.warning}>{number(gap.count)}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

function DailyBronze() {
  const t = useT();
  const number = useNumber();
  const bytes = useBytes();
  const window = useMemo(() => statsWindow(new Date()), []);
  const stats = useQuery(bronzeStatsQueryOptions(window));
  if (stats.isPending) return <Pending />;
  if (stats.isError) return <Failed error={stats.error} onRetry={() => void stats.refetch()} />;
  const days = [...(stats.data.days ?? [])].sort(
    (a: BronzeStatsDay, b: BronzeStatsDay) =>
      b.day.localeCompare(a.day) || a.sourceId.localeCompare(b.sourceId),
  );
  if (days.length === 0) return <p className={styles.muted}>{t("layers.daily.empty")}</p>;
  return (
    <div className={styles.tableWrap}>
      <table className={styles.table}>
        <caption className={css.caption}>{t("layers.daily.caption", { days: STATS_DAYS })}</caption>
        <thead>
          <tr>
            <th scope="col">{t("layers.gaps.day")}</th>
            <th scope="col">{t("layers.sources.source")}</th>
            <th scope="col">{t("layers.daily.items")}</th>
            <th scope="col">{t("layers.daily.outcomes")}</th>
            <th scope="col">{t("layers.sources.size")}</th>
            <th scope="col">{t("layers.sources.dropped")}</th>
          </tr>
        </thead>
        <tbody>
          {days.map((day) => (
            <tr key={`${day.day}-${day.sourceId}`}>
              <th scope="row">{day.day}</th>
              <td className={styles.mono}>{day.sourceId}</td>
              <td>{number(day.items)}</td>
              <td>
                {t("layers.daily.outcomeValue", {
                  emitted: number(day.emitted ?? 0),
                  ignored: number(day.ignored ?? 0),
                  rejected: number(day.rejected ?? 0),
                  duplicate: number(day.duplicate ?? 0),
                })}
                {(day.awaitingOutcome ?? 0) > 0 ? (
                  <span data-count="awaiting">
                    {t("layers.daily.awaiting", { awaiting: number(day.awaitingOutcome ?? 0) })}
                  </span>
                ) : null}
              </td>
              <td>{bytes(day.bytes ?? 0)}</td>
              <td className={(day.droppedBudget ?? 0) > 0 ? css.warning : undefined}>
                {number(day.droppedBudget ?? 0)}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

function Shipping({ backend }: { backend: LayerBackend }) {
  const t = useT();
  const number = useNumber();
  const rows = backend.shipping ?? [];
  if (rows.length === 0) return <p className={styles.muted}>{t("layers.shipping.none")}</p>;
  return (
    <div className={styles.tableWrap}>
      <table className={styles.table}>
        <caption className={css.caption}>
          {t("layers.shipping.caption", { backend: backend.backend.id })}
        </caption>
        <thead>
          <tr>
            <th scope="col">{t("layers.sources.source")}</th>
            <th scope="col">{t("layers.shipping.lastShipped")}</th>
            <th scope="col">{t("layers.shipping.lastReconciled")}</th>
            <th scope="col">{t("layers.shipping.lag")}</th>
            <th scope="col">{t("layers.shipping.unshipped")}</th>
            <th scope="col">{t("layers.shipping.mismatched")}</th>
            <th scope="col">{t("layers.shipping.gaps")}</th>
          </tr>
        </thead>
        <tbody>
          {rows.map((row) => (
            <tr key={row.sourceId}>
              <th scope="row" className={styles.mono}>
                {row.sourceId}
              </th>
              <td>
                <DateTime iso={row.lastShippedAt} />
              </td>
              <td>
                <DateTime iso={row.lastReconciledAt} />
              </td>
              <td>
                {row.lagSeconds == null
                  ? t("layers.notCounted")
                  : t("layers.seconds", { count: row.lagSeconds })}
              </td>
              <td>{number(row.unshippedItems ?? 0)}</td>
              <td className={(row.mismatchedHours ?? 0) > 0 ? css.warning : undefined}>
                {number(row.mismatchedHours ?? 0)}
              </td>
              <td className={(row.gaps ?? 0) > 0 ? css.warning : undefined}>
                {number(row.gaps ?? 0)}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

function Reports({ backend }: { backend: LayerBackend }) {
  const t = useT();
  const reports = [...(backend.reports ?? [])].sort((a, b) =>
    b.uploadedAt.localeCompare(a.uploadedAt),
  );
  if (reports.length === 0) return <p className={styles.muted}>{t("layers.reports.none")}</p>;
  return (
    <ul className={css.reports}>
      {reports.map((report) => {
        const failed = report.cases.filter((item) => !item.passed);
        return (
          <li key={report.id} className={css.report} data-report={report.id}>
            <p>
              <span className={`${report.passed ? styles.badgeSuccess : styles.badgeDanger}`}>
                {t(report.passed ? "layers.reports.passed" : "layers.reports.failed")}
              </span>{" "}
              {t("layers.reports.summary", {
                version: report.adapterVersion,
                environment: t(`layers.reports.environment.${report.environment}`),
                passed: report.cases.length - failed.length,
                total: report.cases.length,
              })}
            </p>
            <p className={styles.muted}>
              {t("layers.reports.facts", { user: report.uploadedBy, key: report.keyId })}{" "}
              <DateTime iso={report.ranAt} /> · {t("layers.reports.config")}{" "}
              <Hash value={report.configurationSha256} /> · {t("layers.reports.sha")}{" "}
              <Hash value={report.reportSha256} /> ·{" "}
              {t(
                report.signatureVerified
                  ? "layers.reports.signatureVerified"
                  : "layers.reports.signatureUnverified",
              )}
            </p>
            <details>
              <summary>{t("layers.reports.cases")}</summary>
              <ul className={css.cases}>
                {report.cases.map((item) => (
                  <li key={item.case}>
                    <span className={item.passed ? undefined : css.warning}>
                      {t(item.passed ? "layers.reports.casePassed" : "layers.reports.caseFailed", {
                        case: t(`layers.case.${item.case}`),
                      })}
                    </span>
                    {item.message == null ? null : (
                      <code className={styles.mono}> {item.message}</code>
                    )}
                  </li>
                ))}
              </ul>
            </details>
          </li>
        );
      })}
    </ul>
  );
}

function Activations({ backend }: { backend: LayerBackend }) {
  const t = useT();
  const rows = [...(backend.activations ?? [])].sort((a, b) => b.at.localeCompare(a.at));
  if (rows.length === 0) return <p className={styles.muted}>{t("layers.activations.none")}</p>;
  return (
    <div className={styles.tableWrap}>
      <table className={styles.table}>
        <caption className={css.caption}>
          {t("layers.activations.caption", { backend: backend.backend.id })}
        </caption>
        <thead>
          <tr>
            <th scope="col">{t("layers.activations.at")}</th>
            <th scope="col">{t("layers.activations.kind")}</th>
            <th scope="col">{t("layers.activations.people")}</th>
            <th scope="col">{t("layers.backends.version")}</th>
            <th scope="col">{t("layers.activations.why")}</th>
          </tr>
        </thead>
        <tbody>
          {rows.map((row) => (
            <tr key={row.id}>
              <th scope="row">
                <DateTime iso={row.at} />
              </th>
              <td>{t(`layers.activations.kind.${row.kind}`)}</td>
              <td>
                {row.kind === "activate"
                  ? t("layers.activations.activatedBy", {
                      actor: row.actorId,
                      requester: row.requestedBy ?? t("layers.none"),
                      owner: row.ownerApprovedBy ?? t("layers.none"),
                    })
                  : t("layers.activations.deactivatedBy", { actor: row.actorId })}
              </td>
              <td>
                {row.adapterVersion == null ? null : (
                  <span className={styles.mono}>{row.adapterVersion} </span>
                )}
                {row.instanceId == null ? null : (
                  <span className={styles.mono}>{row.instanceId} </span>
                )}
                <Hash value={row.configurationSha256} />
              </td>
              <td className={css.text}>
                {row.justification == null ? null : <p>{row.justification}</p>}
                {row.reason === undefined || row.reason === "" ? null : (
                  <p className={styles.muted}>{row.reason}</p>
                )}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

function DeactivateControl({ backendId }: { backendId: string }) {
  const t = useT();
  const deactivate = useDeactivateBackend();
  const [open, setOpen] = useState(false);
  const [reason, setReason] = useState("");
  const [justification, setJustification] = useState("");
  const close = () => {
    setOpen(false);
    setReason("");
    setJustification("");
    deactivate.reset();
  };
  const canSubmit = reason.trim() !== "" && justificationAccepted(justification, false);
  return (
    <>
      <button
        type="button"
        className={`${styles.button} ${css.danger}`}
        onClick={() => setOpen(true)}
      >
        {t("layers.deactivate.action", { backend: backendId })}
      </button>
      {deactivate.isSuccess && !open ? (
        <p role="status" className={css.success}>
          {t("layers.deactivate.done", { backend: backendId })}
        </p>
      ) : null}
      {open ? (
        <Dialog
          title={t("layers.deactivate.title", { backend: backendId })}
          description={<p>{t("layers.deactivate.body")}</p>}
          submitLabel={t("layers.deactivate.submit")}
          pending={deactivate.isPending}
          canSubmit={canSubmit}
          danger
          onClose={close}
          onSubmit={() => {
            const trimmed = justification.trim();
            deactivate.mutate(
              {
                backendId,
                body: {
                  reason: reason.trim(),
                  ...(trimmed === "" ? {} : { justification: trimmed }),
                },
              },
              { onSuccess: () => setOpen(false) },
            );
          }}
        >
          <NoteField
            label={t("layers.deactivate.reason")}
            hint={t("layers.audited")}
            value={reason}
            required
            maxLength={REASON_MAX}
            onChange={setReason}
          />
          <JustificationField value={justification} onChange={setJustification} required={false} />
          {deactivate.isError ? (
            <p role="alert" className={css.warning}>
              {t(layersErrorKey(deactivate.error))}
            </p>
          ) : null}
        </Dialog>
      ) : null}
    </>
  );
}

function ExternalBackend({ backendId, roles }: { backendId: string; roles: readonly string[] }) {
  const t = useT();
  const headingId = useId();
  const detail = useQuery(backendQueryOptions(backendId));
  return (
    <article className={css.backend} aria-labelledby={headingId} data-backend-detail={backendId}>
      <h3 id={headingId} className={styles.h3}>
        {t("layers.external.title", { backend: backendId })}
      </h3>
      {detail.isPending ? <Pending /> : null}
      {detail.isError ? (
        <Failed error={detail.error} onRetry={() => void detail.refetch()} />
      ) : null}
      {detail.data === undefined ? null : (
        <>
          {detail.data.backend.active && mayDeactivateBackend(roles) ? (
            <div className={styles.toolbar}>
              <DeactivateControl backendId={backendId} />
            </div>
          ) : null}
          {detail.data.backend.active && !mayDeactivateBackend(roles) ? (
            <p className={styles.muted}>{t("layers.deactivate.adminsOnly")}</p>
          ) : null}
          <h4 className={css.h4}>{t("layers.shipping.title")}</h4>
          <Shipping backend={detail.data} />
          <h4 className={css.h4}>{t("layers.reports.title")}</h4>
          <Reports backend={detail.data} />
          <h4 className={css.h4}>{t("layers.activations.title")}</h4>
          <Activations backend={detail.data} />
        </>
      )}
    </article>
  );
}

/** The external backends. Ids are checked before they become a request path (GP-013 rule). */
function ExternalBackends({ roles }: { roles: readonly string[] }) {
  const t = useT();
  const backends = useQuery(backendsQueryOptions);
  if (backends.isPending) return <Pending />;
  if (backends.isError) {
    return <Failed error={backends.error} onRetry={() => void backends.refetch()} />;
  }
  const external = backends.data.filter(
    (backend) => !backend.builtin && BACKEND_ID_RE.test(backend.id),
  );
  if (external.length === 0) {
    return <p className={styles.muted}>{t("layers.external.none")}</p>;
  }
  return (
    <>
      {external.map((backend) => (
        <ExternalBackend key={backend.id} backendId={backend.id} roles={roles} />
      ))}
    </>
  );
}

/** The backend in use, then what the page counts under the layer it counts (BD-007). */
function Layers({ roles }: { roles: readonly string[] }) {
  const t = useT();
  const status = useQuery(layerStatusQueryOptions);
  return (
    <>
      {!mayDeactivateBackend(roles) ? (
        <p className={styles.notice}>{t("layers.page.readOnly")}</p>
      ) : null}
      {status.isPending ? <Pending /> : null}
      {status.isError ? (
        <Failed error={status.error} onRetry={() => void status.refetch()} />
      ) : null}
      {status.data === undefined ? null : (
        <>
          {status.data.bronzeEnabled ? null : (
            <p className={css.warning} role="status">
              {t("layers.page.bronzeOff")}
            </p>
          )}
          <p className={styles.muted}>
            {t("layers.page.window")} <DateTime iso={status.data.windowFrom} /> –{" "}
            <DateTime iso={status.data.windowTo} />
          </p>
          <Section
            title={t("layers.backends.title")}
            intro={t("layers.backends.intro")}
            icon="layers"
          >
            <BackendsTable backends={status.data.backends} />
          </Section>
        </>
      )}
      <LayerSection layer="bronze">
        {status.data === undefined ? null : (
          <Section level={3} title={t("layers.bronze.title")} intro={t("layers.bronze.intro")}>
            <BronzeSourcesTable status={status.data} />
          </Section>
        )}
        <Section level={3} title={t("layers.grid.title")} intro={t("layers.grid.intro")}>
          <BronzeGrid />
        </Section>
        <Section level={3} title={t("layers.daily.title")} intro={t("layers.daily.intro")}>
          <DailyBronze />
        </Section>
        {status.data === undefined ? null : (
          <>
            <Section
              level={3}
              title={t("layers.retention.title")}
              intro={t("layers.retention.intro")}
            >
              <Retention status={status.data} />
            </Section>
            <Section level={3} title={t("layers.seals.title")} intro={t("layers.seals.intro")}>
              <Integrity status={status.data} />
            </Section>
            <Section level={3} title={t("layers.gaps.title")} intro={t("layers.gaps.intro")}>
              <Gaps status={status.data} />
            </Section>
          </>
        )}
      </LayerSection>
      {status.data === undefined ? null : (
        <>
          <LayerSection layer="silver">
            <p className={styles.muted}>{t("layers.silver.intro")}</p>
            <SilverSourcesTable status={status.data} />
          </LayerSection>
          <LayerSection layer="gold">
            <p className={styles.muted}>{t("layers.gold.intro")}</p>
            <GoldSourcesTable status={status.data} />
          </LayerSection>
        </>
      )}
      <Section title={t("layers.external.heading")} intro={t("layers.external.intro")} icon="plug">
        <ExternalBackends roles={roles} />
      </Section>
    </>
  );
}

/**
 * Platform › Pipeline (/admin/layers, LY-021, ADR 0019 section 2; NB-070 per ADR 0021
 * section 8: the platform view, every source linked to its capability page, in windows
 * with the Workstation kit). Where Bronze and Silver are kept and how they are doing.
 * The backend in use; then each layer under its name (BD-007):
 * Bronze (items per source, per source and day, retention, seals and integrity, evidence
 * copies, budget drops and gaps), Silver (what the Silver flow made of each source) and
 * Gold (the work items the signals opened or joined); and for an external backend its
 * shipping, conformance reports and activation history with "Deactivate". Counts, ids,
 * hashes and versions only: no Bronze item, payload or work item is shown here (LG13).
 * Platform admins, SOC leads and auditors read it; only platform admins deactivate.
 */
export function LayersPage() {
  const t = useT();
  const me = useQuery(meQueryOptions);
  const roles = me.data?.user.roles;
  return (
    <div className={styles.page}>
      <PageHeader
        breadcrumbs={[
          { label: t("shell.nav.platform") },
          { label: t("layers.page.title"), href: "/admin/layers" },
        ]}
        title={t("layers.page.title")}
        description={
          <>
            {t("layers.page.intro")}{" "}
            <InAppLink href={capabilityRoutePaths.list}>{t("layers.page.capabilities")}</InAppLink>
          </>
        }
      />
      {me.isPending ? <Pending /> : null}
      {me.isError ? <Failed error={me.error} onRetry={() => void me.refetch()} /> : null}
      {roles !== undefined && !maySeeLayers(roles) ? (
        <NoAccess message={t("layers.page.noAccess")} />
      ) : null}
      {roles !== undefined && maySeeLayers(roles) ? <Layers roles={roles} /> : null}
    </div>
  );
}
