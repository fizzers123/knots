import { useQuery } from "@tanstack/react-query";
import { Link } from "@tanstack/react-router";
import { useId, useMemo, type ReactNode } from "react";

import { SourceConnectorLink } from "../connectors/links";
import { readsConnectors } from "../connectors/permissions";
import { DateTime } from "../findings/shared";
import { useLocale, useT } from "../i18n";
import {
  bronzeStatsQueryOptions,
  lastDayWindow,
  layersErrorKey,
  layerStatusQueryOptions,
  sumDays,
} from "../layers/api";
import { formatBytes, inputLayer, layerKey, type Layer } from "../layers/format";
import type { Flow } from "./api";
import styles from "./Flows.module.css";
import { bronzeRows, sourceCountsOf } from "./layerBands";
import css from "./Layers.module.css";
import { FLOW_ID_RE, flowRoutePaths } from "./paths";

/** "Silver · normalise": the API's layer and the flow's stage. */
export function FlowLayerLabel({ flow }: { flow: Pick<Flow, "layer" | "stage"> }) {
  const t = useT();
  return (
    <span className={`${css.layerLabel} ${css[`layer-${flow.layer ?? "unknown"}`] ?? ""}`}>
      {t("flows.layer.label", { layer: t(layerKey(flow.layer)), stage: flow.stage })}
    </span>
  );
}

const BAND_CLASS: Readonly<Record<Layer | "unknown", string | undefined>> = {
  bronze: css.bandBronze,
  silver: css.bandSilver,
  gold: css.bandGold,
  unknown: undefined,
};

/** One band of Admin → Flows: a region named after its layer. */
export function LayerBand({ layer, children }: { layer: Layer | "unknown"; children: ReactNode }) {
  const t = useT();
  const id = useId();
  return (
    <section
      className={`${css.band} ${BAND_CLASS[layer] ?? ""}`}
      aria-labelledby={id}
      data-band={layer}
    >
      <h2 id={id} className={styles.h2}>
        {t(layer === "unknown" ? "layers.layer.unknown" : `layers.layer.${layer}`)}
      </h2>
      <p className={styles.muted}>
        {t(layer === "unknown" ? "flows.layers.unknownHint" : `layers.layer.${layer}.hint`)}
      </p>
      {children}
    </section>
  );
}

function FlowLinks({ flows }: { flows: readonly Flow[] }) {
  const t = useT();
  if (flows.length === 0) return <span className={styles.muted}>{t("flows.layers.noReader")}</span>;
  return (
    <ul className={css.inlineList}>
      {flows.map((flow) => (
        <li key={flow.id}>
          {FLOW_ID_RE.test(flow.id) ? (
            <Link to={flowRoutePaths.flow} params={{ flowId: flow.id }}>
              {flow.name}
            </Link>
          ) : (
            flow.name
          )}
        </li>
      ))}
    </ul>
  );
}

/**
 * The Bronze band: every source with its Bronze counts, the Silver flows reading it and,
 * for `connector.read` roles, the link to its connector (BD-007).
 */
export function BronzeSources({
  flows,
  roles,
}: {
  flows: readonly Flow[];
  roles: readonly string[];
}) {
  const t = useT();
  const connectors = readsConnectors(roles);
  const locale = useLocale();
  const status = useQuery(layerStatusQueryOptions);
  const rows = bronzeRows(status.data?.sources, flows);
  return (
    <>
      <p className={styles.muted}>{t("flows.layers.bronzeIntro")}</p>
      {status.isError ? <p className={styles.notice}>{t(layersErrorKey(status.error))}</p> : null}
      {status.data === undefined ? null : (
        <p className={styles.muted}>
          {t("flows.layers.window")} <DateTime iso={status.data.windowFrom} /> –{" "}
          <DateTime iso={status.data.windowTo} />
        </p>
      )}
      {rows.length === 0 ? (
        <p className={styles.muted}>{t("flows.layers.noSources")}</p>
      ) : (
        <div className={styles.tableWrap}>
          <table className={styles.table}>
            <caption className={styles.caption}>{t("flows.layers.bronzeCaption")}</caption>
            <thead>
              <tr>
                <th scope="col">{t("flows.layers.source")}</th>
                <th scope="col">{t("flows.layers.bronzeItems")}</th>
                <th scope="col">{t("flows.layers.size")}</th>
                <th scope="col">{t("flows.layers.readBy")}</th>
                {connectors ? <th scope="col">{t("flows.layers.connector")}</th> : null}
              </tr>
            </thead>
            <tbody>
              {rows.map((row) => (
                <tr key={row.sourceId} data-source={row.sourceId}>
                  <th scope="row" className={styles.mono}>
                    {row.sourceId}
                  </th>
                  {row.counts === undefined ? (
                    <td colSpan={2} className={styles.muted}>
                      {status.isPending ? t("flows.loading") : t("flows.layers.noCounts")}
                    </td>
                  ) : row.counts.bronzeEnabled ? (
                    <>
                      <td>{t("flows.layers.items", { count: row.counts.bronzeItems ?? 0 })}</td>
                      <td>{formatBytes(row.counts.bronzeBytes ?? 0, locale)}</td>
                    </>
                  ) : (
                    <td colSpan={2} className={styles.muted}>
                      {t("flows.layers.notRecorded")}
                    </td>
                  )}
                  <td>
                    <FlowLinks flows={row.readers} />
                  </td>
                  {connectors ? (
                    <td data-source-connector="">
                      <SourceConnectorLink sourceId={row.sourceId} roles={roles} />
                    </td>
                  ) : null}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </>
  );
}

/**
 * The flow page's facts: the layer it reads and the layer it writes (LY-021, ADR 0019
 * section 2). The layer views show counts only, never a work item id, a signal id or a
 * value (ADR 0019 section 4).
 */
export function FlowLayerFacts({ flow }: { flow: Flow }) {
  const t = useT();
  const input = inputLayer(flow.layer);
  return (
    <>
      <dt>{t("flows.layers.layer")}</dt>
      <dd>
        <FlowLayerLabel flow={flow} />
      </dd>
      <dt>{t("flows.layers.inOut")}</dt>
      <dd>
        {input === undefined
          ? t("layers.layer.unknown")
          : t("flows.layers.inOutValue", {
              input: t(layerKey(input)),
              output: t(layerKey(flow.layer)),
            })}
      </dd>
    </>
  );
}

/**
 * One step of "From Bronze to Gold": the layer's name as its heading (BD-007), then what
 * the layer counted.
 */
function PipelineStep({ layer, children }: { layer: Layer; children: ReactNode }) {
  const t = useT();
  return (
    <li className={BAND_CLASS[layer]} data-layer={layer}>
      <h3 className={css.stepHeading}>{t(layerKey(layer))}</h3>
      <p>{children}</p>
    </li>
  );
}

/**
 * Counts per layer of a Silver flow's source, for example "Bronze 12,400 items → Silver
 * 11,950 signals, 430 ignored, 20 rejected → Gold 3 work items opened, 41 joined". Bronze
 * and Silver are the last 24 h (`getBronzeStats` of the source); Gold comes from the layer
 * status, whose window the API sets (the retention), and says so.
 */
export function FlowLayerCounts({ flow }: { flow: Flow }) {
  const t = useT();
  const headingId = useId();
  const sourceId = flow.layer === "silver" ? (flow.sourceId ?? undefined) : undefined;
  const window = useMemo(() => lastDayWindow(new Date()), []);
  const stats = useQuery({
    ...bronzeStatsQueryOptions({ ...window, ...(sourceId === undefined ? {} : { sourceId }) }),
    enabled: sourceId !== undefined,
  });
  const status = useQuery({ ...layerStatusQueryOptions, enabled: sourceId !== undefined });
  const counts = sourceCountsOf(flow, status.data?.sources);
  const day = sumDays((stats.data?.days ?? []).filter((d) => d.sourceId === sourceId));
  const recorded = counts?.bronzeEnabled !== false;
  return (
    <section className={styles.panel} aria-labelledby={headingId}>
      <h2 id={headingId} className={styles.h2}>
        {t("flows.layers.countsTitle")}
      </h2>
      {sourceId === undefined ? (
        <p className={styles.muted}>{t("flows.layers.countsSourceOnly")}</p>
      ) : stats.isPending ? (
        <p className={styles.muted} role="status">
          {t("flows.loading")}
        </p>
      ) : stats.isError ? (
        <p className={styles.notice}>{t(layersErrorKey(stats.error))}</p>
      ) : (
        <>
          <ol className={css.pipeline} aria-label={t("flows.layers.pipelineLabel")}>
            <PipelineStep layer="bronze">
              {recorded
                ? t("flows.layers.items", { count: day.items })
                : t("flows.layers.notRecorded")}
              {day.dropped > 0 ? (
                <span className={styles.muted}>
                  {" "}
                  {t("flows.layers.dropped", { count: day.dropped })}
                </span>
              ) : null}
            </PipelineStep>
            <PipelineStep layer="silver">
              {t("flows.layers.silverCounts", {
                signals: day.emitted,
                ignored: day.ignored,
                rejected: day.rejected,
              })}
              {day.duplicate > 0 ? (
                <span className={styles.muted}>
                  {" "}
                  {t("flows.layers.duplicates", { count: day.duplicate })}
                </span>
              ) : null}
            </PipelineStep>
            <PipelineStep layer="gold">
              {counts === undefined
                ? status.isPending
                  ? t("flows.loading")
                  : t("flows.layers.noCounts")
                : t("flows.layers.goldCounts", {
                    opened: counts.goldOpened ?? 0,
                    joined: counts.goldJoined ?? 0,
                  })}
            </PipelineStep>
          </ol>
          <p className={styles.muted}>
            {t("flows.layers.countsWindow")}
            {status.data === undefined ? null : (
              <>
                {" "}
                {t("flows.layers.goldWindow")} <DateTime iso={status.data.windowFrom} /> –{" "}
                <DateTime iso={status.data.windowTo} />.
              </>
            )}{" "}
            {t("flows.layers.countsPrivacy")}
          </p>
        </>
      )}
    </section>
  );
}
