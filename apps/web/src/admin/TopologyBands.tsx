import { useQuery } from "@tanstack/react-query";
import { Link } from "@tanstack/react-router";
import { useId, type ReactNode } from "react";

import { flowsQueryOptions } from "../flows/api";
import { flowRoutePaths } from "../flows/paths";
import { useT } from "../i18n";
import { layerStatusQueryOptions } from "../layers/api";
import styles from "./Admin.module.css";
import { linkableFlowId, type TopologyData } from "./topology";
import { flowLayers, layoutBands, type BandFlow, type Store } from "./topologyBands";
import css from "./TopologyBands.module.css";

function Band({
  layer,
  className,
  children,
}: {
  layer: "bronze" | "silver" | "gold";
  className: string | undefined;
  children: ReactNode;
}) {
  const t = useT();
  const id = useId();
  return (
    <section className={`${css.band} ${className ?? ""}`} aria-labelledby={id} data-band={layer}>
      <h3 id={id} className={css.bandHeading}>
        {t(`layers.layer.${layer}`)}
      </h3>
      <p className={styles.muted} data-band-hint="">
        {t(`admin.topology.bands.${layer}.hint`)}
      </p>
      {children}
    </section>
  );
}

function Flows({ flows, roles }: { flows: readonly BandFlow[]; roles: readonly string[] }) {
  const t = useT();
  if (flows.length === 0)
    return <p className={styles.muted}>{t("admin.topology.bands.noFlows")}</p>;
  return (
    <ul className={css.items} aria-label={t("admin.topology.bands.flows")}>
      {flows.map((flow) => {
        const linked = linkableFlowId(roles, flow.flowId);
        return (
          <li key={flow.flowId} className={css.item} data-band-flow={flow.flowId}>
            {linked === undefined ? (
              <span className={styles.mono}>{flow.flowId}</span>
            ) : (
              <Link
                to={flowRoutePaths.flow}
                params={{ flowId: linked }}
                aria-label={t("admin.topology.bands.openFlow", { id: linked })}
                className={styles.mono}
              >
                {linked}
              </Link>
            )}
            <span className={styles.muted}>
              {flow.prodVersion == null
                ? t("admin.topology.bands.noProd")
                : t("admin.topology.bands.prod", { version: flow.prodVersion })}
              {" · "}
              {t("admin.topology.bands.runs", {
                runs: flow.runs24h,
                failed: flow.failedRuns24h,
              })}
              {" · "}
              {t("admin.topology.bands.reads", { nodes: flow.nodeIds.join(", ") })}
            </span>
          </li>
        );
      })}
    </ul>
  );
}

function Stores({ stores }: { stores: readonly Store[] }) {
  const t = useT();
  return (
    <dl className={css.stores}>
      {stores.map((store) => (
        <div key={store.key} data-store={store.key}>
          <dt>{t(`admin.topology.bands.store.${store.key}`)}</dt>
          <dd>{t("admin.topology.bands.count", { count: store.count })}</dd>
        </div>
      ))}
    </dl>
  );
}

/**
 * Admin → Topology by layer (LY-021, ADR 0019 section 2): the star's nodes again, in three
 * bands left to right, each headed by its layer's name, "Bronze", "Silver" or "Gold", with
 * the hint below as the explanation (BD-007). Bronze: the sources and connectors with their Bronze counts.
 * Silver: the Silver flows and stores. Gold: the Gold flows, the Gold stores and the
 * capabilities. A node is the same button as in the star (it opens its panel); a flow links
 * to its flows page only for roles with a flows view and only for a well-formed id (GP-013).
 * Counts, states and ids only.
 */
export function TopologyBands({
  topology,
  roles,
  selected,
  onSelect,
}: {
  topology: TopologyData;
  roles: readonly string[];
  selected: string | null;
  onSelect: (id: string | null) => void;
}) {
  const t = useT();
  const headingId = useId();
  const flows = useQuery(flowsQueryOptions);
  const status = useQuery(layerStatusQueryOptions);
  const bands = layoutBands(topology, flowLayers(flows.data), status.data?.sources);
  return (
    <section className={css.section} aria-labelledby={headingId} data-topology-bands="">
      <h2 id={headingId} className={styles.h2}>
        {t("admin.topology.bands.title")}
      </h2>
      <p className={styles.muted}>{t("admin.topology.bands.intro")}</p>
      {flows.isError || status.isError ? (
        <p className={styles.notice}>{t("admin.topology.bands.partial")}</p>
      ) : null}
      <div className={css.bands}>
        <Band layer="bronze" className={css.bronze}>
          {bands.bronze.length === 0 ? (
            <p className={styles.muted}>{t("admin.topology.bands.noNodes")}</p>
          ) : (
            <ul className={css.items} aria-label={t("admin.topology.bands.nodes")}>
              {bands.bronze.map(({ node, bronze }) => (
                <li key={node.id} className={css.item} data-band-node={node.id}>
                  <button
                    type="button"
                    className={css.node}
                    aria-pressed={selected === node.id}
                    aria-label={t("admin.topology.bands.select", { id: node.id })}
                    onClick={() => onSelect(selected === node.id ? null : node.id)}
                  >
                    <span className={styles.mono}>{node.id}</span>
                  </button>
                  <span className={styles.muted}>
                    {t(
                      node.source
                        ? node.connector
                          ? "admin.topology.bands.role.both"
                          : "admin.topology.bands.role.source"
                        : "admin.topology.bands.role.connector",
                    )}
                    {bronze === undefined
                      ? null
                      : bronze.bronzeEnabled
                        ? ` · ${t("admin.topology.bands.bronzeItems", { count: bronze.bronzeItems ?? 0 })}`
                        : ` · ${t("admin.topology.bands.notRecorded")}`}
                    {node.source
                      ? ` · ${t("admin.topology.bands.signals", { count: node.stats.signals24h })}`
                      : null}
                  </span>
                </li>
              ))}
            </ul>
          )}
        </Band>
        <Band layer="silver" className={css.silver}>
          <h4 className={css.h4}>{t("admin.topology.bands.flows")}</h4>
          <Flows flows={bands.silver.flows} roles={roles} />
          <h4 className={css.h4}>{t("admin.topology.bands.stores")}</h4>
          <Stores stores={bands.silver.stores} />
        </Band>
        <Band layer="gold" className={css.gold}>
          <h4 className={css.h4}>{t("admin.topology.bands.flows")}</h4>
          <Flows flows={bands.gold.flows} roles={roles} />
          <h4 className={css.h4}>{t("admin.topology.bands.stores")}</h4>
          <Stores stores={bands.gold.stores} />
          <h4 className={css.h4}>{t("admin.topology.bands.capabilities")}</h4>
          <p>
            {bands.gold.capabilities.length === 0
              ? t("admin.topology.bands.none")
              : bands.gold.capabilities.map((c) => t(`capability.${c}`)).join(", ")}
          </p>
        </Band>
      </div>
      {bands.unknown.length === 0 ? null : (
        <div className={css.unknown}>
          <p className={styles.muted}>
            {flows.isPending
              ? t("admin.topology.bands.loadingLayers")
              : t("admin.topology.bands.unknown")}
          </p>
          <Flows flows={bands.unknown} roles={roles} />
        </div>
      )}
    </section>
  );
}
