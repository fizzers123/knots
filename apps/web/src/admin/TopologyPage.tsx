import { useQuery } from "@tanstack/react-query";
import { Link } from "@tanstack/react-router";
import { useId, useMemo, useState, type KeyboardEvent } from "react";

import { verifyQueryOptions } from "../audit/api";
import { OpenConnector } from "../connectors/links";
import { flowRoutePaths } from "../flows/paths";
import { meQueryOptions } from "../home/queries";
import { useLocale, useT, type Translate } from "../i18n";
import { routePaths } from "../shell/paths";
import { maySeeSources, mayVerifyAudit, maySeeTopology } from "./access";
import styles from "./Admin.module.css";
import { LoadFailed, NoAccess, Pending } from "./parts";
import { adminRoutePaths } from "./paths";
import {
  ago,
  byAttention,
  countByState,
  durationParts,
  edgeMarkers,
  layoutStar,
  linkableFlowId,
  LIVE_ROWS,
  pointToPoint,
  shortHash,
  signalsReason,
  span,
  STAR,
  TOPOLOGY_REFRESH_MS,
  topologyQueryOptions,
  type PlacedNode,
  type TopologyData,
  type TopologyEventData,
  type TopologyNodeData,
  type TopologyState,
} from "./topology";
import css from "./Topology.module.css";
import { TopologyBands } from "./TopologyBands";

const REFRESH_SECONDS = TOPOLOGY_REFRESH_MS / 1000;
const STATES: readonly TopologyState[] = ["ok", "degraded", "down", "circuit_open"];

const STATE_BADGE: Readonly<Record<TopologyState, string | undefined>> = {
  ok: styles.badgeSuccess,
  degraded: styles.badgeWarning,
  down: styles.badgeDanger,
  circuit_open: styles.badgeDanger,
};

const OUTCOME_BADGE: Readonly<Record<TopologyEventData["outcome"], string | undefined>> = {
  ok: styles.badgeSuccess,
  running: styles.badgeNeutral,
  degraded: styles.badgeWarning,
  failed: styles.badgeDanger,
};

const CANARY_BADGE: Readonly<Record<string, string | undefined>> = {
  passing: styles.badgeSuccess,
  failing: styles.badgeDanger,
  unknown: styles.badgeNeutral,
  none: styles.badgeNeutral,
};

const RISK_BADGE: Readonly<Record<string, string | undefined>> = {
  low: styles.badgeNeutral,
  medium: styles.badgeWarning,
  high: styles.badgeDanger,
  critical: styles.badgeDanger,
};

function cx(...names: (string | false | null | undefined)[]): string {
  return names.filter((name): name is string => typeof name === "string" && name !== "").join(" ");
}

function agoText(t: Translate, iso: string, reference: string): string {
  const value = ago(iso, reference);
  return t(`admin.topology.ago.${value.unit}`, { value: value.value });
}

function durationText(t: Translate, ms: number | null | undefined): string {
  if (ms == null) return "";
  const parts = durationParts(ms);
  return t(`admin.topology.duration.${parts.unit}`, { value: parts.value });
}

function StateBadge({ state }: { state: TopologyState }) {
  const t = useT();
  return <span className={STATE_BADGE[state]}>{t(`admin.topology.state.${state}`)}</span>;
}

function markerId(base: string, state: TopologyState): string {
  return `${base}-arrow-${state}`;
}

function Edge({ placed, base, dim }: { placed: PlacedNode; base: string; dim: boolean }) {
  const { node } = placed;
  const markers = edgeMarkers(node.direction);
  const marker = `url(#${markerId(base, node.state)})`;
  return (
    <line
      className={cx(css.edge, css[`edge_${node.state}`], dim && css.edgeDim)}
      x1={placed.hx}
      y1={placed.hy}
      x2={placed.nx}
      y2={placed.ny}
      markerStart={markers.toHub ? marker : undefined}
      markerEnd={markers.toNode ? marker : undefined}
      data-edge={node.id}
      data-direction={node.direction}
      data-state={node.state}
    />
  );
}

function StarNode({
  placed,
  selected,
  onSelect,
}: {
  placed: PlacedNode;
  selected: boolean;
  onSelect: (id: string) => void;
}) {
  const t = useT();
  const { node } = placed;
  const name = t("admin.topology.graph.node", {
    id: node.id,
    product: node.product,
    state: t(`admin.topology.state.${node.state}`),
    direction: t(`admin.topology.direction.${node.direction}`),
  });
  const onKey = (event: KeyboardEvent<SVGGElement>) => {
    if (event.key === "Enter" || event.key === " ") {
      event.preventDefault();
      onSelect(node.id);
    }
  };
  return (
    <g
      className={cx(css.node, selected && css.nodeSelected)}
      role="button"
      tabIndex={0}
      aria-label={name}
      aria-pressed={selected}
      data-node={node.id}
      onClick={() => onSelect(node.id)}
      onKeyDown={onKey}
    >
      <title>{name}</title>
      <circle
        className={cx(css.nodeDisc, css[`disc_${node.state}`], node.simulated && css.discSimulated)}
        cx={placed.x}
        cy={placed.y}
        r={STAR.node}
      />
      <text className={css.nodeCode} x={placed.x} y={placed.y}>
        {placed.code}
      </text>
      <circle
        className={css[`stateDot_${node.state}`]}
        cx={placed.x + STAR.node * 0.72}
        cy={placed.y - STAR.node * 0.72}
        r={5}
      />
      <text
        className={css.nodeLabel}
        x={placed.labelX}
        y={placed.labelY}
        textAnchor={placed.anchor}
      >
        {node.id}
      </text>
    </g>
  );
}

function StarGraph({
  topology,
  selected,
  onSelect,
}: {
  topology: TopologyData;
  selected: string | null;
  onSelect: (id: string) => void;
}) {
  const t = useT();
  const baseId = useId().replace(/[^A-Za-z0-9_-]/g, "");
  const titleId = `${baseId}-title`;
  const descId = `${baseId}-desc`;
  const layout = useMemo(() => layoutStar(topology.nodes), [topology.nodes]);
  const counts = countByState(topology.nodes);
  if (topology.nodes.length === 0) {
    return <p className={styles.muted}>{t("admin.topology.graph.empty")}</p>;
  }
  return (
    <figure className={css.graph}>
      <svg
        viewBox={`0 0 ${STAR.width} ${STAR.height}`}
        role="group"
        aria-labelledby={titleId}
        aria-describedby={descId}
      >
        <title id={titleId}>
          {t("admin.topology.graph.label", { count: topology.nodes.length })}
        </title>
        <desc id={descId}>
          {t("admin.topology.graph.desc", {
            ok: counts.ok,
            degraded: counts.degraded,
            down: counts.down,
            open: counts.circuit_open,
          })}
        </desc>
        <defs>
          {STATES.map((state) => (
            <marker
              key={state}
              id={markerId(baseId, state)}
              viewBox="0 0 10 10"
              refX="9"
              refY="5"
              markerWidth="6"
              markerHeight="6"
              orient="auto-start-reverse"
            >
              <path d="M 0 0 L 10 5 L 0 10 z" className={css[`arrow_${state}`]} />
            </marker>
          ))}
        </defs>
        {layout.groups.map((group) => (
          <g key={group.capability} className={css.decor} aria-hidden="true">
            <path className={css.groupArc} d={group.arc} />
            <text
              className={css.groupLabel}
              x={group.labelX}
              y={group.labelY}
              textAnchor={group.anchor}
            >
              {t(`capability.${group.capability}`)}
            </text>
          </g>
        ))}
        <g className={css.decor} aria-hidden="true">
          {layout.nodes.map((placed) => (
            <Edge
              key={placed.node.id}
              placed={placed}
              base={baseId}
              dim={selected !== null && selected !== placed.node.id}
            />
          ))}
        </g>
        <g className={css.decor} aria-hidden="true">
          <circle className={css.hubDisc} cx={STAR.cx} cy={STAR.cy} r={STAR.hub} />
          <text className={css.hubText} x={STAR.cx} y={STAR.cy + 4}>
            {t("admin.topology.graph.hub")}
          </text>
          <text className={css.hubSub} x={STAR.cx} y={STAR.cy + 22}>
            {t("admin.topology.graph.hubSub")}
          </text>
        </g>
        {layout.nodes.map((placed) => (
          <StarNode
            key={placed.node.id}
            placed={placed}
            selected={selected === placed.node.id}
            onSelect={onSelect}
          />
        ))}
      </svg>
      <figcaption>
        <ul className={css.legend}>
          <li>{t("admin.topology.legend.reads")}</li>
          <li>{t("admin.topology.legend.acts")}</li>
          <li>{t("admin.topology.legend.dashed")}</li>
          <li>{t("admin.topology.legend.simulated")}</li>
        </ul>
      </figcaption>
    </figure>
  );
}

function Overview({ topology }: { topology: TopologyData }) {
  const t = useT();
  const { products, connectors } = topology.totals;
  return (
    <section className={css.panel} aria-labelledby="topology-panel-title">
      <h2 id="topology-panel-title" className={styles.h2}>
        {t("admin.topology.panel.overview")}
      </h2>
      <p>
        {t("admin.topology.panel.overviewText", {
          connectors,
          mesh: pointToPoint(products),
        })}
      </p>
      <p className={css.formula}>
        {t("admin.topology.formula", {
          products,
          minusOne: Math.max(0, products - 1),
          mesh: pointToPoint(products),
        })}
      </p>
      <p className={styles.muted}>{t("admin.topology.panel.hint")}</p>
    </section>
  );
}

function IntakeFacts({
  intake,
  generatedAt,
}: {
  intake: NonNullable<TopologyNodeData["intake"]>;
  generatedAt: string;
}) {
  const t = useT();
  const locale = useLocale();
  const reason = signalsReason(intake);
  const state = t(`admin.topology.state.${intake.signalsState}`);
  let signals = t("admin.topology.panel.signalsOk");
  if (reason?.kind === "lag") {
    const lag = span(reason.lagSeconds);
    signals = t("admin.topology.panel.signalsLag", {
      state,
      lag: t(`admin.topology.span.${lag.unit}`, { value: lag.value }),
    });
  } else if (reason?.kind === "errorRate") {
    signals = t("admin.topology.panel.signalsRate", {
      state,
      rate: new Intl.NumberFormat(locale, { style: "percent", maximumFractionDigits: 1 }).format(
        reason.rate,
      ),
    });
  } else if (reason?.kind === "state") {
    signals = t("admin.topology.panel.signalsState", { state });
  }
  return (
    <>
      <dt>{t("admin.topology.panel.intake")}</dt>
      <dd data-fact="poll">
        {intake.lastPollAt != null && intake.pollState != null
          ? t("admin.topology.panel.intakeValue", {
              state: t(`admin.topology.state.${intake.pollState}`),
              ago: agoText(t, intake.lastPollAt, generatedAt),
            })
          : t("admin.topology.panel.intakeNever")}
        <span className={styles.muted}>
          {" "}
          {t("admin.topology.panel.intakeStale", { seconds: intake.staleAfterSeconds })}
        </span>
      </dd>
      <dt>{t("admin.topology.panel.signalsHealth")}</dt>
      <dd data-fact="signals">{signals}</dd>
    </>
  );
}

/** GP-013: the way from a node's flow to its flows page, for roles with a flows view. */
function OpenFlow({ roles, flowId }: { roles: readonly string[]; flowId: string }) {
  const t = useT();
  const linked = linkableFlowId(roles, flowId);
  if (linked === undefined) return null;
  return (
    <Link
      to={flowRoutePaths.flow}
      params={{ flowId: linked }}
      className={cx(styles.button, css.flowLink)}
      aria-label={t("admin.topology.panel.openFlowLabel", { id: linked })}
    >
      {t("admin.topology.panel.openFlow")}
    </Link>
  );
}

/**
 * The panel of one node. "Open connector" (CN-030) shows for the same roles as "Open flow",
 * and the id is checked before it becomes a link.
 */
function NodePanel({
  node,
  generatedAt,
  roles,
  onBack,
}: {
  node: TopologyNodeData;
  generatedAt: string;
  roles: readonly string[];
  onBack: () => void;
}) {
  const t = useT();
  const { stats } = node;
  return (
    <section className={css.panel} aria-labelledby="topology-panel-title" data-panel={node.id}>
      <button type="button" className={styles.button} onClick={onBack}>
        {t("admin.topology.panel.back")}
      </button>
      <div>
        <p className={styles.muted}>{t(`capability.${node.capability}`)}</p>
        <h2 id="topology-panel-title" className={styles.h2}>
          {node.product}
        </h2>
        <p className={css.panelHead}>
          <code className={styles.mono}>{node.id}</code>
          <StateBadge state={node.state} />
          {node.simulated ? (
            <span className={styles.badgeWarning}>{t("admin.topology.simulated")}</span>
          ) : null}
          {node.connector ? (
            <span className={styles.badgeNeutral}>{t("admin.topology.role.connector")}</span>
          ) : null}
          {node.source ? (
            <span className={styles.badgeNeutral}>{t("admin.topology.role.source")}</span>
          ) : null}
        </p>
        <OpenConnector
          roles={roles}
          connectorId={node.id}
          className={cx(styles.button, css.flowLink)}
        />
      </div>
      <dl className={css.facts}>
        {node.health != null ? (
          <>
            <dt>{t("admin.topology.panel.health")}</dt>
            <dd>
              {t("admin.topology.panel.healthValue", {
                state: t(`admin.topology.state.${node.health.state}`),
                ago: agoText(t, node.health.checkedAt, generatedAt),
              })}
              {node.health.message != null && node.health.state !== "ok" ? (
                <>
                  {" "}
                  <code className={styles.mono}>{node.health.message}</code>
                </>
              ) : null}
            </dd>
          </>
        ) : null}
        {node.intake != null ? (
          <IntakeFacts intake={node.intake} generatedAt={generatedAt} />
        ) : null}
      </dl>
      <div>
        <h3 className={styles.h3}>{t("admin.topology.panel.reads")}</h3>
        {node.reads.length === 0 ? (
          <p className={styles.muted}>{t("admin.topology.panel.readsNone")}</p>
        ) : (
          <ul className={css.chips}>
            {node.reads.map((kind) => (
              <li key={kind} className={css.chip}>
                {kind}
              </li>
            ))}
          </ul>
        )}
      </div>
      <div>
        <h3 className={styles.h3}>{t("admin.topology.panel.does")}</h3>
        {node.actions.length === 0 ? (
          <p className={styles.muted}>{t("admin.topology.panel.doesNone")}</p>
        ) : (
          <ul className={css.list}>
            {node.actions.map((action) => (
              <li key={action.id}>
                <span>
                  {action.title} <code className={styles.mono}>{action.id}</code>
                </span>
                <span className={RISK_BADGE[action.riskClass]}>
                  {t(`admin.risk.${action.riskClass}`)}
                </span>
              </li>
            ))}
          </ul>
        )}
      </div>
      <div>
        <h3 className={styles.h3}>{t("admin.topology.panel.figures")}</h3>
        <dl className={css.facts}>
          <dt>{t("admin.topology.panel.calls")}</dt>
          <dd>
            {stats.calls24h}{" "}
            <span className={styles.muted}>{t("admin.topology.panel.callsHint")}</span>
          </dd>
          <dt>{t("admin.topology.panel.lastContact")}</dt>
          <dd>
            {stats.lastContactAt != null
              ? agoText(t, stats.lastContactAt, generatedAt)
              : t("admin.topology.panel.never")}
          </dd>
          {node.source ? (
            <>
              <dt>{t("admin.topology.panel.signals")}</dt>
              <dd>
                {t("admin.topology.panel.signalsValue", {
                  day: stats.signals24h,
                  week: stats.signals7d,
                })}
              </dd>
            </>
          ) : null}
          {node.connector ? (
            <>
              <dt>{t("admin.topology.panel.actions")}</dt>
              <dd>
                {t("admin.topology.panel.actionsValue", {
                  day: stats.actionRuns24h,
                  total: stats.actionRunsTotal,
                })}
              </dd>
            </>
          ) : null}
          <dt>{t("admin.topology.panel.errors")}</dt>
          <dd>{stats.errors24h}</dd>
          <dt>{t("admin.topology.panel.entities")}</dt>
          <dd>{stats.entities}</dd>
        </dl>
      </div>
      <div>
        <h3 className={styles.h3}>{t("admin.topology.panel.flows")}</h3>
        {node.flows.length === 0 ? (
          <p className={styles.muted}>{t("admin.topology.panel.flowsNone")}</p>
        ) : (
          <ul className={css.list}>
            {node.flows.map((flow) => (
              <li key={flow.flowId} data-flow={flow.flowId}>
                <span>
                  <code className={styles.mono}>{flow.flowId}</code>{" "}
                  {flow.prodVersion != null
                    ? t("admin.topology.panel.flowProd", { version: flow.prodVersion })
                    : t("admin.topology.panel.flowNoProd")}
                  {flow.enabled === false ? (
                    <span className={styles.muted}> {t("admin.topology.panel.flowOff")}</span>
                  ) : null}
                </span>
                <span className={styles.muted}>
                  {t("admin.topology.panel.flowRuns", {
                    runs: flow.runs24h ?? 0,
                    failed: flow.failedRuns24h ?? 0,
                  })}
                </span>
                {flow.prodStatus === "degraded" ? (
                  <span className={styles.badgeDanger}>
                    {t("admin.topology.prodStatus.degraded")}
                  </span>
                ) : null}
                <span className={CANARY_BADGE[flow.canary ?? "none"]}>
                  {t(`admin.topology.canary.${flow.canary ?? "none"}`)}
                </span>
                <OpenFlow roles={roles} flowId={flow.flowId} />
              </li>
            ))}
          </ul>
        )}
      </div>
    </section>
  );
}

function NodeTable({
  topology,
  onSelect,
}: {
  topology: TopologyData;
  onSelect: (id: string) => void;
}) {
  const t = useT();
  return (
    <section className={css.section} aria-labelledby="topology-table-title">
      <h2 id="topology-table-title" className={styles.h2}>
        {t("admin.topology.table.title")}
      </h2>
      <div className={css.scroll}>
        <table className={css.table} aria-labelledby="topology-table-title">
          <thead>
            <tr>
              <th scope="col">{t("admin.topology.table.product")}</th>
              <th scope="col">{t("admin.topology.table.capability")}</th>
              <th scope="col">{t("admin.topology.table.direction")}</th>
              <th scope="col">{t("admin.topology.table.state")}</th>
              <th scope="col" className={css.num}>
                {t("admin.topology.table.calls")}
              </th>
              <th scope="col" className={css.num}>
                {t("admin.topology.table.signals")}
              </th>
              <th scope="col">{t("admin.topology.table.lastContact")}</th>
            </tr>
          </thead>
          <tbody>
            {byAttention(topology.nodes).map((node) => (
              <tr key={node.id} data-row={node.id}>
                <td>
                  <button
                    type="button"
                    className={css.rowButton}
                    aria-label={t("admin.topology.table.open", { id: node.id })}
                    onClick={() => onSelect(node.id)}
                  >
                    {node.id}
                  </button>
                  <div className={styles.muted}>
                    {node.product}
                    {node.simulated ? <> · {t("admin.topology.simulated")}</> : null}
                  </div>
                </td>
                <td>{t(`capability.${node.capability}`)}</td>
                <td>{t(`admin.topology.direction.${node.direction}`)}</td>
                <td>
                  <StateBadge state={node.state} />
                </td>
                <td className={css.num}>{node.stats.calls24h}</td>
                <td className={css.num}>{node.source ? node.stats.signals24h : ""}</td>
                <td>
                  {node.stats.lastContactAt != null
                    ? agoText(t, node.stats.lastContactAt, topology.generatedAt)
                    : t("admin.topology.panel.never")}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </section>
  );
}

function AuditCard({ topology, roles }: { topology: TopologyData; roles: readonly string[] }) {
  const t = useT();
  const { audit } = topology.totals;
  const verifier = mayVerifyAudit(roles);
  const verify = useQuery({ ...verifyQueryOptions, enabled: false });
  return (
    <div data-card="audit">
      <h3 className={styles.h3}>{t("admin.topology.audit.title")}</h3>
      {audit.headSeq == null ? (
        <p className={styles.muted}>{t("admin.topology.audit.empty")}</p>
      ) : (
        <>
          <p>{t("admin.topology.audit.records", { count: audit.records })}</p>
          <p className={css.formula}>
            {t("admin.topology.audit.head", {
              seq: audit.headSeq,
              hash: shortHash(audit.headHash),
              ago: audit.headAt != null ? agoText(t, audit.headAt, topology.generatedAt) : "",
            })}
          </p>
        </>
      )}
      {verifier ? (
        <>
          <button
            type="button"
            className={styles.button}
            disabled={verify.isFetching}
            onClick={() => void verify.refetch()}
          >
            {t("admin.topology.audit.verify")}
          </button>
          <p role="status">
            {verify.isFetching ? t("admin.topology.audit.verifying") : null}
            {!verify.isFetching && verify.isError ? (
              <span className={styles.error}>{t("admin.topology.audit.failed")}</span>
            ) : null}
            {!verify.isFetching && verify.data !== undefined ? (
              verify.data.ok ? (
                <span className={styles.success}>
                  {t("admin.topology.audit.verified", {
                    checked: verify.data.checked,
                    seq: verify.data.headSeq,
                    hash: shortHash(verify.data.headHash),
                  })}
                </span>
              ) : (
                <span className={styles.error}>
                  {t("admin.topology.audit.broken", {
                    seq: verify.data.broken?.seq ?? verify.data.headSeq,
                  })}
                </span>
              )
            ) : null}
          </p>
        </>
      ) : (
        <p className={styles.muted}>{t("admin.topology.audit.auditorsOnly")}</p>
      )}
    </div>
  );
}

function Totals({ topology, roles }: { topology: TopologyData; roles: readonly string[] }) {
  const t = useT();
  const totals = topology.totals;
  const kinds = totals.entitiesByKind.filter((item) => item.count > 0);
  const types = totals.workItemsByType.filter((item) => item.count > 0);
  return (
    <section className={css.section} aria-labelledby="topology-totals-title">
      <h2 id="topology-totals-title" className={styles.h2}>
        {t("admin.topology.totals.title")}
      </h2>
      <div className={css.totals}>
        <div data-card="entities">
          <h3 className={styles.h3}>{t("admin.topology.totals.entities")}</h3>
          {kinds.length === 0 ? (
            <p className={styles.muted}>{t("admin.topology.totals.none")}</p>
          ) : (
            <ul className={css.list}>
              {kinds.map((item) => (
                <li key={item.kind}>
                  <span>{t(`admin.topology.kind.${item.kind}`)}</span>
                  <span>{item.count}</span>
                </li>
              ))}
            </ul>
          )}
          <p className={styles.muted}>
            {t("admin.topology.totals.edges", { count: totals.edges })}
          </p>
        </div>
        <div data-card="work-items">
          <h3 className={styles.h3}>{t("admin.topology.totals.workItems")}</h3>
          {types.length === 0 ? (
            <p className={styles.muted}>{t("admin.topology.totals.none")}</p>
          ) : (
            <ul className={css.list}>
              {types.map((item) => (
                <li key={item.type}>
                  <span>{t(`ticket.type.${item.type}`)}</span>
                  <span>{item.count}</span>
                </li>
              ))}
            </ul>
          )}
          <p className={styles.muted}>{t("admin.topology.totals.workItemsNote")}</p>
        </div>
        <div data-card="runs">
          <h3 className={styles.h3}>{t("admin.topology.totals.runs")}</h3>
          <dl className={css.facts}>
            <dt>{t("admin.topology.totals.signals")}</dt>
            <dd>
              {t("admin.topology.totals.signalsValue", {
                day: totals.signals24h,
                week: totals.signals7d,
              })}
            </dd>
            <dt>{t("admin.topology.totals.flowRuns")}</dt>
            <dd>
              {t("admin.topology.totals.runsValue", {
                day: totals.flowRuns24h,
                total: totals.flowRunsTotal,
              })}
            </dd>
            <dt>{t("admin.topology.totals.actionRuns")}</dt>
            <dd>
              {t("admin.topology.totals.runsValue", {
                day: totals.actionRuns24h,
                total: totals.actionRunsTotal,
              })}
            </dd>
            <dt>{t("admin.topology.totals.automationRuns")}</dt>
            <dd>
              {t("admin.topology.totals.runsValue", {
                day: totals.automationRuns24h,
                total: totals.automationRunsTotal,
              })}
            </dd>
            <dt>{t("admin.topology.totals.canaryRuns")}</dt>
            <dd>{t("admin.topology.totals.canaryValue", { day: totals.canaryRuns24h })}</dd>
          </dl>
        </div>
        <AuditCard topology={topology} roles={roles} />
      </div>
    </section>
  );
}

function eventWhat(t: Translate, event: TopologyEventData): string {
  const parts = [event.connectorId, event.flowId, event.operation].filter(
    (part): part is string => typeof part === "string" && part !== "",
  );
  const unique = parts.filter((part, index) => parts.indexOf(part) === index);
  if (event.version != null)
    unique.push(t("admin.topology.event.version", { version: event.version }));
  return unique.join(" · ");
}

function LiveStrip({ topology }: { topology: TopologyData }) {
  const t = useT();
  const locale = useLocale();
  const time = useMemo(
    () =>
      new Intl.DateTimeFormat(locale, { hour: "2-digit", minute: "2-digit", second: "2-digit" }),
    [locale],
  );
  const events = topology.live.slice(0, LIVE_ROWS);
  return (
    <section className={css.section} aria-labelledby="topology-live-title">
      <h2 id="topology-live-title" className={styles.h2}>
        {t("admin.topology.liveStrip.title")}
      </h2>
      <p className={styles.muted}>
        {t("admin.topology.liveStrip.hint", { seconds: REFRESH_SECONDS })}
      </p>
      {events.length === 0 ? (
        <p className={styles.muted}>{t("admin.topology.liveStrip.empty")}</p>
      ) : (
        <ol className={css.strip} data-live-strip="">
          {events.map((event, index) => (
            <li
              key={`${event.kind}-${event.runId ?? ""}-${event.connectorId ?? ""}-${event.operation ?? ""}-${event.at}-${index}`}
              data-event={event.kind}
            >
              <time className={css.stripTime} dateTime={event.at}>
                {time.format(new Date(event.at))}
              </time>
              <span className={css.stripHideNarrow}>{t(`admin.topology.event.${event.kind}`)}</span>
              <span className={css.stripWhat}>{eventWhat(t, event)}</span>
              <span className={cx(css.stripDuration, css.stripHideNarrow)}>
                {durationText(t, event.durationMs)}
              </span>
              <span>
                <span className={OUTCOME_BADGE[event.outcome]}>
                  {t(`admin.topology.outcome.${event.outcome}`)}
                </span>
              </span>
            </li>
          ))}
        </ol>
      )}
    </section>
  );
}

function Metrics({ topology }: { topology: TopologyData }) {
  const t = useT();
  const locale = useLocale();
  const number = useMemo(() => new Intl.NumberFormat(locale), [locale]);
  const totals = topology.totals;
  const counts = countByState(topology.nodes);
  const items: [string, string | number, string | undefined][] = [
    ["products", totals.products, undefined],
    ["mesh", pointToPoint(totals.products), css.metricMesh],
    ["connectors", totals.connectors, css.metricStar],
    [
      "healthy",
      t("admin.topology.metric.healthyValue", { healthy: counts.ok, total: topology.nodes.length }),
      undefined,
    ],
    ["entities", totals.entities, undefined],
    ["signals", totals.signals24h, undefined],
    ["workItems", totals.workItems, undefined],
    ["audit", totals.audit.records, undefined],
  ];
  return (
    <dl className={css.metrics}>
      {items.map(([key, value, extra]) => (
        <div key={key} className={cx(css.metric, extra)} data-metric={key}>
          <dt>{t(`admin.topology.metric.${key}`)}</dt>
          <dd>{typeof value === "number" ? number.format(value) : value}</dd>
        </div>
      ))}
    </dl>
  );
}

function Topology({ roles }: { roles: readonly string[] }) {
  const t = useT();
  const locale = useLocale();
  const [live, setLive] = useState(true);
  const [selected, setSelected] = useState<string | null>(null);
  const query = useQuery(topologyQueryOptions(live));
  const asOf = useMemo(
    () =>
      query.data === undefined
        ? ""
        : new Intl.DateTimeFormat(locale, {
            hour: "2-digit",
            minute: "2-digit",
            second: "2-digit",
          }).format(new Date(query.data.generatedAt)),
    [query.data, locale],
  );
  if (query.isPending) return <Pending />;
  if (query.isError) {
    return (
      <LoadFailed message={t("admin.topology.loadError")} onRetry={() => void query.refetch()} />
    );
  }
  const topology = query.data;
  const node = topology.nodes.find((item) => item.id === selected);
  const { products, connectors } = topology.totals;
  return (
    <>
      <div className={styles.toolbar}>
        <p className={styles.muted} role="status">
          {live
            ? t("admin.topology.live.on", { seconds: REFRESH_SECONDS })
            : t("admin.topology.live.paused")}{" "}
          {t("admin.topology.asOf", { time: asOf })}
        </p>
        <button type="button" className={styles.button} onClick={() => setLive(!live)}>
          {live ? t("admin.topology.live.pause") : t("admin.topology.live.resume")}
        </button>
      </div>
      <p className={topology.connectorMode === "configured" ? styles.notice : css.simulated}>
        {t(`admin.topology.mode.${topology.connectorMode}`)}
      </p>
      <p className={css.headline}>
        {t("admin.topology.headline", {
          products,
          mesh: pointToPoint(products),
          connectors,
        })}
      </p>
      <Metrics topology={topology} />
      <div className={css.board}>
        <StarGraph topology={topology} selected={selected} onSelect={setSelected} />
        {node !== undefined ? (
          <NodePanel
            node={node}
            generatedAt={topology.generatedAt}
            roles={roles}
            onBack={() => setSelected(null)}
          />
        ) : (
          <Overview topology={topology} />
        )}
      </div>
      <TopologyBands topology={topology} roles={roles} selected={selected} onSelect={setSelected} />
      <LiveStrip topology={topology} />
      <NodeTable topology={topology} onSelect={setSelected} />
      <Totals topology={topology} roles={roles} />
    </>
  );
}

/**
 * Admin → Topology (/admin/topology, GP-011): the live version of the pitch's star. KNOTS
 * in the centre, one node per connected product grouped by capability, each edge with its
 * direction (reads, acts, both) and live state; per product what KNOTS reads and does
 * through it and what the worker recorded; the totals that show the scale; and a live
 * strip of the latest connector calls and flow runs, refreshed every few seconds.
 * Platform admins, SOC leads and auditors; counts, states and ids only. The demo's mock
 * world is labelled simulated, as the connector configuration says.
 */
export function TopologyPage() {
  const t = useT();
  const me = useQuery(meQueryOptions);
  const roles = me.data?.user.roles;
  return (
    <div className={styles.page}>
      <h1 className={styles.h1}>{t("admin.topology.title")}</h1>
      <p className={styles.muted}>{t("admin.topology.intro")}</p>
      {me.isPending ? <Pending /> : null}
      {me.isError ? (
        <LoadFailed message={t("admin.topology.loadError")} onRetry={() => void me.refetch()} />
      ) : null}
      {roles !== undefined && !maySeeTopology(roles) ? (
        <NoAccess message={t("admin.topology.noAccess")} />
      ) : null}
      {roles !== undefined && maySeeTopology(roles) ? (
        <>
          <nav className={styles.muted} aria-label={t("admin.topology.title")}>
            <Link to={adminRoutePaths.capabilities}>{t("admin.topology.link.capabilities")}</Link>
            {!maySeeSources(roles) ? null : (
              <>
                {" · "}
                <Link to={routePaths.adminSources}>{t("admin.topology.link.sources")}</Link>
              </>
            )}
          </nav>
          <Topology roles={roles} />
        </>
      ) : null}
    </div>
  );
}
