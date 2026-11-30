import { queryOptions } from "@tanstack/react-query";
import { getTopology, schemas, type Capability } from "@vibesoar/contracts-ts";

import { FLOW_ID_RE } from "../flows/paths";
import { flowAccess } from "../flows/permissions";
import { callApi } from "../shell/api";

type Raw = ReturnType<typeof schemas.GetTopologyResponse.parse>;
type RawNode = NonNullable<Raw["nodes"]>[number];
type Filled<T> = { [K in keyof T]-?: Exclude<T[K], undefined> };

export type TopologyStats = Filled<RawNode["stats"]>;
export type TopologyTotals = Filled<Raw["totals"]>;
export type TopologyEventData = NonNullable<Raw["live"]>[number];
export type TopologyNodeData = Omit<RawNode, "reads" | "actions" | "flows" | "stats"> & {
  reads: string[];
  actions: NonNullable<RawNode["actions"]>;
  flows: NonNullable<RawNode["flows"]>;
  stats: TopologyStats;
};
export type TopologyData = Omit<Raw, "nodes" | "live" | "totals"> & {
  nodes: TopologyNodeData[];
  live: TopologyEventData[];
  totals: TopologyTotals;
};
export type TopologyState = TopologyNodeData["state"];
export type TopologyDirection = TopologyNodeData["direction"];

function stats(raw: RawNode["stats"]): TopologyStats {
  return {
    calls24h: raw.calls24h ?? 0,
    actionRuns24h: raw.actionRuns24h ?? 0,
    actionRunsTotal: raw.actionRunsTotal ?? 0,
    actionFailures24h: raw.actionFailures24h ?? 0,
    contextFetches24h: raw.contextFetches24h ?? 0,
    contextErrors24h: raw.contextErrors24h ?? 0,
    signals24h: raw.signals24h ?? 0,
    signals7d: raw.signals7d ?? 0,
    signalErrors24h: raw.signalErrors24h ?? 0,
    errors24h: raw.errors24h ?? 0,
    entities: raw.entities ?? 0,
    lastContactAt: raw.lastContactAt ?? null,
  };
}

/** The API's answer with every default filled in, so the page never guesses. */
export function normalizeTopology(raw: Raw): TopologyData {
  const totals = raw.totals;
  return {
    ...raw,
    nodes: (raw.nodes ?? []).map((node) => ({
      ...node,
      reads: node.reads ?? [],
      actions: node.actions ?? [],
      flows: node.flows ?? [],
      stats: stats(node.stats),
    })),
    live: raw.live ?? [],
    totals: {
      ...totals,
      entitiesByKind: totals.entitiesByKind ?? [],
      edgesByKind: totals.edgesByKind ?? [],
      workItemsByType: totals.workItemsByType ?? [],
    },
  };
}

/** Rows of the live strip on the page (the API sends up to 60). */
export const LIVE_ROWS = 20;

/** The live strip and the node states refresh this often while the page is open. */
export const TOPOLOGY_REFRESH_MS = 5_000;

export const topologyQueryKey = ["admin", "topology"] as const;

/**
 * Admin → Topology (GP-011): the data side of the live star. Pure functions, unit-tested:
 * the query, the star's geometry (KNOTS in the centre, one node per product, grouped by
 * capability), the scale comparison and the relative times of the live strip.
 */
export function topologyQueryOptions(refresh: boolean) {
  return queryOptions({
    queryKey: topologyQueryKey,
    queryFn: async ({ signal }) =>
      normalizeTopology(await callApi(getTopology({ signal }), schemas.GetTopologyResponse)),
    refetchInterval: refresh ? TOPOLOGY_REFRESH_MS : false,
    refetchIntervalInBackground: false,
  });
}

/** The groups of the star, in the order of the contract's `Capability`. */
export const CAPABILITY_ORDER: readonly Capability[] = [
  "detection",
  "orchestration",
  "firewall_policy",
  "identity",
  "ueba",
  "sandbox",
  "ticketing",
];

export const STAR = {
  width: 900,
  height: 720,
  cx: 450,
  cy: 360,
  ring: 262,
  hub: 70,
  node: 22,
  groupLabel: 190,
} as const;

export interface PlacedNode {
  node: TopologyNodeData;
  x: number;
  y: number;
  /** Where the edge leaves the hub. */
  hx: number;
  hy: number;
  /** Where the edge meets the node. */
  nx: number;
  ny: number;
  labelX: number;
  labelY: number;
  anchor: "start" | "middle" | "end";
  code: string;
}

export interface PlacedGroup {
  capability: Capability;
  count: number;
  labelX: number;
  labelY: number;
  anchor: "start" | "middle" | "end";
  /** The arc behind the group's nodes (an SVG path). */
  arc: string;
}

export interface StarLayout {
  nodes: PlacedNode[];
  groups: PlacedGroup[];
}

function round(value: number): number {
  return Math.round(value * 10) / 10;
}

/** Two or three letters for the node's disc: the first letter of each part of the id. */
export function nodeCode(id: string): string {
  const parts = id.split("-").filter((part) => part !== "");
  const letters =
    parts.length === 1 ? (parts[0] ?? "").slice(0, 2) : parts.map((part) => part[0]).join("");
  return letters.slice(0, 3).toUpperCase();
}

function anchorAt(angle: number): "start" | "middle" | "end" {
  const dx = Math.cos(angle);
  if (Math.abs(dx) < 0.25) return "middle";
  return dx > 0 ? "start" : "end";
}

/** Inside the ring, a group label runs towards the hub, away from the products. */
function inward(anchor: "start" | "middle" | "end"): "start" | "middle" | "end" {
  if (anchor === "middle") return anchor;
  return anchor === "start" ? "end" : "start";
}

function point(radius: number, angle: number): { x: number; y: number } {
  return {
    x: round(STAR.cx + radius * Math.cos(angle)),
    y: round(STAR.cy + radius * Math.sin(angle)),
  };
}

function arcPath(radius: number, from: number, to: number): string {
  const start = point(radius, from);
  const end = point(radius, to);
  const large = to - from > Math.PI ? 1 : 0;
  return `M ${start.x} ${start.y} A ${radius} ${radius} 0 ${large} 1 ${end.x} ${end.y}`;
}

/**
 * Alternates the label distance, so the labels of neighbours near the top and the bottom
 * do not run into each other.
 */
function staggeredLabelDistance(index: number): number {
  return index % 2 === 0 ? 14 : 30;
}

/**
 * Nodes on one ring around the hub, grouped by capability (contract order, then id), with
 * one empty slot between groups so each group reads as one arc. Starts at the top.
 */
export function layoutStar(nodes: readonly TopologyNodeData[]): StarLayout {
  const byGroup = CAPABILITY_ORDER.map((capability) => ({
    capability,
    members: nodes
      .filter((node) => node.capability === capability)
      .slice()
      .sort((a, b) => a.id.localeCompare(b.id)),
  })).filter((group) => group.members.length > 0);
  const gaps = byGroup.length > 1 ? byGroup.length : 0;
  const slots = nodes.length + gaps;
  if (slots === 0) return { nodes: [], groups: [] };
  const step = (2 * Math.PI) / slots;
  const top = -Math.PI / 2;
  const placed: PlacedNode[] = [];
  const groups: PlacedGroup[] = [];
  let slot = 0;
  for (const group of byGroup) {
    const first = top + slot * step;
    group.members.forEach((node, index) => {
      const angle = top + slot * step;
      const at = point(STAR.ring, angle);
      const hub = point(STAR.hub, angle);
      const rim = point(STAR.ring - STAR.node, angle);
      const label = point(STAR.ring + STAR.node + staggeredLabelDistance(index), angle);
      placed.push({
        node,
        x: at.x,
        y: at.y,
        hx: hub.x,
        hy: hub.y,
        nx: rim.x,
        ny: rim.y,
        labelX: label.x,
        labelY: label.y,
        anchor: anchorAt(angle),
        code: nodeCode(node.id),
      });
      slot += 1;
    });
    const last = top + (slot - 1) * step;
    const middle = (first + last) / 2;
    const label = point(STAR.groupLabel, middle);
    groups.push({
      capability: group.capability,
      count: group.members.length,
      labelX: label.x,
      labelY: label.y,
      anchor: inward(anchorAt(middle)),
      arc: arcPath(STAR.ring, first - step * 0.35, last + step * 0.35),
    });
    if (gaps > 0) slot += 1;
  }
  return { nodes: placed, groups };
}

/** products × (products − 1) / 2: every product wired to every other one, no core. */
export function pointToPoint(products: number): number {
  return products < 2 ? 0 : (products * (products - 1)) / 2;
}

/** The arrowheads of an edge: towards the hub for reads, towards the product for acts. */
export function edgeMarkers(direction: TopologyDirection): { toHub: boolean; toNode: boolean } {
  return { toHub: direction !== "acts", toNode: direction !== "reads" };
}

export type Ago =
  | { unit: "seconds"; value: number }
  | { unit: "minutes"; value: number }
  | { unit: "hours"; value: number }
  | { unit: "days"; value: number };

/** How long before `reference` (the server's `generatedAt`, so no clock skew) `iso` was. */
export function ago(iso: string, reference: string): Ago {
  const seconds = Math.max(0, Math.round((Date.parse(reference) - Date.parse(iso)) / 1000));
  if (seconds < 90) return { unit: "seconds", value: seconds };
  const minutes = Math.round(seconds / 60);
  if (minutes < 90) return { unit: "minutes", value: minutes };
  const hours = Math.round(minutes / 60);
  if (hours < 36) return { unit: "hours", value: hours };
  return { unit: "days", value: Math.round(hours / 24) };
}

/** A length of time in seconds, in the largest fitting unit (for a lag). */
export function span(seconds: number): Ago {
  const start = "2000-01-01T00:00:00Z";
  return ago(start, new Date(Date.parse(start) + seconds * 1000).toISOString());
}

/** The sources dashboard's limits (`vibesoar_api.signals.stats`). */
export const LAG_LIMIT_SECONDS = 15 * 60;
export const ERROR_RATE_LIMIT = 0.05;

export type SignalsReason =
  { kind: "lag"; lagSeconds: number } | { kind: "errorRate"; rate: number } | { kind: "state" };

/** Why the signals of a source are not healthy, by the dashboard's rule; none when ok. */
export function signalsReason(
  intake: NonNullable<TopologyNodeData["intake"]>,
): SignalsReason | null {
  if (intake.signalsState === "ok") return null;
  const lag = intake.lagSeconds ?? null;
  if (lag !== null && lag >= LAG_LIMIT_SECONDS) return { kind: "lag", lagSeconds: lag };
  const rate = intake.errorRate ?? 0;
  if (rate >= ERROR_RATE_LIMIT) return { kind: "errorRate", rate };
  return { kind: "state" };
}

/** Milliseconds as "412 ms" or "1.8 s" parts. */
export function durationParts(ms: number): { unit: "ms" | "s"; value: string } {
  if (ms < 1000) return { unit: "ms", value: String(ms) };
  return { unit: "s", value: (ms / 1000).toFixed(ms < 10_000 ? 1 : 0) };
}

/** States that need attention first, then by id: the order of the node table. */
const STATE_RANK: Readonly<Record<TopologyState, number>> = {
  circuit_open: 0,
  down: 1,
  degraded: 2,
  ok: 3,
};

export function byAttention(nodes: readonly TopologyNodeData[]): TopologyNodeData[] {
  return nodes
    .slice()
    .sort((a, b) => STATE_RANK[a.state] - STATE_RANK[b.state] || a.id.localeCompare(b.id));
}

export function countByState(nodes: readonly TopologyNodeData[]): Record<TopologyState, number> {
  const counts: Record<TopologyState, number> = { ok: 0, degraded: 0, down: 0, circuit_open: 0 };
  for (const node of nodes) counts[node.state] += 1;
  return counts;
}

/** The audit chain head as shown: the first 12 hex digits. */
export function shortHash(hash: string | null | undefined): string {
  return hash == null ? "" : hash.slice(0, 12);
}

/**
 * GP-013: the flow id a node's panel may link to `/admin/flows/$flowId`, or `undefined`.
 * Only roles with a flows view (platform admin, SOC lead; auditors have none) get the
 * link, and only for a well-formed flow id from the answer; anything else stays text.
 */
export function linkableFlowId(roles: readonly string[], flowId: string): string | undefined {
  return flowAccess(roles) !== "none" && FLOW_ID_RE.test(flowId) ? flowId : undefined;
}
