import type { Capability } from "@vibesoar/contracts-ts";

import type { LayerSourceCounts } from "../layers/api";
import { isLayer, type Layer } from "../layers/format";
import { CAPABILITY_ORDER, type TopologyData, type TopologyNodeData } from "./topology";

export interface BandFlow {
  flowId: string;
  /** The products whose panel lists the flow, in id order. */
  nodeIds: string[];
  prodVersion: number | null;
  runs24h: number;
  failedRuns24h: number;
}

export interface BronzeNode {
  node: TopologyNodeData;
  /** The node's Bronze counts in the layer status, when it is an intake source. */
  bronze: LayerSourceCounts | undefined;
}

export interface Store {
  /** Catalog key suffix, `admin.topology.bands.store.<key>`. */
  key: string;
  count: number;
}

export interface TopologyBands {
  bronze: BronzeNode[];
  silver: { flows: BandFlow[]; stores: Store[] };
  gold: { flows: BandFlow[]; stores: Store[]; capabilities: Capability[] };
  /** Flows whose layer `listFlows` did not report (not loaded, or not listed). */
  unknown: BandFlow[];
}

function byCapability(a: TopologyNodeData, b: TopologyNodeData): number {
  return (
    CAPABILITY_ORDER.indexOf(a.capability) - CAPABILITY_ORDER.indexOf(b.capability) ||
    a.id.localeCompare(b.id)
  );
}

/** Every flow the nodes name, once, with the products that read or feed it. */
export function bandFlows(nodes: readonly TopologyNodeData[]): BandFlow[] {
  const flows = new Map<string, BandFlow>();
  for (const node of nodes) {
    for (const use of node.flows) {
      const known = flows.get(use.flowId);
      if (known === undefined) {
        flows.set(use.flowId, {
          flowId: use.flowId,
          nodeIds: [node.id],
          prodVersion: use.prodVersion ?? null,
          runs24h: use.runs24h ?? 0,
          failedRuns24h: use.failedRuns24h ?? 0,
        });
      } else if (!known.nodeIds.includes(node.id)) {
        known.nodeIds.push(node.id);
      }
    }
  }
  return [...flows.values()]
    .map((flow) => ({ ...flow, nodeIds: [...flow.nodeIds].sort((a, b) => a.localeCompare(b)) }))
    .sort((a, b) => a.flowId.localeCompare(b.flowId));
}

/**
 * Admin → Topology by layer (LY-021, ADR 0019 section 2): the same nodes as the star in
 * three bands left to right. Bronze: the products, as sources and connectors, with their
 * Bronze counts. Silver: the Silver flows and the Silver stores. Gold: the Gold flows, the
 * Gold stores and the capabilities. Pure, unit-tested. A flow's layer is the API's
 * (`listFlows`), never derived from its stage here; a flow the answer does not name is
 * listed apart.
 */
export function layoutBands(
  topology: TopologyData,
  layers: ReadonlyMap<string, Layer>,
  sources: readonly LayerSourceCounts[] | undefined,
): TopologyBands {
  const flows = bandFlows(topology.nodes);
  const of = (layer: Layer) => flows.filter((flow) => layers.get(flow.flowId) === layer);
  const { totals } = topology;
  const capabilities = CAPABILITY_ORDER.filter((capability) =>
    topology.nodes.some((node) => node.capabilities.includes(capability)),
  );
  return {
    bronze: [...topology.nodes].sort(byCapability).map((node) => ({
      node,
      bronze: sources?.find((source) => source.sourceId === node.id),
    })),
    silver: {
      flows: of("silver"),
      stores: [
        { key: "signals24h", count: totals.signals24h },
        { key: "entities", count: totals.entities },
        { key: "edges", count: totals.edges },
      ],
    },
    gold: {
      flows: of("gold"),
      stores: [
        { key: "workItems", count: totals.workItems },
        { key: "actionRuns24h", count: totals.actionRuns24h },
        { key: "auditRecords", count: totals.audit.records },
      ],
      capabilities,
    },
    unknown: flows.filter((flow) => {
      const layer = layers.get(flow.flowId);
      return layer === undefined || layer === "bronze";
    }),
  };
}

/** The layer of each flow `listFlows` returned, by id; flows without one are left out. */
export function flowLayers(
  flows: readonly { id: string; layer?: string | null | undefined }[] | undefined,
): Map<string, Layer> {
  const layers = new Map<string, Layer>();
  for (const flow of flows ?? []) if (isLayer(flow.layer)) layers.set(flow.id, flow.layer);
  return layers;
}
