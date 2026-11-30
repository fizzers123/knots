import type { LayerSourceCounts } from "../layers/api";
import type { Flow } from "./api";

export interface FlowBands {
  silver: Flow[];
  gold: Flow[];
  /** Flows whose answer carried no layer (or an unexpected one). */
  unknown: Flow[];
}

/**
 * The flows by layer (LY-021, ADR 0019 section 2): Silver (the source flows) and Gold (the
 * enrich and decision flows); Bronze holds the sources and their Bronze counts. The layer is
 * the API's `layer` of each flow, derived from its stage on the server (LAYERS L1); a flow
 * whose answer carries no layer is listed apart, never guessed from its stage.
 */
export function flowsByLayer(flows: readonly Flow[]): FlowBands {
  const bands: FlowBands = { silver: [], gold: [], unknown: [] };
  for (const flow of flows) {
    if (flow.layer === "silver") bands.silver.push(flow);
    else if (flow.layer === "gold") bands.gold.push(flow);
    else bands.unknown.push(flow);
  }
  return bands;
}

export interface BronzeRow {
  sourceId: string;
  /** The source's counts in the layer status window; absent when it reported none. */
  counts: LayerSourceCounts | undefined;
  /** The Silver flows that read this source's Bronze items, by name. */
  readers: Flow[];
}

/**
 * One row per source: every source of the layer status, and every source a Silver flow
 * reads, in id order. A source flow's `sourceId` is the intake source (`SOURCE_SLOT`).
 */
export function bronzeRows(
  sources: readonly LayerSourceCounts[] | undefined,
  flows: readonly Flow[],
): BronzeRow[] {
  const silver = flowsByLayer(flows).silver;
  const ids = new Set<string>((sources ?? []).map((source) => source.sourceId));
  for (const flow of silver) if (flow.sourceId != null) ids.add(flow.sourceId);
  return [...ids]
    .sort((a, b) => a.localeCompare(b))
    .map((sourceId) => ({
      sourceId,
      counts: sources?.find((source) => source.sourceId === sourceId),
      readers: silver
        .filter((flow) => flow.sourceId === sourceId)
        .sort((a, b) => a.name.localeCompare(b.name)),
    }));
}

/** The counts of a flow's source, for a source's Silver flow only. */
export function sourceCountsOf(
  flow: Flow,
  sources: readonly LayerSourceCounts[] | undefined,
): LayerSourceCounts | undefined {
  if (flow.layer !== "silver" || flow.sourceId == null) return undefined;
  return sources?.find((source) => source.sourceId === flow.sourceId);
}
