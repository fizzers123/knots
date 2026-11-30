import { FlowLayer } from "@vibesoar/contracts-ts";

/**
 * Shared helpers of the layer views: the layer's catalog key, the layer a flow reads, and
 * sizes. A flow's layer always comes from the API's `layer` (derived from its stage on the
 * server, LAYERS L1); the client never maps a stage to a layer itself.
 */
export type Layer = (typeof FlowLayer)[keyof typeof FlowLayer];

export const LAYERS: readonly Layer[] = [FlowLayer.bronze, FlowLayer.silver, FlowLayer.gold];

export function isLayer(value: unknown): value is Layer {
  return typeof value === "string" && (LAYERS as readonly string[]).includes(value);
}

/** Catalog key of a layer's name ("Bronze"); unknown for a missing or unexpected value. */
export function layerKey(layer: unknown): string {
  return isLayer(layer) ? `layers.layer.${layer}` : "layers.layer.unknown";
}

/**
 * The layer a flow reads, from the layer it writes (ADR 0019 section 1): a Silver flow
 * reads Bronze items, a Gold flow reads Silver records (and Gold work items, for `assess`
 * and `enrich`). Nothing writes Bronze through a flow.
 */
export function inputLayer(output: unknown): Layer | undefined {
  if (output === FlowLayer.silver) return FlowLayer.bronze;
  if (output === FlowLayer.gold) return FlowLayer.silver;
  return undefined;
}

const UNITS = ["byte", "kilobyte", "megabyte", "gigabyte", "terabyte"] as const;

/** A size in the largest fitting unit (1024 steps), for example "12.1 MB". */
export function formatBytes(bytes: number, locale: string): string {
  let value = Math.max(0, bytes);
  let unit = 0;
  while (value >= 1024 && unit < UNITS.length - 1) {
    value /= 1024;
    unit += 1;
  }
  return new Intl.NumberFormat(locale, {
    style: "unit",
    unit: UNITS[unit] ?? "byte",
    unitDisplay: "short",
    maximumFractionDigits: unit === 0 ? 0 : 1,
  }).format(value);
}
