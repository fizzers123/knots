import { queryOptions, useMutation, useQueryClient } from "@tanstack/react-query";
import {
  deactivateLayerBackend,
  getBronzeStats,
  getLayerBackend,
  getLayers,
  listLayerBackends,
  schemas,
  type BackendDeactivate,
} from "@vibesoar/contracts-ts";

import { ApiError, callApi } from "../shell/api";

type Parsed<S extends { parse: (input: unknown) => unknown }> = ReturnType<S["parse"]>;

/**
 * Layers API (LY-012, LY-022 operations): the layer status, Bronze counts per day, the
 * backends and the deactivation. Every response is validated with the generated zod schema
 * and every body before it is sent; error bodies are reduced to their contract code and
 * `details.reason`, never the server's message.
 */
export type LayerStatus = Parsed<typeof schemas.GetLayersResponse>;
export type LayerSourceCounts = NonNullable<LayerStatus["sources"]>[number];
export type LayerBackendSummary = LayerStatus["backends"][number];
export type BronzeStats = Parsed<typeof schemas.GetBronzeStatsResponse>;
export type BronzeStatsDay = NonNullable<BronzeStats["days"]>[number];
export type LayerBackend = Parsed<typeof schemas.GetLayerBackendResponse>;
export type LayerBackendActivation = NonNullable<LayerBackend["activations"]>[number];
export type ConformanceReport = NonNullable<LayerBackend["reports"]>[number];

/** A request body that fails its contract schema is never sent. */
export class InvalidLayersRequestError extends Error {
  override name = "InvalidLayersRequestError";
}

function checked<T>(schema: { safeParse(input: unknown): { success: boolean } }, body: T): T {
  if (!schema.safeParse(body).success) throw new InvalidLayersRequestError("Invalid body");
  return body;
}

/** Prefix of every layers query; invalidated after a deactivation. */
export const layersQueryKey = ["layers"] as const;

/** Counts change with every poll of the intake; a minute old is fresh enough. */
const STATUS_STALE_MS = 60_000;

export const layerStatusQueryOptions = queryOptions({
  queryKey: [...layersQueryKey, "status"] as const,
  queryFn: ({ signal }) => callApi(getLayers({ signal }), schemas.GetLayersResponse),
  staleTime: STATUS_STALE_MS,
});

/** Days shown in "Bronze per source and day". */
export const STATS_DAYS = 7;

/** The last `STATS_DAYS` UTC days up to the end of today, so the key is stable for a day. */
export function statsWindow(now: Date): { from: string; to: string } {
  const end = Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate() + 1);
  const start = end - STATS_DAYS * 24 * 60 * 60 * 1000;
  return { from: new Date(start).toISOString(), to: new Date(end).toISOString() };
}

export interface StatsWindow {
  from: string;
  to: string;
  /** One source only; every source when left out. */
  sourceId?: string;
}

export function bronzeStatsQueryOptions(window: StatsWindow) {
  return queryOptions({
    queryKey: [
      ...layersQueryKey,
      "bronze-stats",
      window.from,
      window.to,
      window.sourceId ?? "",
    ] as const,
    queryFn: ({ signal }) =>
      callApi(getBronzeStats(window, { signal }), schemas.GetBronzeStatsResponse),
    staleTime: STATUS_STALE_MS,
  });
}

/** The 24 hours up to now, on whole minutes (the flow page's counts per layer). */
export function lastDayWindow(now: Date): { from: string; to: string } {
  const end = Math.floor(now.getTime() / 60_000) * 60_000;
  return {
    from: new Date(end - 24 * 60 * 60 * 1000).toISOString(),
    to: new Date(end).toISOString(),
  };
}

/** The outcomes of the Silver step summed over every day of `days`. */
export function sumDays(days: readonly BronzeStatsDay[]) {
  const total = { items: 0, emitted: 0, ignored: 0, rejected: 0, duplicate: 0, dropped: 0 };
  for (const day of days) {
    total.items += day.items;
    total.emitted += day.emitted ?? 0;
    total.ignored += day.ignored ?? 0;
    total.rejected += day.rejected ?? 0;
    total.duplicate += day.duplicate ?? 0;
    total.dropped += day.droppedBudget ?? 0;
  }
  return total;
}

export const backendsQueryOptions = queryOptions({
  queryKey: [...layersQueryKey, "backends"] as const,
  queryFn: ({ signal }) =>
    callApi(listLayerBackends({ signal }), schemas.ListLayerBackendsResponse),
});

export const BACKEND_ID_RE = /^[a-z][a-z0-9_-]{1,63}$/;

export function backendQueryOptions(backendId: string) {
  return queryOptions({
    queryKey: [...layersQueryKey, "backend", backendId] as const,
    queryFn: ({ signal }) =>
      callApi(getLayerBackend(backendId, { signal }), schemas.GetLayerBackendResponse),
  });
}

export function useDeactivateBackend() {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: ({ backendId, body }: { backendId: string; body: BackendDeactivate }) =>
      callApi(
        deactivateLayerBackend(backendId, checked(schemas.DeactivateLayerBackendBody, body)),
        schemas.DeactivateLayerBackendResponse,
      ),
    onSettled: () => queryClient.invalidateQueries({ queryKey: layersQueryKey }),
  });
}

const REASONS: ReadonlySet<string> = new Set([
  "not_active",
  "builtin_backend",
  "no_rule",
  "justification_missing",
]);

/** Catalog key explaining a failed layers request, from its code and reason only. */
export function layersErrorKey(error: unknown): string {
  if (error instanceof InvalidLayersRequestError) return "layers.error.invalid";
  if (!(error instanceof ApiError)) return "layers.error.failed";
  if (error.reason !== undefined && REASONS.has(error.reason)) {
    return `layers.refusal.${error.reason}`;
  }
  if (error.kind === "invalid_response") return "layers.error.invalidResponse";
  if (error.status === 403) return "layers.error.forbidden";
  if (error.status === 404) return "layers.error.notFound";
  if (error.status === 409) return "layers.error.conflict";
  if (error.status === 422) return "layers.error.invalid";
  if (error.status === 429) return "layers.error.rateLimited";
  return "layers.error.failed";
}
