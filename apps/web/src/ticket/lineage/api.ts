import { queryOptions } from "@tanstack/react-query";
import { getSignalRaw, getTicketLineage, schemas } from "@vibesoar/contracts-ts";

import { ApiError, callApi } from "../../shell/api";

/**
 * The lineage of a work item and the raw view of one linked Bronze item (LY-012
 * operations). Responses are validated with the generated zod schemas. The raw item is
 * never cached: every view is a sensitive read the API audits (`bronze.raw_viewed`) and
 * answers with `Cache-Control: no-store`, so the query keeps nothing once the dialog closes
 * and never retries on its own.
 */
type Parsed<S extends { parse: (input: unknown) => unknown }> = ReturnType<S["parse"]>;

export type Lineage = Parsed<typeof schemas.GetTicketLineageResponse>;
export type LineageSignal = NonNullable<Lineage["signals"]>[number];
export type LineageAlert = NonNullable<Lineage["alerts"]>[number];
export type LineageDecision = NonNullable<Lineage["decisions"]>[number];
export type LineageContext = NonNullable<Lineage["context"]>[number];
export type BronzeLineage = LineageSignal["bronze"];
export type RawItem = Parsed<typeof schemas.GetSignalRawResponse>;

/** Under the ticket's prefix (`["ticket", id]`), so the page's mutations refresh it too. */
export function lineageQueryOptions(ticketId: string) {
  return queryOptions({
    queryKey: ["ticket", ticketId, "lineage"] as const,
    queryFn: ({ signal }) =>
      callApi(getTicketLineage(ticketId, { signal }), schemas.GetTicketLineageResponse),
    staleTime: 30_000,
  });
}

export const SIGNAL_ID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

export function rawItemQueryOptions(signalId: string) {
  return queryOptions({
    queryKey: ["bronze-raw", signalId] as const,
    queryFn: ({ signal }) =>
      callApi(getSignalRaw(signalId, { signal }), schemas.GetSignalRawResponse),
    gcTime: 0,
    staleTime: 0,
    retry: false,
    refetchOnWindowFocus: false,
    refetchOnReconnect: false,
  });
}

/** Catalog key explaining a failed raw view, from its code and reason only. */
export function rawErrorKey(error: unknown): string {
  if (!(error instanceof ApiError)) return "ticket.lineage.raw.error.failed";
  if (error.reason === "bronze_integrity") return "ticket.lineage.raw.error.integrity";
  if (error.kind === "invalid_response") return "ticket.lineage.raw.error.invalidResponse";
  if (error.status === 403) return "ticket.lineage.raw.error.forbidden";
  if (error.status === 404) return "ticket.lineage.raw.error.notFound";
  if (error.status === 429) return "ticket.lineage.raw.error.rateLimited";
  return "ticket.lineage.raw.error.failed";
}
