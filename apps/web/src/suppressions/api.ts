import { queryOptions } from "@tanstack/react-query";
import {
  createSuppression,
  createTicket,
  decideSuppression,
  endSuppression,
  flagSuppressionMatch,
  getSignal,
  getSuppression,
  getSuppressionContext,
  listSignals,
  listSuppressionMatches,
  listSuppressions,
  previewSuppression,
  renewSuppression,
  reviewSuppression,
  schemas,
  suspendAllSuppressions,
  SuppressionRefusalReason,
  withdrawSuppression,
  type ListSignalsParams,
  type ListSuppressionsParams,
  type SuppressionCreate,
  type SuppressionDecision,
  type SuppressionPreviewRequest,
  type SuppressionReview,
  type SuppressionScope,
  type TicketCreate,
} from "@vibesoar/contracts-ts";

import { ApiError, callApi, type ResponseSchema } from "../shell/api";

/**
 * Queries and calls of the SOC's suppressions (FT-030, ADR 0025) and the signal view. Every
 * answer is validated with the generated zod schema (NFR-11). A refusal of the suppression
 * routes carries its reason codes in `details.reasons`; `SuppressionRefused` keeps the
 * known codes only (never a value of the request), so the UI can say each in plain words.
 */
export type Signal = ReturnType<typeof schemas.GetSignalResponse.parse>;
export type SignalPage = ReturnType<typeof schemas.ListSignalsResponse.parse>;
export type Suppression = ReturnType<typeof schemas.CreateSuppressionResponse.parse>;
export type SuppressionDetail = ReturnType<typeof schemas.GetSuppressionResponse.parse>;
export type SuppressionPreview = ReturnType<typeof schemas.PreviewSuppressionResponse.parse>;
export type SuppressionMatch = ReturnType<
  typeof schemas.ListSuppressionMatchesResponse.parse
>["items"][number];
export type SuppressionContext = ReturnType<typeof schemas.GetSuppressionContextResponse.parse>;
export type SuspendAllResult = ReturnType<typeof schemas.SuspendAllSuppressionsResponse.parse>;
export type { SuppressionScope };
export type RefusalCode = (typeof SuppressionRefusalReason)[keyof typeof SuppressionRefusalReason];

const KNOWN: ReadonlySet<string> = new Set(Object.values(SuppressionRefusalReason));

export function isRefusalCode(value: unknown): value is RefusalCode {
  return typeof value === "string" && KNOWN.has(value);
}

/** A refused suppression call: the HTTP status and the known reason codes it named. */
export class SuppressionRefused extends Error {
  override name = "SuppressionRefused";

  /** Never a value of the request or the answer in the message (they may be classified). */
  constructor(
    readonly status: number,
    readonly reasons: readonly RefusalCode[],
  ) {
    super(`Suppression call refused with ${String(status)}`);
  }
}

/** The known codes of `details.reasons` (and `details.reason`), in order, unique. */
export function refusalCodes(body: unknown): RefusalCode[] {
  if (typeof body !== "object" || body === null || !("details" in body)) return [];
  const details = (body as { details: unknown }).details;
  if (typeof details !== "object" || details === null) return [];
  const { reasons, reason } = details as { reasons?: unknown; reason?: unknown };
  const found = [...(Array.isArray(reasons) ? (reasons as unknown[]) : []), reason];
  return [...new Set(found.filter(isRefusalCode))];
}

/** `callApi`, but a refusal with reason codes throws `SuppressionRefused`. */
export async function callSuppression<T>(
  request: Promise<{ data: unknown; status: number }>,
  schema: ResponseSchema<T>,
): Promise<T> {
  const response = await request;
  if (response.status >= 400) {
    const codes = refusalCodes(response.data);
    if (codes.length > 0) throw new SuppressionRefused(response.status, codes);
  }
  return callApi(Promise.resolve(response), schema);
}

/** What an error means for the person: the refusal codes, or a general error key. */
export function errorKeys(error: unknown): { codes: RefusalCode[]; key?: string } {
  if (error instanceof SuppressionRefused) return { codes: [...error.reasons] };
  if (error instanceof ApiError && error.status === 429) {
    return { codes: [], key: "suppressions.error.rateLimited" };
  }
  if (error instanceof ApiError && (error.status === 403 || error.status === 404)) {
    return { codes: [], key: "suppressions.forbidden" };
  }
  if (error instanceof ApiError && error.status === 422) {
    return { codes: [], key: "suppressions.error.invalid" };
  }
  return { codes: [], key: "suppressions.error.generic" };
}

export const suppressionKeys = {
  all: ["suppressions"] as const,
  list: (params: ListSuppressionsParams) => ["suppressions", "list", params] as const,
  detail: (id: string) => ["suppressions", "detail", id] as const,
  matches: (id: string) => ["suppressions", "matches", id] as const,
  context: (ticketId: string) => ["suppressions", "context", ticketId] as const,
  signals: (params: ListSignalsParams) => ["signals", "list", params] as const,
  signal: (id: string) => ["signals", "signal", id] as const,
};

export function signalsQueryOptions(params: ListSignalsParams) {
  return queryOptions({
    queryKey: suppressionKeys.signals(params),
    queryFn: ({ signal }) => callApi(listSignals(params, { signal }), schemas.ListSignalsResponse),
    retry: false,
  });
}

export function signalQueryOptions(signalId: string) {
  return queryOptions({
    queryKey: suppressionKeys.signal(signalId),
    queryFn: ({ signal }) => callApi(getSignal(signalId, { signal }), schemas.GetSignalResponse),
    retry: false,
  });
}

export function suppressionsQueryOptions(params: ListSuppressionsParams) {
  return queryOptions({
    queryKey: suppressionKeys.list(params),
    queryFn: ({ signal }) =>
      callApi(listSuppressions(params, { signal }), schemas.ListSuppressionsResponse),
    retry: false,
  });
}

export function suppressionQueryOptions(suppressionId: string) {
  return queryOptions({
    queryKey: suppressionKeys.detail(suppressionId),
    queryFn: ({ signal }) =>
      callApi(getSuppression(suppressionId, { signal }), schemas.GetSuppressionResponse),
    retry: false,
  });
}

export function matchesQueryOptions(suppressionId: string) {
  return queryOptions({
    queryKey: suppressionKeys.matches(suppressionId),
    queryFn: ({ signal }) =>
      callApi(
        listSuppressionMatches(suppressionId, { limit: 50 }, { signal }),
        schemas.ListSuppressionMatchesResponse,
      ),
    retry: false,
  });
}

export function contextQueryOptions(ticketId: string) {
  return queryOptions({
    queryKey: suppressionKeys.context(ticketId),
    queryFn: ({ signal }) =>
      callApi(
        getSuppressionContext({ ticketId }, { signal }),
        schemas.GetSuppressionContextResponse,
      ),
    retry: false,
  });
}

export function preview(body: SuppressionPreviewRequest): Promise<SuppressionPreview> {
  return callSuppression(previewSuppression(body), schemas.PreviewSuppressionResponse);
}

export function create(body: SuppressionCreate): Promise<Suppression> {
  return callSuppression(createSuppression(body), schemas.CreateSuppressionResponse);
}

export function createHome(body: TicketCreate): Promise<{ id: string }> {
  return callApi(createTicket(body), schemas.CreateTicketResponse);
}

export function decide(id: string, body: SuppressionDecision): Promise<Suppression> {
  return callSuppression(decideSuppression(id, body), schemas.DecideSuppressionResponse);
}

export function renew(id: string, expiresAt: string): Promise<Suppression> {
  return callSuppression(renewSuppression(id, { expiresAt }), schemas.RenewSuppressionResponse);
}

export function end(id: string, reason: string): Promise<Suppression> {
  return callSuppression(endSuppression(id, { reason }), schemas.EndSuppressionResponse);
}

export function withdraw(id: string, note: string): Promise<Suppression> {
  return callSuppression(withdrawSuppression(id, { note }), schemas.WithdrawSuppressionResponse);
}

export function review(id: string, body: SuppressionReview): Promise<Suppression> {
  return callSuppression(reviewSuppression(id, body), schemas.ReviewSuppressionResponse);
}

export function flag(id: string, matchId: number, note: string): Promise<Suppression> {
  return callSuppression(
    flagSuppressionMatch(id, matchId, { note }),
    schemas.FlagSuppressionMatchResponse,
  );
}

export function suspendAll(reason: string, dryRun: boolean): Promise<SuspendAllResult> {
  return callSuppression(
    suspendAllSuppressions({ reason, dryRun }),
    schemas.SuspendAllSuppressionsResponse,
  );
}
