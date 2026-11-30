import { queryOptions, useMutation, useQueryClient } from "@tanstack/react-query";
import {
  addInsiderCaseComment,
  closeInsiderCase,
  decideCollection,
  decideInsiderStartApproval,
  decideSubjectReveal,
  extendInsiderCase,
  getCaseSubject,
  getDownloadInsiderCaseFileUrl,
  getInsiderCase,
  getInsiderCaseEvidence,
  getInsiderCaseStub,
  listInsiderCaseActivity,
  listSignals,
  openInsiderCase,
  raiseInsiderCaseClassification,
  referInsiderCase,
  requestCollection,
  requestInsiderExtension,
  requestInsiderStartApproval,
  requestSubjectReveal,
  schemas,
  startInsiderCaseInvestigation,
  type CaseDecision,
  type CollectionRequestCreate,
  type InsiderCaseCreate,
  type InsiderCaseRaiseCreate,
  type InsiderClosure,
  type InsiderExtensionCreate,
  type InsiderReferral,
  type RevealDecision,
  type RevealRequestCreate,
  type StartApprovalDecision,
} from "@vibesoar/contracts-ts";

import { ApiError, callApi, type ResponseSchema } from "../shell/api";

type Parsed<S extends { parse: (input: unknown) => unknown }> = ReturnType<S["parse"]>;

export type InsiderCase = Parsed<typeof schemas.GetInsiderCaseResponse>;
export type TicketStub = Parsed<typeof schemas.GetInsiderCaseStubResponse>;
export type CaseSubject = Parsed<typeof schemas.GetCaseSubjectResponse>;
export type ActivityPage = Parsed<typeof schemas.ListInsiderCaseActivityResponse>;
export type ActivityEntry = ActivityPage["items"][number];
export type Evidence = Parsed<typeof schemas.GetInsiderCaseEvidenceResponse>;
export type RevealRequest = Parsed<typeof schemas.RequestSubjectRevealResponse>;
export type CollectionRequest = Parsed<typeof schemas.RequestCollectionResponse>;
export type ExtensionRequest = Parsed<typeof schemas.RequestInsiderExtensionResponse>;
export type StartApproval = Parsed<typeof schemas.RequestInsiderStartApprovalResponse>;
export type Signal = Parsed<typeof schemas.ListSignalsResponse>["items"][number];
export type TriggerKind = InsiderCase["trigger"]["kind"];
export type ClassificationRaise = NonNullable<InsiderCase["classificationRaises"]>[number];

const REASON_RE = /^[a-z][a-z0-9_]{1,63}$/;
const FLOOR_RE = /^IR(G[1-8]|[1-9])$/;
const FIELD_RE = /^[a-z][A-Za-z0-9_.]{0,63}$/;

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

/**
 * A refused insider call: the contract's `code`, `details.reason`, the floor that refused
 * (`details.floor`), every reason code of a floor refusal (`details.reasons`) and the
 * field (`details.field`). Never the message.
 */
export class InsiderApiError extends ApiError {
  override name = "InsiderApiError";

  constructor(
    status: number,
    code: string | undefined,
    reason: string | undefined,
    readonly floor: string | undefined,
    readonly reasons: readonly string[],
    readonly field: string | undefined,
  ) {
    super("http", status, code, reason);
  }
}

/**
 * A refused call keeps only its code, its `details.reason`, the floor (`IRG1` ... `IR6`), the
 * list of reason codes and the field it names, each checked against a pattern: the message
 * and any other text of the answer never reach the page (it may name the subject, NFR-07).
 */
export function insiderError(status: number, body: unknown): InsiderApiError {
  const code = isRecord(body) && typeof body.code === "string" ? body.code : undefined;
  const details = isRecord(body) && isRecord(body.details) ? body.details : {};
  const vetted = (value: unknown, pattern: RegExp) =>
    typeof value === "string" && pattern.test(value) ? value : undefined;
  const reasons = Array.isArray(details.reasons)
    ? details.reasons.filter((r): r is string => typeof r === "string" && REASON_RE.test(r))
    : [];
  return new InsiderApiError(
    status,
    code,
    vetted(details.reason, REASON_RE),
    vetted(details.floor, FLOOR_RE),
    reasons.slice(0, 10),
    vetted(details.field, FIELD_RE),
  );
}

/**
 * Like `callApi`, but a non-2xx answer throws an `InsiderApiError` with its vetted details.
 * Every response of the insider case pages (AN-025, ADR 0029) is validated with the generated
 * zod schema, and every request body with the generated body schema before it is sent
 * (NFR-11).
 */
export async function callInsider<T>(
  request: Promise<{ data: unknown; status: number }>,
  schema: ResponseSchema<T>,
): Promise<T> {
  const response = await request;
  if (response.status < 200 || response.status >= 300) {
    throw insiderError(response.status, response.data);
  }
  return callApi(Promise.resolve(response), schema);
}

/** Validates a request body with its generated schema (NFR-11) and sends it as typed. */
function checked<T>(schema: { parse: (input: unknown) => unknown }, body: T): T {
  schema.parse(body);
  return body;
}

export function errorStatus(error: unknown): number | undefined {
  return error instanceof ApiError ? error.status : undefined;
}

/** The `insider` configuration cannot be loaded: the actions stop, the reads go on (IR8). */
export function isConfigOutage(error: unknown): boolean {
  return error instanceof ApiError && error.reason === "insider_config_unavailable";
}

export const insiderKeys = {
  /** Every query of one case starts here: a mutation refreshes all of them. */
  all: (ticketId: string) => ["insider", ticketId] as const,
  case: (ticketId: string) => ["insider", ticketId, "case"] as const,
  stub: (ticketId: string) => ["insider", ticketId, "stub"] as const,
  subject: (ticketId: string) => ["insider", ticketId, "subject"] as const,
  activity: (ticketId: string) => ["insider", ticketId, "activity"] as const,
  evidence: (ticketId: string) => ["insider", ticketId, "evidence"] as const,
  signals: (incidentId: string) => ["insider", "trigger-signals", incidentId] as const,
};

export function caseQueryOptions(ticketId: string) {
  return queryOptions({
    queryKey: insiderKeys.case(ticketId),
    queryFn: ({ signal }) =>
      callInsider(getInsiderCase(ticketId, { signal }), schemas.GetInsiderCaseResponse),
  });
}

export function stubQueryOptions(ticketId: string) {
  return queryOptions({
    queryKey: insiderKeys.stub(ticketId),
    queryFn: ({ signal }) =>
      callInsider(getInsiderCaseStub(ticketId, { signal }), schemas.GetInsiderCaseStubResponse),
  });
}

/**
 * The identity: only for a named reader of an active reveal (each read is audited). Never
 * kept after the page (`gcTime` 0): a reveal ends, and the identity must not linger.
 */
export function subjectQueryOptions(ticketId: string) {
  return queryOptions({
    queryKey: insiderKeys.subject(ticketId),
    queryFn: ({ signal }) =>
      callInsider(getCaseSubject(ticketId, { signal }), schemas.GetCaseSubjectResponse),
    gcTime: 0,
  });
}

export function activityQueryOptions(ticketId: string) {
  return queryOptions({
    queryKey: insiderKeys.activity(ticketId),
    queryFn: ({ signal }) =>
      callInsider(
        listInsiderCaseActivity(ticketId, { limit: 200 }, { signal }),
        schemas.ListInsiderCaseActivityResponse,
      ),
  });
}

export function evidenceQueryOptions(ticketId: string) {
  return queryOptions({
    queryKey: insiderKeys.evidence(ticketId),
    queryFn: ({ signal }) =>
      callInsider(
        getInsiderCaseEvidence(ticketId, { signal }),
        schemas.GetInsiderCaseEvidenceResponse,
      ),
  });
}

export type EvidenceFile = NonNullable<Evidence["attachments"]>[number];
export type RevealFileRead = NonNullable<RevealRequest["fileReads"]>[number];

/**
 * The download URL of a case file (`downloadInsiderCaseFile`, AN-061). The API serves it to
 * a holder of a running reveal of the owning team only, as an attachment; every download is
 * one audit record and one activity entry, so the link is a plain same-site navigation and
 * nothing fetches or caches the bytes.
 */
export function insiderFileUrl(ticketId: string, attachmentId: string): string {
  return getDownloadInsiderCaseFileUrl(
    encodeURIComponent(ticketId),
    encodeURIComponent(attachmentId),
  );
}

/** Whether a file can be downloaded at all: an image, or a document scanned clean. */
export function downloadable(file: EvidenceFile): boolean {
  return file.kind === "image" || file.scanStatus === "clean";
}

/** The incident's signals, for the subject choices of "Open insider case" (IRG4). */
export function triggerSignalsQueryOptions(incidentId: string) {
  return queryOptions({
    queryKey: insiderKeys.signals(incidentId),
    queryFn: ({ signal }) =>
      callInsider(
        listSignals({ ticketId: incidentId, limit: 200 }, { signal }),
        schemas.ListSignalsResponse,
      ),
  });
}

function useCaseMutation<V, R>(ticketId: string, run: (vars: V) => Promise<R>) {
  const client = useQueryClient();
  return useMutation({
    mutationFn: run,
    onSettled: () => client.invalidateQueries({ queryKey: insiderKeys.all(ticketId) }),
  });
}

export function useStartInvestigation(ticketId: string) {
  return useCaseMutation(ticketId, () =>
    callInsider(
      startInsiderCaseInvestigation(ticketId),
      schemas.StartInsiderCaseInvestigationResponse,
    ),
  );
}

export function useRefer(ticketId: string) {
  return useCaseMutation(ticketId, (body: InsiderReferral) =>
    callInsider(
      referInsiderCase(ticketId, checked(schemas.ReferInsiderCaseBody, body)),
      schemas.ReferInsiderCaseResponse,
    ),
  );
}

export function useClose(ticketId: string) {
  return useCaseMutation(ticketId, (body: InsiderClosure) =>
    callInsider(
      closeInsiderCase(ticketId, checked(schemas.CloseInsiderCaseBody, body)),
      schemas.CloseInsiderCaseResponse,
    ),
  );
}

export function useComment(ticketId: string) {
  return useCaseMutation(ticketId, (textMd: string) =>
    callInsider(
      addInsiderCaseComment(ticketId, checked(schemas.AddInsiderCaseCommentBody, { textMd })),
      schemas.AddInsiderCaseCommentResponse,
    ),
  );
}

export function useRequestReveal(ticketId: string) {
  return useCaseMutation(ticketId, (body: RevealRequestCreate) =>
    callInsider(
      requestSubjectReveal(ticketId, checked(schemas.RequestSubjectRevealBody, body)),
      schemas.RequestSubjectRevealResponse,
    ),
  );
}

export function useDecideReveal(ticketId: string) {
  return useCaseMutation(ticketId, ({ id, body }: { id: string; body: RevealDecision }) =>
    callInsider(
      decideSubjectReveal(ticketId, id, checked(schemas.DecideSubjectRevealBody, body)),
      schemas.DecideSubjectRevealResponse,
    ),
  );
}

export function useRequestCollection(ticketId: string) {
  return useCaseMutation(ticketId, (body: CollectionRequestCreate) =>
    callInsider(
      requestCollection(ticketId, checked(schemas.RequestCollectionBody, body)),
      schemas.RequestCollectionResponse,
    ),
  );
}

export function useDecideCollection(ticketId: string) {
  return useCaseMutation(ticketId, ({ id, body }: { id: string; body: CaseDecision }) =>
    callInsider(
      decideCollection(ticketId, id, checked(schemas.DecideCollectionBody, body)),
      schemas.DecideCollectionResponse,
    ),
  );
}

export function useRequestExtension(ticketId: string) {
  return useCaseMutation(ticketId, (body: InsiderExtensionCreate) =>
    callInsider(
      requestInsiderExtension(ticketId, checked(schemas.RequestInsiderExtensionBody, body)),
      schemas.RequestInsiderExtensionResponse,
    ),
  );
}

export function useDecideExtension(ticketId: string) {
  return useCaseMutation(ticketId, ({ id, body }: { id: string; body: CaseDecision }) =>
    callInsider(
      extendInsiderCase(ticketId, id, checked(schemas.ExtendInsiderCaseBody, body)),
      schemas.ExtendInsiderCaseResponse,
    ),
  );
}

/** The owning team asks Legal to approve a whistleblowing case's start (no body, IR2). */
export function useRequestStartApproval(ticketId: string) {
  return useCaseMutation(ticketId, () =>
    callInsider(requestInsiderStartApproval(ticketId), schemas.RequestInsiderStartApprovalResponse),
  );
}

/** Legal approves or rejects the start, always with a note (never the requester). */
export function useDecideStartApproval(ticketId: string) {
  return useCaseMutation(ticketId, ({ id, body }: { id: string; body: StartApprovalDecision }) =>
    callInsider(
      decideInsiderStartApproval(
        ticketId,
        id,
        checked(schemas.DecideInsiderStartApprovalBody, body),
      ),
      schemas.DecideInsiderStartApprovalResponse,
    ),
  );
}

/** Raise the case's classification with a note (AN-054): upward only, the API decides. */
export function useRaiseClassification(ticketId: string) {
  return useCaseMutation(ticketId, (body: InsiderCaseRaiseCreate) =>
    callInsider(
      raiseInsiderCaseClassification(
        ticketId,
        checked(schemas.RaiseInsiderCaseClassificationBody, body),
      ),
      schemas.RaiseInsiderCaseClassificationResponse,
    ),
  );
}

export function useOpenCase() {
  return useMutation({
    mutationFn: (body: InsiderCaseCreate) =>
      callInsider(
        openInsiderCase(checked(schemas.OpenInsiderCaseBody, body)),
        schemas.OpenInsiderCaseResponse,
      ),
  });
}
