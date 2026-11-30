import {
  infiniteQueryOptions,
  queryOptions,
  useMutation,
  useQueryClient,
  type QueryClient,
} from "@tanstack/react-query";
import {
  assignTicket,
  correctBreachDiscoveredAt,
  createBreach,
  createBreachDraft,
  createBreachNotice,
  createReportSubmission,
  decideBreachDiscoveredAt,
  decideBreachDraft,
  decideBreachNotice,
  decideBreachSignOff,
  exportBreachRegister,
  getBreachAssessment,
  getBreachDiscovery,
  getBreachVocabularies,
  giveBreachDelayReason,
  listBreachDrafts,
  listBreachNotices,
  listBreachRegister,
  listChildTickets,
  recordBreachNoticeSent,
  requestBreachSignOff,
  schemas,
  transitionTicket,
  updateBreachAssessment,
  type BreachAssessmentUpdate,
  type BreachCreate,
  type BreachDecision,
  type BreachDelayReasonCreate,
  type BreachDiscoveredCorrection,
  type BreachDraftCreate,
  type BreachNoticeCreate,
  type BreachNoticeSent,
  type BreachSignOffRequest,
  type ListBreachRegisterParams,
  type SubmissionCreate,
} from "@vibesoar/contracts-ts";

import { activityQueryKey } from "../activity";
export { obligationsQueryOptions, regimesQueryOptions } from "../compliance";
import { ApiError, callApi } from "../shell/api";

type Parsed<S extends { parse: (input: unknown) => unknown }> = ReturnType<S["parse"]>;

export type Vocabularies = Parsed<typeof schemas.GetBreachVocabulariesResponse>;
export type Assessment = Parsed<typeof schemas.GetBreachAssessmentResponse>;
export type AssessmentContent = Assessment["content"];
export type Draft = Parsed<typeof schemas.ListBreachDraftsResponse>[number];
export type Notice = Parsed<typeof schemas.ListBreachNoticesResponse>[number];
export type Discovery = Parsed<typeof schemas.GetBreachDiscoveryResponse>;
export type DiscoveryRequest = NonNullable<Discovery["requests"]>[number];
export type DiscoveryCorrection = NonNullable<Discovery["corrections"]>[number];
export type LateSubmission = NonNullable<Discovery["lateSubmissions"]>[number];
export type DelayReason = NonNullable<LateSubmission["reasons"]>[number];
export type RegisterPage = Parsed<typeof schemas.ListBreachRegisterResponse>;
export type RegisterParams = ListBreachRegisterParams;
export type RegisterEntry = RegisterPage["items"][number];
export type Obligation = Parsed<typeof schemas.ListReportingObligationsResponse>[number];
export type Regime = Parsed<typeof schemas.ListReportingRegimesResponse>[number];
export type Deadline = NonNullable<Obligation["deadlines"]>[number];
export type ChildTicket = Parsed<typeof schemas.ListChildTicketsResponse>[number];
export type BreachTicket = Parsed<typeof schemas.GetTicketResponse>;

const SLUG_RE = /^[a-z][a-z0-9_:-]{0,127}$/;
const FIELD_RE = /^[a-z][A-Za-z0-9_.]{0,63}$/;
const REASON_RE = /^[a-z][a-z0-9_]{1,63}$/;

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function slugs(value: unknown, pattern: RegExp): string[] {
  if (!Array.isArray(value)) return [];
  return value.filter((item): item is string => typeof item === "string" && pattern.test(item));
}

/**
 * A refused breach call: the contract's `code`, `details.reason`, and the vetted lists a
 * refusal names (the missing parts of the documentation, the missing fields of a sign-off,
 * the missing sections of a notice, the open deadlines and regimes). Never the message.
 */
export class BreachApiError extends ApiError {
  override name = "BreachApiError";

  constructor(
    status: number,
    code: string | undefined,
    reason: string | undefined,
    readonly missingParts: readonly string[],
    readonly missingFields: readonly string[],
    readonly missingSections: readonly string[],
    readonly deadlines: readonly string[],
    readonly regimeIds: readonly string[],
    readonly field: string | undefined,
  ) {
    super("http", status, code, reason);
  }
}

/**
 * Query options, mutations and errors of the breach pages (AN-014, ADR 0028). Every response
 * is validated with the generated zod schema; every request body with the generated body
 * schema before it is sent (NFR-11). Error bodies are reduced to their code, their reason
 * and a few vetted lists of slugs, never their text (which may be classified, NFR-07).
 */
export function breachError(status: number, body: unknown): BreachApiError {
  const code = isRecord(body) && typeof body.code === "string" ? body.code : undefined;
  const details = isRecord(body) && isRecord(body.details) ? body.details : {};
  const reason =
    typeof details.reason === "string" && REASON_RE.test(details.reason)
      ? details.reason
      : undefined;
  const field =
    typeof details.field === "string" && FIELD_RE.test(details.field) ? details.field : undefined;
  return new BreachApiError(
    status,
    code,
    reason,
    slugs(details.missingParts, SLUG_RE),
    slugs(details.missingFields, FIELD_RE),
    slugs(details.missingSections, SLUG_RE),
    slugs(details.deadlines, SLUG_RE),
    slugs(details.regimeIds, SLUG_RE),
    field,
  );
}

/** Like `callApi`, but a non-2xx answer throws a `BreachApiError` with its vetted details. */
export async function callBreach<T>(
  request: Promise<{ data: unknown; status: number }>,
  schema: Parameters<typeof callApi<T>>[1],
): Promise<T> {
  const response = await request;
  if (response.status < 200 || response.status >= 300) {
    throw breachError(response.status, response.data);
  }
  return callApi(Promise.resolve(response), schema);
}

/** Validates a request body with its generated schema (NFR-11) and sends it as typed. */
function checked<T>(schema: { parse: (input: unknown) => unknown }, body: T): T {
  schema.parse(body);
  return body;
}

export const breachKeys = {
  vocabularies: ["breaches", "vocabularies"] as const,
  /** Under the ticket's key, so a ticket mutation refreshes them (src/ticket/mutations.ts). */
  assessment: (ticketId: string) => ["ticket", ticketId, "breach", "assessment"] as const,
  drafts: (ticketId: string) => ["ticket", ticketId, "breach", "drafts"] as const,
  notices: (ticketId: string) => ["ticket", ticketId, "breach", "notices"] as const,
  discovery: (ticketId: string) => ["ticket", ticketId, "breach", "discovery"] as const,
  /** The compliance feature's keys (src/compliance/queries.ts): the rail's card refreshes too. */
  obligations: (ticketId: string) => ["reporting", "obligations", ticketId] as const,
  children: (ticketId: string) => ["ticket", ticketId, "children"] as const,
  register: (params: RegisterParams) => ["breaches", "register", params] as const,
};

export const vocabulariesQueryOptions = queryOptions({
  queryKey: breachKeys.vocabularies,
  queryFn: ({ signal }) =>
    callBreach(getBreachVocabularies({ signal }), schemas.GetBreachVocabulariesResponse),
  staleTime: 5 * 60_000,
  retry: false,
});

/** `404 no_assessment` (state new, nothing saved yet) answers `null`, not an error. */
export function assessmentQueryOptions(ticketId: string) {
  return queryOptions({
    queryKey: breachKeys.assessment(ticketId),
    queryFn: async ({ signal }): Promise<Assessment | null> => {
      try {
        return await callBreach(
          getBreachAssessment(ticketId, { signal }),
          schemas.GetBreachAssessmentResponse,
        );
      } catch (error: unknown) {
        if (error instanceof ApiError && error.status === 404 && error.reason === "no_assessment") {
          return null;
        }
        throw error;
      }
    },
    retry: false,
  });
}

export function draftsQueryOptions(ticketId: string) {
  return queryOptions({
    queryKey: breachKeys.drafts(ticketId),
    queryFn: ({ signal }) =>
      callBreach(listBreachDrafts(ticketId, { signal }), schemas.ListBreachDraftsResponse),
    retry: false,
  });
}

export function noticesQueryOptions(ticketId: string) {
  return queryOptions({
    queryKey: breachKeys.notices(ticketId),
    queryFn: ({ signal }) =>
      callBreach(listBreachNotices(ticketId, { signal }), schemas.ListBreachNoticesResponse),
    retry: false,
  });
}

export function childrenQueryOptions(ticketId: string) {
  return queryOptions({
    queryKey: breachKeys.children(ticketId),
    queryFn: ({ signal }) =>
      callBreach(listChildTickets(ticketId, { signal }), schemas.ListChildTicketsResponse),
    retry: false,
  });
}

export function discoveryQueryOptions(ticketId: string) {
  return queryOptions({
    queryKey: breachKeys.discovery(ticketId),
    queryFn: ({ signal }) =>
      callBreach(getBreachDiscovery(ticketId, { signal }), schemas.GetBreachDiscoveryResponse),
    retry: false,
  });
}

export const REGISTER_PAGE_SIZE = 50;

/**
 * The register, filtered and paged by the API (AN-060): one page per "Show more", the next
 * one from the page's cursor. The filters are validated with the generated query schema.
 */
export function registerQueryOptions(params: RegisterParams) {
  const checkedParams: RegisterParams = checked(schemas.ListBreachRegisterQueryParams, {
    ...params,
    limit: REGISTER_PAGE_SIZE,
  });
  return infiniteQueryOptions({
    queryKey: breachKeys.register(checkedParams),
    initialPageParam: undefined as string | undefined,
    queryFn: ({ signal, pageParam }): Promise<RegisterPage> =>
      callBreach(
        listBreachRegister(
          { ...checkedParams, ...(pageParam === undefined ? {} : { cursor: pageParam }) },
          { signal },
        ),
        schemas.ListBreachRegisterResponse,
      ),
    getNextPageParam: (last: RegisterPage) => last.nextCursor ?? undefined,
    retry: false,
  });
}

async function refreshBreach(queryClient: QueryClient, ticketId: string): Promise<void> {
  await Promise.all([
    queryClient.invalidateQueries({ queryKey: ["ticket", ticketId] }),
    queryClient.invalidateQueries({ queryKey: activityQueryKey(ticketId) }),
    queryClient.invalidateQueries({ queryKey: breachKeys.obligations(ticketId) }),
    queryClient.invalidateQueries({ queryKey: ["reporting", "deadlines"] }),
    queryClient.invalidateQueries({ queryKey: ["breaches", "register"] }),
  ]);
}

/** Every breach mutation refreshes the breach (also after a refusal: a 409 means it moved on). */
function useBreachMutation<V, R>(ticketId: string, run: (variables: V) => Promise<R>) {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: run,
    onSettled: () => refreshBreach(queryClient, ticketId),
  });
}

export function useCreateBreach(parentId: string | undefined) {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: (body: BreachCreate) =>
      callBreach(
        createBreach(checked(schemas.CreateBreachBody, body)),
        schemas.CreateBreachResponse,
      ),
    onSuccess: async () => {
      if (parentId === undefined) return;
      await Promise.all([
        queryClient.invalidateQueries({ queryKey: breachKeys.children(parentId) }),
        queryClient.invalidateQueries({ queryKey: activityQueryKey(parentId) }),
      ]);
    },
  });
}

export function useRequestCorrection(ticketId: string) {
  return useBreachMutation(ticketId, (body: BreachDiscoveredCorrection) =>
    callBreach(
      correctBreachDiscoveredAt(ticketId, checked(schemas.CorrectBreachDiscoveredAtBody, body)),
      schemas.CorrectBreachDiscoveredAtResponse,
    ),
  );
}

export function useDecideCorrection(ticketId: string) {
  return useBreachMutation(ticketId, (body: BreachDecision) =>
    callBreach(
      decideBreachDiscoveredAt(ticketId, checked(schemas.DecideBreachDiscoveredAtBody, body)),
      schemas.DecideBreachDiscoveredAtResponse,
    ),
  );
}

/** AN-081: the reasons for the delay of a submission a correction of awareness made late. */
export function useGiveDelayReason(ticketId: string) {
  return useBreachMutation(ticketId, (body: BreachDelayReasonCreate) =>
    callBreach(
      giveBreachDelayReason(ticketId, checked(schemas.GiveBreachDelayReasonBody, body)),
      schemas.GiveBreachDelayReasonResponse,
    ),
  );
}

export function useSaveAssessment(ticketId: string) {
  return useBreachMutation(ticketId, (body: BreachAssessmentUpdate) =>
    callBreach(
      updateBreachAssessment(ticketId, checked(schemas.UpdateBreachAssessmentBody, body)),
      schemas.UpdateBreachAssessmentResponse,
    ),
  );
}

export function useRequestSignOff(ticketId: string) {
  return useBreachMutation(ticketId, (body: BreachSignOffRequest) =>
    callBreach(
      requestBreachSignOff(ticketId, checked(schemas.RequestBreachSignOffBody, body)),
      schemas.RequestBreachSignOffResponse,
    ),
  );
}

export function useDecideSignOff(ticketId: string) {
  return useBreachMutation(ticketId, (body: BreachDecision) =>
    callBreach(
      decideBreachSignOff(ticketId, checked(schemas.DecideBreachSignOffBody, body)),
      schemas.DecideBreachSignOffResponse,
    ),
  );
}

export function useCreateDraft(ticketId: string) {
  return useBreachMutation(ticketId, (body: BreachDraftCreate) =>
    callBreach(
      createBreachDraft(ticketId, checked(schemas.CreateBreachDraftBody, body)),
      schemas.CreateBreachDraftResponse,
    ),
  );
}

export function useDecideDraft(ticketId: string) {
  return useBreachMutation(ticketId, ({ id, body }: { id: string; body: BreachDecision }) =>
    callBreach(
      decideBreachDraft(ticketId, id, checked(schemas.DecideBreachDraftBody, body)),
      schemas.DecideBreachDraftResponse,
    ),
  );
}

export function useCreateNotice(ticketId: string) {
  return useBreachMutation(ticketId, (body: BreachNoticeCreate) =>
    callBreach(
      createBreachNotice(ticketId, checked(schemas.CreateBreachNoticeBody, body)),
      schemas.CreateBreachNoticeResponse,
    ),
  );
}

export function useDecideNotice(ticketId: string) {
  return useBreachMutation(ticketId, ({ id, body }: { id: string; body: BreachDecision }) =>
    callBreach(
      decideBreachNotice(ticketId, id, checked(schemas.DecideBreachNoticeBody, body)),
      schemas.DecideBreachNoticeResponse,
    ),
  );
}

export function useRecordNoticeSent(ticketId: string) {
  return useBreachMutation(ticketId, ({ id, body }: { id: string; body: BreachNoticeSent }) =>
    callBreach(
      recordBreachNoticeSent(ticketId, id, checked(schemas.RecordBreachNoticeSentBody, body)),
      schemas.RecordBreachNoticeSentResponse,
    ),
  );
}

export function useRecordSubmission(ticketId: string) {
  return useBreachMutation(
    ticketId,
    ({ regimeId, body }: { regimeId: string; body: SubmissionCreate }) =>
      callBreach(
        createReportSubmission(
          ticketId,
          regimeId,
          checked(schemas.CreateReportSubmissionBody, body),
        ),
        schemas.CreateReportSubmissionResponse,
      ),
  );
}

export function useTransitionBreach(ticketId: string) {
  return useBreachMutation(ticketId, (toState: string) =>
    callBreach(
      transitionTicket(ticketId, checked(schemas.TransitionTicketBody, { toState })),
      schemas.TransitionTicketResponse,
    ),
  );
}

export function useAssignBreach(ticketId: string) {
  return useBreachMutation(ticketId, (assigneeId: string) =>
    callBreach(
      assignTicket(ticketId, checked(schemas.AssignTicketBody, { assigneeId })),
      schemas.AssignTicketResponse,
    ),
  );
}

export interface RegisterExport {
  text: string;
  sha256: string;
  mediaType: string;
}

/** SHA-256 (hex) of the UTF-8 bytes: the hash the API audits for the same file. */
export async function sha256Hex(text: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text));
  return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

export function useExportRegister() {
  return useMutation({
    mutationFn: async ({
      format,
      controllerId,
    }: {
      format: "jsonl" | "csv";
      controllerId: string | undefined;
    }): Promise<RegisterExport> => {
      const params = checked(schemas.ExportBreachRegisterQueryParams, {
        format,
        ...(controllerId === undefined ? {} : { controllerId }),
      });
      const answer = await exportBreachRegister(params);
      if (answer.status !== 200) throw breachError(answer.status, answer.data);
      const text = "stream" in answer ? await answer.stream.text() : answer.data;
      return {
        text,
        sha256: await sha256Hex(text),
        mediaType: format === "csv" ? "text/csv" : "application/x-ndjson",
      };
    },
  });
}
