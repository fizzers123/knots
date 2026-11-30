import { queryOptions, useMutation, useQueryClient } from "@tanstack/react-query";
import {
  approveNotebookVersionOwner,
  decideNotebookLintWaiver,
  decideNotebookShadowWaiver,
  deployNotebookVersionToTest,
  getCapability,
  getNotebook,
  getNotebookEvidence,
  getNotebookKernel,
  getNotebookLint,
  getNotebookPromotionGate,
  getNotebookVersion,
  getSourceConnection,
  listCapabilities,
  listNotebookShadowWaivers,
  markNotebookVersionDegraded,
  promoteNotebookVersionToProd,
  requestNotebookLintWaiver,
  requestNotebookShadowWaiver,
  resolveLegacyNotebook,
  resumeSource,
  rollbackNotebook,
  schemas,
  stopSource,
  syncConnectorDefinitions,
  syncFlowVersions,
  syncNotebooks,
  type LintWaiverDecision,
  type LintWaiverRequest,
  type NotebookDeploy,
  type NotebookMarkDegraded,
  type NotebookOwnerApprove,
  type NotebookPromote,
  type NotebookRollback,
  type ResolveLegacyNotebookParams,
  type ShadowWaiverDecision,
  type ShadowWaiverRequest,
  type SourceResume,
  type SourceStop,
} from "@vibesoar/contracts-ts";

import { parseStepUp } from "../access/api";
import { ApiError, callApi, type ResponseSchema } from "../shell/api";
import type { CapabilityName } from "./paths";

/**
 * The capability pages' API (NB-017 and NB-015 routes, ADR 0021 sections 6 and 8). Every
 * response is validated with the generated zod schema, every request body before it is
 * sent (NFR-11). Error bodies are reduced to their contract code and `details.reason`;
 * response text never reaches the UI. A refused promotion carries the gate, validated
 * with the gate's own schema.
 */
type Parsed<S extends { parse: (input: unknown) => unknown }> = ReturnType<S["parse"]>;

export type CapabilitySummary = Parsed<typeof schemas.ListCapabilitiesResponseItem>;
export type CapabilityPage = Parsed<typeof schemas.GetCapabilityResponse>;
export type CapabilityPipeline = NonNullable<CapabilityPage["pipeline"]>;
export type BronzeCard = NonNullable<CapabilityPipeline["bronze"]>[number];
export type SilverCard = NonNullable<CapabilityPipeline["silver"]>[number];
export type GoldCard = NonNullable<CapabilityPipeline["gold"]>;
export type NotebookRef = SilverCard["notebook"];
export type DecideEntry = NonNullable<CapabilityPage["decide"]>[number];
export type ActEntry = NonNullable<CapabilityPage["act"]>[number];
export type DatasetSchema = NonNullable<CapabilityPage["contract"]>[number];
export type DatasetFreshness = NonNullable<CapabilityPage["freshness"]>[number];
export type SourceConnection = Parsed<typeof schemas.GetSourceConnectionResponse>;
export type LegacyMapping = Parsed<typeof schemas.ResolveLegacyNotebookResponse>;
export type Notebook = Parsed<typeof schemas.GetNotebookResponse>;
export type NotebookVersion = NonNullable<Notebook["versions"]>[number];
export type NotebookVersionDetail = Parsed<typeof schemas.GetNotebookVersionResponse>;
export type NotebookMeta = NotebookVersionDetail["meta"];
export type RenderedCell = NotebookVersionDetail["notebook"]["cells"][number];
export type NotebookGate = Parsed<typeof schemas.GetNotebookPromotionGateResponse>;
export type NotebookGateCheck = NotebookGate["checks"][number];
export type KernelStatus = Parsed<typeof schemas.GetNotebookKernelResponse>;
export type NotebookEvidence = Parsed<typeof schemas.GetNotebookEvidenceResponse>;
export type ShadowWaivers = Parsed<typeof schemas.ListNotebookShadowWaiversResponse>;
export type ShadowWaiver = NonNullable<ShadowWaivers["waivers"]>[number];
export type LintReport = Parsed<typeof schemas.GetNotebookLintResponse>;
export type LintFinding = NonNullable<LintReport["findings"]>[number];
export type LintWaiver = NonNullable<LintReport["waivers"]>[number];
export type SyncResults = {
  flows: Parsed<typeof schemas.SyncFlowVersionsResponse> | undefined;
  connectors: Parsed<typeof schemas.SyncConnectorDefinitionsResponse> | undefined;
  notebooks: Parsed<typeof schemas.SyncNotebooksResponse> | undefined;
};

/** `401 step_up_required`: the step needs a fresh MFA; carries a vetted same-origin path. */
export class NotebookStepUpError extends ApiError {
  override name = "NotebookStepUpError";

  constructor(readonly stepUpUrl: string) {
    super("http", 401, "step_up_required");
  }
}

/** A request body that fails its contract schema is never sent. */
export class InvalidNotebookRequestError extends Error {
  override name = "InvalidNotebookRequestError";
}

/** `409` (or `403`) of `promoteNotebookVersionToProd` with `details.gate`. */
export class NotebookPromotionRefusedError extends ApiError {
  override name = "NotebookPromotionRefusedError";

  constructor(
    readonly gate: NotebookGate,
    status: number,
    reason: string | undefined,
  ) {
    super("http", status, status === 403 ? "forbidden" : "conflict", reason);
  }
}

const REASON_RE = /^[a-z][a-z0-9_]{1,63}$/;

function refusedGate(status: number, data: unknown): NotebookPromotionRefusedError | undefined {
  if ((status !== 409 && status !== 403) || typeof data !== "object" || data === null) {
    return undefined;
  }
  if (!("details" in data)) return undefined;
  const details: unknown = (data as { details: unknown }).details;
  if (typeof details !== "object" || details === null || !("gate" in details)) return undefined;
  const gate = schemas.GetNotebookPromotionGateResponse.safeParse(
    (details as { gate: unknown }).gate,
  );
  if (!gate.success) return undefined;
  const reason: unknown = "reason" in details ? (details as { reason: unknown }).reason : undefined;
  return new NotebookPromotionRefusedError(
    gate.data,
    status,
    typeof reason === "string" && REASON_RE.test(reason) ? reason : undefined,
  );
}

export async function call<T>(
  request: Promise<{ data: unknown; status: number }>,
  schema: ResponseSchema<T>,
): Promise<T> {
  const response = await request;
  const stepUp = parseStepUp(response.status, response.data);
  if (stepUp !== undefined) throw new NotebookStepUpError(stepUp);
  const refused = refusedGate(response.status, response.data);
  if (refused !== undefined) throw refused;
  return callApi(Promise.resolve(response), schema);
}

export function checked<T>(
  schema: { safeParse(input: unknown): { success: boolean } },
  body: T,
): T {
  if (!schema.safeParse(body).success) {
    throw new InvalidNotebookRequestError("Invalid request body");
  }
  return body;
}

/** Prefix of every capability and notebook query; invalidated after each write. */
export const capabilitiesQueryKey = ["capabilities"] as const;

export const capabilitiesQueryOptions = queryOptions({
  queryKey: [...capabilitiesQueryKey, "list"] as const,
  queryFn: ({ signal }) => call(listCapabilities({ signal }), schemas.ListCapabilitiesResponse),
});

export function capabilityQueryOptions(capability: CapabilityName) {
  return queryOptions({
    queryKey: [...capabilitiesQueryKey, "page", capability] as const,
    queryFn: ({ signal }) =>
      call(getCapability(capability, { signal }), schemas.GetCapabilityResponse),
  });
}

export function connectionQueryOptions(capability: CapabilityName, sourceId: string) {
  return queryOptions({
    queryKey: [...capabilitiesQueryKey, "connection", capability, sourceId] as const,
    queryFn: ({ signal }) =>
      call(
        getSourceConnection(capability, sourceId, { signal }),
        schemas.GetSourceConnectionResponse,
      ),
  });
}

export function legacyQueryOptions(params: ResolveLegacyNotebookParams) {
  return queryOptions({
    queryKey: [...capabilitiesQueryKey, "legacy", params] as const,
    queryFn: ({ signal }) =>
      call(resolveLegacyNotebook(params, { signal }), schemas.ResolveLegacyNotebookResponse),
    staleTime: 60_000,
  });
}

export function notebookQueryOptions(capability: CapabilityName, stem: string) {
  return queryOptions({
    queryKey: [...capabilitiesQueryKey, "notebook", capability, stem] as const,
    queryFn: ({ signal }) =>
      call(getNotebook(capability, stem, { signal }), schemas.GetNotebookResponse),
  });
}

export function notebookVersionQueryOptions(
  capability: CapabilityName,
  stem: string,
  version: number,
) {
  return queryOptions({
    queryKey: [...capabilitiesQueryKey, "version", capability, stem, version] as const,
    queryFn: ({ signal }) =>
      call(
        getNotebookVersion(capability, stem, version, { signal }),
        schemas.GetNotebookVersionResponse,
      ),
  });
}

export function gateQueryOptions(capability: CapabilityName, stem: string, version: number) {
  return queryOptions({
    queryKey: [...capabilitiesQueryKey, "gate", capability, stem, version] as const,
    queryFn: ({ signal }) =>
      call(
        getNotebookPromotionGate(capability, stem, version, { signal }),
        schemas.GetNotebookPromotionGateResponse,
      ),
  });
}

/** The read shadow waiver of a Bronze version (AN-048): eligibility and history. */
export function shadowWaiversQueryOptions(
  capability: CapabilityName,
  stem: string,
  version: number,
) {
  return queryOptions({
    queryKey: [...capabilitiesQueryKey, "waivers", capability, stem, version] as const,
    queryFn: ({ signal }) =>
      call(
        listNotebookShadowWaivers(capability, stem, version, { signal }),
        schemas.ListNotebookShadowWaiversResponse,
      ),
  });
}

/** The content lint of a version (AN-071): findings with their fix, and its waivers. */
export function lintQueryOptions(capability: CapabilityName, stem: string, version: number) {
  return queryOptions({
    queryKey: [...capabilitiesQueryKey, "lint", capability, stem, version] as const,
    queryFn: ({ signal }) =>
      call(getNotebookLint(capability, stem, version, { signal }), schemas.GetNotebookLintResponse),
  });
}

export const KERNEL_REFRESH_MS = 15_000;

export function kernelQueryOptions(capability: CapabilityName, stem: string) {
  return queryOptions({
    queryKey: [...capabilitiesQueryKey, "kernel", capability, stem] as const,
    queryFn: ({ signal }) =>
      call(getNotebookKernel(capability, stem, { signal }), schemas.GetNotebookKernelResponse),
    refetchInterval: KERNEL_REFRESH_MS,
  });
}

export function evidenceQueryOptions(capability: CapabilityName, stem: string, version: number) {
  return queryOptions({
    queryKey: [...capabilitiesQueryKey, "evidence", capability, stem, version] as const,
    queryFn: ({ signal }) =>
      call(
        getNotebookEvidence(capability, stem, version, { signal }),
        schemas.GetNotebookEvidenceResponse,
      ),
  });
}

/**
 * Cancels, then invalidates. A read that started before the change (the page's first load
 * of the connector definitions) would answer with the old state, and invalidating a query
 * that has no data yet only joins that fetch: end such reads first, so the refetch reads
 * what the change wrote (FT-003: "Stop at once" right after the page opened kept the
 * stop's name and its Resume control away until a reload).
 */
function useInvalidate() {
  const queryClient = useQueryClient();
  const keys = [capabilitiesQueryKey, ["flows"], ["connectors"]] as const;
  return async () => {
    await Promise.all(keys.map((queryKey) => queryClient.cancelQueries({ queryKey })));
    await Promise.all(keys.map((queryKey) => queryClient.invalidateQueries({ queryKey })));
  };
}

/**
 * A part the caller may not sync (or that has no repository) is left out; the others
 * still sync. Anything else is the caller's error.
 */
function isPartNotSyncable(error: unknown): boolean {
  return error instanceof ApiError && (error.status === 403 || error.status === 404);
}

async function optional<T>(run: () => Promise<T>): Promise<T | undefined> {
  try {
    return await run();
  } catch (error) {
    if (isPartNotSyncable(error)) {
      return undefined;
    }
    throw error;
  }
}

/**
 * "Sync from repository": the notebooks of `capabilities/` and, until the cut-over
 * (NB-060), the flows and connector definitions they continue, so a commit to either
 * becomes a version wherever it lives (ADR 0021 section 9).
 */
export function useSyncAll() {
  const invalidate = useInvalidate();
  return useMutation({
    mutationFn: async (): Promise<SyncResults> => {
      const flows = await optional(() =>
        call(syncFlowVersions(), schemas.SyncFlowVersionsResponse),
      );
      const connectors = await optional(() =>
        call(syncConnectorDefinitions(), schemas.SyncConnectorDefinitionsResponse),
      );
      const notebooks = await optional(() => call(syncNotebooks(), schemas.SyncNotebooksResponse));
      if (flows === undefined && connectors === undefined && notebooks === undefined) {
        throw new ApiError("http", 403, "forbidden", "no_rule");
      }
      return { flows, connectors, notebooks };
    },
    onSuccess: invalidate,
  });
}

export interface NotebookTarget {
  capability: CapabilityName;
  stem: string;
}

export interface VersionTarget extends NotebookTarget {
  version: number;
}

export function useDeployNotebook() {
  const invalidate = useInvalidate();
  return useMutation({
    mutationFn: ({ capability, stem, version, body }: VersionTarget & { body: NotebookDeploy }) =>
      call(
        deployNotebookVersionToTest(
          capability,
          stem,
          version,
          checked(schemas.DeployNotebookVersionToTestBody, body),
        ),
        schemas.DeployNotebookVersionToTestResponse,
      ),
    onSuccess: invalidate,
  });
}

export function useApproveNotebookOwner() {
  const invalidate = useInvalidate();
  return useMutation({
    mutationFn: ({
      capability,
      stem,
      version,
      body,
    }: VersionTarget & { body: NotebookOwnerApprove }) =>
      call(
        approveNotebookVersionOwner(
          capability,
          stem,
          version,
          checked(schemas.ApproveNotebookVersionOwnerBody, body),
        ),
        schemas.ApproveNotebookVersionOwnerResponse,
      ),
    onSuccess: invalidate,
  });
}

export function useRequestShadowWaiver() {
  const invalidate = useInvalidate();
  return useMutation({
    mutationFn: ({
      capability,
      stem,
      version,
      body,
    }: VersionTarget & { body: ShadowWaiverRequest }) =>
      call(
        requestNotebookShadowWaiver(
          capability,
          stem,
          version,
          checked(schemas.RequestNotebookShadowWaiverBody, body),
        ),
        schemas.RequestNotebookShadowWaiverResponse,
      ),
    onSuccess: invalidate,
  });
}

export function useRequestLintWaiver() {
  const invalidate = useInvalidate();
  return useMutation({
    mutationFn: ({
      capability,
      stem,
      version,
      body,
    }: VersionTarget & { body: LintWaiverRequest }) =>
      call(
        requestNotebookLintWaiver(
          capability,
          stem,
          version,
          checked(schemas.RequestNotebookLintWaiverBody, body),
        ),
        schemas.RequestNotebookLintWaiverResponse,
      ),
    onSuccess: invalidate,
  });
}

export function useDecideLintWaiver() {
  const invalidate = useInvalidate();
  return useMutation({
    mutationFn: ({
      capability,
      stem,
      version,
      waiverId,
      body,
    }: VersionTarget & { waiverId: string; body: LintWaiverDecision }) =>
      call(
        decideNotebookLintWaiver(
          capability,
          stem,
          version,
          waiverId,
          checked(schemas.DecideNotebookLintWaiverBody, body),
        ),
        schemas.DecideNotebookLintWaiverResponse,
      ),
    onSuccess: invalidate,
  });
}

export function useDecideShadowWaiver() {
  const invalidate = useInvalidate();
  return useMutation({
    mutationFn: ({
      capability,
      stem,
      version,
      waiverId,
      body,
    }: VersionTarget & { waiverId: string; body: ShadowWaiverDecision }) =>
      call(
        decideNotebookShadowWaiver(
          capability,
          stem,
          version,
          waiverId,
          checked(schemas.DecideNotebookShadowWaiverBody, body),
        ),
        schemas.DecideNotebookShadowWaiverResponse,
      ),
    onSuccess: invalidate,
  });
}

export function usePromoteNotebook() {
  const invalidate = useInvalidate();
  return useMutation({
    mutationFn: ({ capability, stem, version, body }: VersionTarget & { body: NotebookPromote }) =>
      call(
        promoteNotebookVersionToProd(
          capability,
          stem,
          version,
          checked(schemas.PromoteNotebookVersionToProdBody, body),
        ),
        schemas.PromoteNotebookVersionToProdResponse,
      ),
    onSettled: invalidate,
  });
}

export function useMarkNotebookDegraded() {
  const invalidate = useInvalidate();
  return useMutation({
    mutationFn: ({
      capability,
      stem,
      version,
      body,
    }: VersionTarget & { body: NotebookMarkDegraded }) =>
      call(
        markNotebookVersionDegraded(
          capability,
          stem,
          version,
          checked(schemas.MarkNotebookVersionDegradedBody, body),
        ),
        schemas.MarkNotebookVersionDegradedResponse,
      ),
    onSuccess: invalidate,
  });
}

export function useRollbackNotebook() {
  const invalidate = useInvalidate();
  return useMutation({
    mutationFn: ({ capability, stem, body }: NotebookTarget & { body: NotebookRollback }) =>
      call(
        rollbackNotebook(capability, stem, checked(schemas.RollbackNotebookBody, body)),
        schemas.RollbackNotebookResponse,
      ),
    onSuccess: invalidate,
  });
}

export interface SourceTarget {
  capability: CapabilityName;
  sourceId: string;
}

export function useStopSource() {
  const invalidate = useInvalidate();
  return useMutation({
    mutationFn: ({ capability, sourceId, body }: SourceTarget & { body: SourceStop }) =>
      call(
        stopSource(capability, sourceId, checked(schemas.StopSourceBody, body)),
        schemas.StopSourceResponse,
      ),
    onSuccess: invalidate,
  });
}

export function useResumeSource() {
  const invalidate = useInvalidate();
  return useMutation({
    mutationFn: ({ capability, sourceId, body }: SourceTarget & { body: SourceResume }) =>
      call(
        resumeSource(capability, sourceId, checked(schemas.ResumeSourceBody, body)),
        schemas.ResumeSourceResponse,
      ),
    onSuccess: invalidate,
  });
}
