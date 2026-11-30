import { queryOptions, useMutation, useQueryClient } from "@tanstack/react-query";
import {
  approveConfigVersionOwner,
  computeConfigImpact,
  deployConfigVersionToTest,
  getConfigAsOf,
  getConfigEvidence,
  getConfigImpact,
  getConfigPromotionGate,
  getConfigVersion,
  getConfigVersionDiff,
  getExportConfigEvidenceUrl,
  listConfigAccessTestRuns,
  listConfigDomains,
  listConfigShadowEvaluations,
  listConfigVersions,
  markConfigVersionDegraded,
  promoteConfigVersionToProd,
  rollbackConfig,
  schemas,
  simulateAccess,
  startConfigAccessTestRun,
  syncConfigVersions,
  type AccessSimulationRequest,
  type ConfigDeploy,
  type ConfigDomainId,
  type ConfigEvidenceExportFormat,
  type ConfigMarkDegraded,
  type ConfigOwnerApprove,
  type ConfigPromote,
  type ConfigRollback,
  type GetConfigAsOfParams,
} from "@vibesoar/contracts-ts";

import { parseStepUp } from "../access/api";
import { ApiError, callApi, type ResponseSchema } from "../shell/api";

type Parsed<S extends { parse: (input: unknown) => unknown }> = ReturnType<S["parse"]>;

export type ConfigDomain = Parsed<typeof schemas.ListConfigDomainsResponse>[number];
export type ConfigLoad = NonNullable<ConfigDomain["loads"]>[number];
export type ConfigVersionPage = Parsed<typeof schemas.ListConfigVersionsResponse>;
export type ConfigVersion = ConfigVersionPage["items"][number];
export type ConfigVersionDetail = Parsed<typeof schemas.GetConfigVersionResponse>;
export type ConfigCheck = NonNullable<ConfigVersionDetail["checks"]>[number];
export type ConfigDiff = Parsed<typeof schemas.GetConfigVersionDiffResponse>;
export type DiffLine = NonNullable<ConfigDiff["lines"]>[number];
export type AccessTestRun = Parsed<typeof schemas.ListConfigAccessTestRunsResponse>[number];
export type ShadowEvaluation = Parsed<typeof schemas.ListConfigShadowEvaluationsResponse>[number];
export type AccessImpact = Parsed<typeof schemas.GetConfigImpactResponse>;
export type PersonImpact = NonNullable<AccessImpact["people"]>[number];
export type PermissionRef = NonNullable<PersonImpact["gained"]>[number];
export type AccessSimulation = Parsed<typeof schemas.SimulateAccessResponse>;
export type SimulatedType = NonNullable<AccessSimulation["types"]>[number];
export type SimulatedAccess = SimulatedType["prod"];
export type PromotionGate = Parsed<typeof schemas.GetConfigPromotionGateResponse>;
export type GateCheck = PromotionGate["checks"][number];
export type ConfigEvidence = Parsed<typeof schemas.GetConfigEvidenceResponse>;
export type ConfigAsOf = Parsed<typeof schemas.GetConfigAsOfResponse>;
export type ConfigActivation = NonNullable<ConfigAsOf["activation"]>;
export type OwnerApproval = Parsed<typeof schemas.ApproveConfigVersionOwnerResponse>;

/** `401 step_up_required`: the step needs a fresh MFA; carries a vetted same-origin path. */
export class ConfigStepUpError extends ApiError {
  override name = "ConfigStepUpError";

  constructor(readonly stepUpUrl: string) {
    super("http", 401, "step_up_required");
  }
}

/** A request body that fails its contract schema (or the justification rule) is never sent. */
export class InvalidRequestError extends Error {
  override name = "InvalidRequestError";
}

/**
 * `409 conflict` of `promoteConfigVersionToProd` refused by the gate: carries the gate
 * from `details.gate` as the server evaluated it, validated with the gate's zod schema.
 */
export class PromotionRefusedError extends ApiError {
  override name = "PromotionRefusedError";

  constructor(
    readonly gate: PromotionGate,
    reason: string | undefined,
  ) {
    super("http", 409, "conflict", reason);
  }
}

const REASON_RE = /^[a-z][a-z0-9_]{1,63}$/;

function refusedGate(status: number, data: unknown): PromotionRefusedError | undefined {
  if (status !== 409 || typeof data !== "object" || data === null || !("details" in data)) {
    return undefined;
  }
  const details: unknown = (data as { details: unknown }).details;
  if (typeof details !== "object" || details === null || !("gate" in details)) return undefined;
  const gate = schemas.GetConfigPromotionGateResponse.safeParse(
    (details as { gate: unknown }).gate,
  );
  if (!gate.success) return undefined;
  const reason: unknown = "reason" in details ? (details as { reason: unknown }).reason : undefined;
  return new PromotionRefusedError(
    gate.data,
    typeof reason === "string" && REASON_RE.test(reason) ? reason : undefined,
  );
}

export async function call<T>(
  request: Promise<{ data: unknown; status: number }>,
  schema: ResponseSchema<T>,
): Promise<T> {
  const response = await request;
  const stepUp = parseStepUp(response.status, response.data);
  if (stepUp !== undefined) throw new ConfigStepUpError(stepUp);
  const refused = refusedGate(response.status, response.data);
  if (refused !== undefined) throw refused;
  return callApi(Promise.resolve(response), schema);
}

/**
 * Access configuration API (CF-020, CF-022, CF-024 operations). Every response is
 * validated with the generated zod schema, every request body before it is sent. Error
 * bodies are reduced to their contract code and `details.reason`; response text never
 * reaches the UI.
 */
export function checked<T>(
  schema: { safeParse(input: unknown): { success: boolean } },
  body: T,
): T {
  if (!schema.safeParse(body).success) throw new InvalidRequestError("Invalid request body");
  return body;
}

/** Prefix of every configuration query; invalidated after each write. */
export const configQueryKey = ["config"] as const;

export const domainsQueryOptions = queryOptions({
  queryKey: [...configQueryKey, "domains"] as const,
  queryFn: ({ signal }) => call(listConfigDomains({ signal }), schemas.ListConfigDomainsResponse),
});

/** One page of 200 holds every version of a domain in the demo. */
export const VERSIONS_LIMIT = 200;

export function versionsQueryOptions(domain: ConfigDomainId) {
  return queryOptions({
    queryKey: [...configQueryKey, "versions", domain] as const,
    queryFn: ({ signal }) =>
      call(
        listConfigVersions(domain, { limit: VERSIONS_LIMIT }, { signal }),
        schemas.ListConfigVersionsResponse,
      ),
  });
}

export function versionQueryOptions(domain: ConfigDomainId, version: number) {
  return queryOptions({
    queryKey: [...configQueryKey, "version", domain, version] as const,
    queryFn: ({ signal }) =>
      call(getConfigVersion(domain, version, { signal }), schemas.GetConfigVersionResponse),
  });
}

export function diffQueryOptions(domain: ConfigDomainId, version: number, against: string) {
  return queryOptions({
    queryKey: [...configQueryKey, "diff", domain, version, against] as const,
    queryFn: ({ signal }) =>
      call(
        getConfigVersionDiff(domain, version, { against }, { signal }),
        schemas.GetConfigVersionDiffResponse,
      ),
  });
}

export function testRunsQueryOptions(domain: ConfigDomainId, version: number) {
  return queryOptions({
    queryKey: [...configQueryKey, "test-runs", domain, version] as const,
    queryFn: ({ signal }) =>
      call(
        listConfigAccessTestRuns(domain, version, { signal }),
        schemas.ListConfigAccessTestRunsResponse,
      ),
  });
}

export function shadowQueryOptions(domain: ConfigDomainId, version: number) {
  return queryOptions({
    queryKey: [...configQueryKey, "shadow", domain, version] as const,
    queryFn: ({ signal }) =>
      call(
        listConfigShadowEvaluations(domain, version, { signal }),
        schemas.ListConfigShadowEvaluationsResponse,
      ),
  });
}

export function impactQueryOptions(domain: ConfigDomainId, version: number) {
  return queryOptions({
    queryKey: [...configQueryKey, "impact", domain, version] as const,
    queryFn: ({ signal }) =>
      call(getConfigImpact(domain, version, { signal }), schemas.GetConfigImpactResponse),
  });
}

export function gateQueryOptions(domain: ConfigDomainId, version: number) {
  return queryOptions({
    queryKey: [...configQueryKey, "gate", domain, version] as const,
    queryFn: ({ signal }) =>
      call(
        getConfigPromotionGate(domain, version, { signal }),
        schemas.GetConfigPromotionGateResponse,
      ),
  });
}

export function evidenceQueryOptions(domain: ConfigDomainId, version: number) {
  return queryOptions({
    queryKey: [...configQueryKey, "evidence", domain, version] as const,
    queryFn: ({ signal }) =>
      call(getConfigEvidence(domain, version, { signal }), schemas.GetConfigEvidenceResponse),
  });
}

/** The evidence bundle as a file (JSON, markdown, or the sanitized printable page). */
export function evidenceExportUrl(
  domain: ConfigDomainId,
  version: number,
  format: ConfigEvidenceExportFormat,
): string {
  return getExportConfigEvidenceUrl(domain, version, { format });
}

/** The past does not change; every read is audited, so it is not read again. */
const THE_PAST_NEVER_GOES_STALE = Infinity;

export function asOfQueryOptions(domain: ConfigDomainId, params: GetConfigAsOfParams) {
  return queryOptions({
    queryKey: [...configQueryKey, "as-of", domain, params] as const,
    queryFn: ({ signal }) =>
      call(getConfigAsOf(domain, params, { signal }), schemas.GetConfigAsOfResponse),
    staleTime: THE_PAST_NEVER_GOES_STALE,
  });
}

/**
 * The activation in force now, for the break-glass banner (ADR 0017 section 5). A read of
 * the point in time is audited, so it is read once per page visit and kept 5 minutes.
 */
export function currentActivationQueryOptions(domain: ConfigDomainId) {
  return queryOptions({
    queryKey: [...configQueryKey, "in-force", domain] as const,
    queryFn: ({ signal }) =>
      call(
        getConfigAsOf(domain, { at: new Date().toISOString() }, { signal }),
        schemas.GetConfigAsOfResponse,
      ),
    staleTime: 5 * 60_000,
  });
}

function useInvalidateConfig() {
  const queryClient = useQueryClient();
  return () => queryClient.invalidateQueries({ queryKey: configQueryKey });
}

/**
 * After a refused approval or promotion, read the impact report again: if it changed
 * (`impact_not_reviewed`), the dialog shows the new hash and asks for a new review.
 */
function useRefreshImpact() {
  const queryClient = useQueryClient();
  return () => queryClient.invalidateQueries({ queryKey: [...configQueryKey, "impact"] });
}

export function useSyncVersions() {
  const invalidate = useInvalidateConfig();
  return useMutation({
    mutationFn: (domain: ConfigDomainId) =>
      call(syncConfigVersions(domain), schemas.SyncConfigVersionsResponse),
    onSuccess: invalidate,
  });
}

export interface VersionTarget {
  domain: ConfigDomainId;
  version: number;
}

export function useStartTestRun() {
  const invalidate = useInvalidateConfig();
  return useMutation({
    mutationFn: ({ domain, version, compiledSha256 }: VersionTarget & { compiledSha256: string }) =>
      call(
        startConfigAccessTestRun(
          domain,
          version,
          checked(schemas.StartConfigAccessTestRunBody, { compiledSha256 }),
        ),
        schemas.StartConfigAccessTestRunResponse,
      ),
    onSuccess: invalidate,
  });
}

export function useDeployToTest() {
  const invalidate = useInvalidateConfig();
  return useMutation({
    mutationFn: ({ domain, version, body }: VersionTarget & { body: ConfigDeploy }) =>
      call(
        deployConfigVersionToTest(
          domain,
          version,
          checked(schemas.DeployConfigVersionToTestBody, body),
        ),
        schemas.DeployConfigVersionToTestResponse,
      ),
    onSuccess: invalidate,
  });
}

export function useComputeImpact() {
  const invalidate = useInvalidateConfig();
  return useMutation({
    mutationFn: ({ domain, version }: VersionTarget) =>
      call(computeConfigImpact(domain, version), schemas.ComputeConfigImpactResponse),
    onSuccess: invalidate,
  });
}

export function useApproveOwner() {
  const invalidate = useInvalidateConfig();
  const refreshImpact = useRefreshImpact();
  return useMutation({
    mutationFn: ({ domain, version, body }: VersionTarget & { body: ConfigOwnerApprove }) =>
      call(
        approveConfigVersionOwner(
          domain,
          version,
          checked(schemas.ApproveConfigVersionOwnerBody, body),
        ),
        schemas.ApproveConfigVersionOwnerResponse,
      ),
    onSuccess: invalidate,
    onError: refreshImpact,
  });
}

export function usePromoteToProd() {
  const invalidate = useInvalidateConfig();
  const refreshImpact = useRefreshImpact();
  return useMutation({
    mutationFn: ({ domain, version, body }: VersionTarget & { body: ConfigPromote }) =>
      call(
        promoteConfigVersionToProd(
          domain,
          version,
          checked(schemas.PromoteConfigVersionToProdBody, body),
        ),
        schemas.PromoteConfigVersionToProdResponse,
      ),
    onSuccess: invalidate,
    onError: refreshImpact,
  });
}

export function useMarkDegraded() {
  const invalidate = useInvalidateConfig();
  return useMutation({
    mutationFn: ({ domain, version, body }: VersionTarget & { body: ConfigMarkDegraded }) =>
      call(
        markConfigVersionDegraded(
          domain,
          version,
          checked(schemas.MarkConfigVersionDegradedBody, body),
        ),
        schemas.MarkConfigVersionDegradedResponse,
      ),
    onSuccess: invalidate,
  });
}

export function useRollback() {
  const invalidate = useInvalidateConfig();
  return useMutation({
    mutationFn: ({ domain, body }: { domain: ConfigDomainId; body: ConfigRollback }) =>
      call(
        rollbackConfig(domain, checked(schemas.RollbackConfigBody, body)),
        schemas.RollbackConfigResponse,
      ),
    onSuccess: invalidate,
  });
}

/** Simulations are audited reads of a person's profile: run on request, never cached. */
export function useSimulateAccess() {
  return useMutation({
    mutationFn: (body: AccessSimulationRequest) =>
      call(
        simulateAccess(checked(schemas.SimulateAccessBody, body)),
        schemas.SimulateAccessResponse,
      ),
  });
}

/** Refusal reasons the catalog explains (`config.refusal.<reason>`). */
export const KNOWN_REASONS: ReadonlySet<string> = new Set([
  "not_validated",
  "not_in_test",
  "hash_mismatch",
  "guardrails_missing",
  "guardrails_failed",
  "access_suite_missing",
  "access_suite_failed",
  "access_case_removed",
  "shadow_insufficient",
  "shadow_not_reviewed",
  "not_an_emergency",
  "impact_missing",
  "impact_stale",
  "impact_not_reviewed",
  "owner_approval_missing",
  "owner_is_author",
  "owner_is_gainer",
  "own_commit",
  "own_contribution",
  "own_deployment",
  "promoter_not_admin",
  "promoter_is_gainer",
  "justification_missing",
  "no_rule",
  "already_approved",
  "already_degraded",
  "not_compiled",
  "not_in_prod",
  "no_prod_version",
  "same_version",
  "stale_commit",
  "sync_running",
  "not_degraded",
  "no_previous_version",
  "not_previous_version",
  "version_mismatch",
  "restore_blocked",
  "pinned_case_failed",
]);

/**
 * Catalog key explaining a failed request. Only the contract's code and the
 * machine-readable `details.reason` are used, never the server's message.
 */
export function configErrorKey(error: unknown): string {
  if (error instanceof InvalidRequestError) return "config.error.invalid";
  if (!(error instanceof ApiError)) return "config.error.failed";
  const reason = error.reason;
  if (reason !== undefined && KNOWN_REASONS.has(reason)) return `config.refusal.${reason}`;
  if (error.code === "step_up_required" || error.code === "mfa_required") {
    return "config.error.stepUp";
  }
  if (error.kind === "invalid_response") return "config.error.invalidResponse";
  if (error.status === 403) return "config.error.forbidden";
  if (error.status === 404) return "config.error.notFound";
  if (error.status === 409) return "config.error.conflict";
  if (error.status === 422) return "config.error.invalid";
  if (error.status === 429) return "config.error.rateLimited";
  if (error.status === 503) return "config.error.unavailable";
  return "config.error.failed";
}
