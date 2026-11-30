import { queryOptions, useMutation, useQueryClient } from "@tanstack/react-query";
import {
  activateRole,
  deactivateRole,
  listRoleActivations,
  schemas,
  type RoleActivationCreate,
} from "@vibesoar/contracts-ts";

import { applySession, type Session } from "../home/queries";
import { callApi } from "../shell/api";
import { STEP_UP_PATH } from "../shell/auth";
import { isRole, type RoleName } from "./model";

export type RoleActivation = ReturnType<
  typeof schemas.ListRoleActivationsResponse.parse
>["items"][number];

/** `STEP_UP_PATH` of `vibesoar_api.auth`, when the API names no usable URL. */
export const DEFAULT_STEP_UP_PATH = STEP_UP_PATH;
const SAFE_STEP_UP = /^\/api\/v1\/auth\/[a-z][a-z0-9-]*$/;
const REASON_RE = /^[a-z][a-z0-9_]{1,63}$/;

/**
 * Role activation API calls (LV-040 contract, `session` tag). Every answer is validated
 * with the generated zod schema; a refusal becomes a RoleChangeError that keeps only
 * vetted details (the reason slug, role names from the contract's enum, a same-origin
 * step-up path, a number), never response text.
 */
export class RoleChangeError extends Error {
  override name = "RoleChangeError";

  /**
   * Never the response body in the message: it is the API's, and the justification may
   * echo in it.
   */
  constructor(
    readonly status: number,
    readonly code: string | undefined,
    readonly reason: string | undefined,
    readonly stepUpUrl: string | undefined,
    readonly conflictsWith: readonly RoleName[],
    readonly maxDurationMinutes: number | undefined,
  ) {
    super(`Role change refused with ${status}`);
  }

  get isStepUp(): boolean {
    return (
      this.status === 401 && (this.code === "step_up_required" || this.code === "mfa_required")
    );
  }
}

function record(value: unknown): Record<string, unknown> | undefined {
  return typeof value === "object" && value !== null && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : undefined;
}

/** The refusal of `activateRole` or `deactivateRole`, from its status and body. */
export function roleChangeError(status: number, body: unknown): RoleChangeError {
  const top = record(body);
  const details = record(top?.["details"]);
  const code = typeof top?.["code"] === "string" ? top["code"] : undefined;
  const rawReason = details?.["reason"];
  const reason = typeof rawReason === "string" && REASON_RE.test(rawReason) ? rawReason : undefined;
  const isStepUp = status === 401 && (code === "step_up_required" || code === "mfa_required");
  const rawUrl = details?.["stepUpUrl"];
  const stepUpUrl = isStepUp
    ? typeof rawUrl === "string" && SAFE_STEP_UP.test(rawUrl)
      ? rawUrl
      : DEFAULT_STEP_UP_PATH
    : undefined;
  const rawConflicts = details?.["conflictsWith"];
  const conflictsWith = Array.isArray(rawConflicts)
    ? rawConflicts.filter((role): role is RoleName => typeof role === "string" && isRole(role))
    : [];
  const rawMax = details?.["maxDurationMinutes"];
  const maxDurationMinutes =
    typeof rawMax === "number" && Number.isInteger(rawMax) && rawMax > 0 ? rawMax : undefined;
  return new RoleChangeError(status, code, reason, stepUpUrl, conflictsWith, maxDurationMinutes);
}

async function sessionOrThrow(
  request: Promise<{ data: unknown; status: number }>,
): Promise<Session> {
  const response = await request;
  if (response.status < 200 || response.status >= 300) {
    throw roleChangeError(response.status, response.data);
  }
  return callApi(Promise.resolve(response), schemas.GetMeResponse);
}

export function activate(body: RoleActivationCreate): Promise<Session> {
  return sessionOrThrow(activateRole(body));
}

export function deactivate(role: RoleName): Promise<Session> {
  return sessionOrThrow(deactivateRole(role));
}

/** Where the "Confirm your sign-in" link goes; the API brings the person back to `returnTo`. */
export function stepUpHref(stepUpUrl: string, returnTo: string): string {
  const path = returnTo.startsWith("/") && !returnTo.startsWith("//") ? returnTo : "/";
  return `${stepUpUrl}?returnTo=${encodeURIComponent(path)}`;
}

export const ACTIVATIONS_LIMIT = 50;

export const roleActivationKeys = {
  all: ["role-activations"] as const,
  list: (activeOnly: boolean) => ["role-activations", { activeOnly }] as const,
};

export function roleActivationsQueryOptions(activeOnly = false) {
  return queryOptions({
    queryKey: roleActivationKeys.list(activeOnly),
    queryFn: ({ signal }) =>
      callApi(
        listRoleActivations(
          { limit: ACTIVATIONS_LIMIT, ...(activeOnly ? { activeOnly } : {}) },
          {
            signal,
          },
        ),
        schemas.ListRoleActivationsResponse,
      ),
  });
}

/** Activate, then put the new session in the cache and refresh every view (no reload). */
export function useActivateRole() {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: activate,
    onSuccess: (session) => applySession(queryClient, session),
  });
}

export function useDeactivateRole() {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: deactivate,
    onSuccess: (session) => applySession(queryClient, session),
  });
}

/** The catalog key that explains a refusal; the dialog adds the details it names. */
export function roleErrorKey(error: unknown): string {
  if (!(error instanceof RoleChangeError)) return "roles.error.generic";
  if (error.isStepUp) return "roles.error.stepUp";
  switch (error.reason) {
    case "not_eligible":
      return "roles.error.notEligible";
    case "role_conflict":
      return "roles.error.conflict";
    case "already_active":
      return "roles.error.alreadyActive";
    case "always_active":
      return "roles.error.alwaysActive";
    case "not_active":
      return "roles.error.notActive";
    case "duration_too_long":
      return "roles.error.durationTooLong";
    case "duration_too_short":
      return "roles.error.durationTooShort";
    case "possible_client_data":
      return "roles.error.clientData";
    case "too_long":
      return "roles.error.tooLong";
    case "empty":
      return "roles.error.empty";
    case "ticket_unknown":
      return "roles.error.ticketUnknown";
    default:
      break;
  }
  if (error.status === 429) return "roles.error.rateLimited";
  if (error.status === 401) return "roles.error.signedOut";
  if (error.status === 403) return "roles.error.forbidden";
  return "roles.error.generic";
}
