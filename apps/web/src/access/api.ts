import { queryOptions } from "@tanstack/react-query";
import {
  createAccessSession,
  endAccessSession,
  extendAccessSession,
  listAccessSessions,
  schemas,
} from "@vibesoar/contracts-ts";

import { callApi, type ResponseSchema } from "../shell/api";
import { STEP_UP_PATH } from "../shell/auth";
import { pollInterval, type AccessSession, type PollIntervals } from "./sessions";

/** `STEP_UP_PATH` of `vibesoar_api.auth`, used when the API names no usable URL. */
export const DEFAULT_STEP_UP_PATH = STEP_UP_PATH;

/** Only same-origin auth endpoints; anything else could send the user elsewhere. */
const SAFE_STEP_UP = /^\/api\/v1\/auth\/[a-z][a-z0-9-]*$/;

/**
 * API access for privileged sessions. Every body is validated with the generated zod
 * schema (via callApi); `401 step_up_required` becomes a StepUpRequiredError that carries
 * only a vetted same-origin step-up path, never response text.
 */
export class StepUpRequiredError extends Error {
  override name = "StepUpRequiredError";

  constructor(readonly stepUpUrl: string) {
    super("Step-up authentication required");
  }
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

/** The step-up path from a `401 step_up_required` body, or undefined for other errors. */
export function parseStepUp(status: number, body: unknown): string | undefined {
  if (status !== 401 || !isRecord(body) || body.code !== "step_up_required") return undefined;
  const url = isRecord(body.details) ? body.details.stepUpUrl : undefined;
  return typeof url === "string" && SAFE_STEP_UP.test(url) ? url : DEFAULT_STEP_UP_PATH;
}

/** Where the "Verify with MFA" link goes; the API sends the user back to `returnTo`. */
export function stepUpHref(stepUpUrl: string, returnTo: string): string {
  const path = returnTo.startsWith("/") && !returnTo.startsWith("//") ? returnTo : "/";
  return `${stepUpUrl}?returnTo=${encodeURIComponent(path)}`;
}

async function callWithStepUp(
  request: Promise<{ data: unknown; status: number }>,
  schema: ResponseSchema<AccessSession>,
): Promise<AccessSession> {
  const response = await request;
  const stepUp = parseStepUp(response.status, response.data);
  if (stepUp !== undefined) throw new StepUpRequiredError(stepUp);
  return callApi(Promise.resolve(response), schema);
}

export function accessSessionsQueryKey(ticketId: string) {
  return ["access-sessions", ticketId] as const;
}

export function accessSessionsQueryOptions(ticketId: string, intervals: PollIntervals) {
  return queryOptions({
    queryKey: accessSessionsQueryKey(ticketId),
    queryFn: ({ signal }) =>
      callApi(listAccessSessions(ticketId, { signal }), schemas.ListAccessSessionsResponse),
    refetchInterval: (query) => pollInterval(query.state.data, intervals),
  });
}

export interface ConnectRequest {
  ticketId: string;
  targetEntityId: string;
  role?: string;
  minutes?: number;
}

export function connect(request: ConnectRequest): Promise<AccessSession> {
  return callWithStepUp(
    createAccessSession(request.ticketId, {
      targetEntityId: request.targetEntityId,
      ...(request.role === undefined ? {} : { role: request.role }),
      ...(request.minutes === undefined ? {} : { minutes: request.minutes }),
    }),
    schemas.CreateAccessSessionResponse,
  );
}

export function extend(sessionId: string, minutes: number): Promise<AccessSession> {
  return callWithStepUp(
    extendAccessSession(sessionId, { minutes }),
    schemas.ExtendAccessSessionResponse,
  );
}

export function end(sessionId: string): Promise<AccessSession> {
  return callWithStepUp(endAccessSession(sessionId), schemas.EndAccessSessionResponse);
}
