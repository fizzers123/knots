import type { schemas } from "@vibesoar/contracts-ts";

/**
 * Pure rules for access sessions: which are live, the connection steps, polling,
 * countdown and extension limits. Kept free of React so they are unit-tested directly.
 *
 * Derived from the generated zod schema, because callApi returns its parsed output
 * (defaults applied, for example `reviewRequired`). The generated client interface
 * differs under exactOptionalPropertyTypes and is not used here.
 */
export type AccessSession = ReturnType<typeof schemas.ListAccessSessionsResponseItem.parse>;
export type AccessSessionStatus = AccessSession["status"];

/** A place the user can connect to, passed in by the ticket, drawer or rail. */
export interface AccessTarget {
  /** Entity id, for example `device:fs-zh01`. */
  entityId: string;
  /** What the user sees, for example `FS-ZH01`. Defaults to the entity key. */
  label?: string;
  /** PAM role; the API picks the default role for the target when omitted. */
  role?: string;
}

/** `MAX_SESSION_MINUTES` in `vibesoar_contracts.access`. */
export const MAX_SESSION_MINUTES = 240;
export const EXTEND_CHOICES = [15, 30, 60, 120] as const;
const MINUTE_MS = 60_000;

const LIVE: ReadonlySet<AccessSessionStatus> = new Set([
  "waiting_for_approval",
  "activating",
  "active",
]);
const IN_PROGRESS: ReadonlySet<AccessSessionStatus> = new Set([
  "waiting_for_approval",
  "activating",
]);

export function isLive(session: AccessSession): boolean {
  return LIVE.has(session.status);
}

/** `device:fs-zh01` becomes `fs-zh01`, the fallback label for a target. */
export function entityKey(entityId: string): string {
  const index = entityId.indexOf(":");
  return index === -1 ? entityId : entityId.slice(index + 1);
}

export function targetLabel(target: AccessTarget): string {
  return target.label ?? entityKey(target.entityId);
}

/** A session that has not started yet sorts as the newest. */
const NOT_STARTED_YET_MS = Number.POSITIVE_INFINITY;

function startedMs(session: AccessSession): number {
  return session.startedAt === null || session.startedAt === undefined
    ? NOT_STARTED_YET_MS
    : Date.parse(session.startedAt);
}

/** Newest first; sessions that have not started yet come first. */
export function sortSessions(sessions: readonly AccessSession[]): AccessSession[] {
  return [...sessions].sort((a, b) => startedMs(b) - startedMs(a));
}

export function liveSessionFor(
  sessions: readonly AccessSession[],
  entityId: string,
): AccessSession | undefined {
  return sortSessions(sessions).find((s) => s.targetEntityId === entityId && isLive(s));
}

/** Replaces the session with the same id, or adds it. */
export function upsertSession(
  sessions: readonly AccessSession[] | undefined,
  session: AccessSession,
): AccessSession[] {
  const rest = (sessions ?? []).filter((s) => s.id !== session.id);
  return [session, ...rest];
}

export interface PollIntervals {
  /** While a session waits for approval or activates (live step progress). */
  progressMs: number;
  /** While a session is active, so ending by ticket resolution or PAM shows up. */
  activeMs: number;
}

export const DEFAULT_POLL_INTERVALS: PollIntervals = { progressMs: 2_000, activeMs: 10_000 };

/** Poll only while something can still change on its own; `false` stops polling. */
export function pollInterval(
  sessions: readonly AccessSession[] | undefined,
  intervals: PollIntervals,
): number | false {
  if (sessions === undefined) return false;
  if (sessions.some((s) => IN_PROGRESS.has(s.status))) return intervals.progressMs;
  if (sessions.some((s) => s.status === "active")) return intervals.activeMs;
  return false;
}

export type StepKey = "justification" | "stepUp" | "approval" | "activation" | "connected";
export type StepState = "done" | "current" | "blocked" | "failed" | "pending";
export interface Step {
  key: StepKey;
  state: StepState;
}

/**
 * Before a session exists the phase decides the step-up state: `checking` while the
 * API is asked, `stepUp` when it answered `step_up_required`. Role activation is never
 * shown as started before step-up passed.
 */
export type ConnectPhase = "idle" | "checking" | "stepUp";

export function connectSteps(phase: ConnectPhase, session: AccessSession | undefined): Step[] {
  const step = (key: StepKey, state: StepState): Step => ({ key, state });
  if (session === undefined) {
    const stepUp: StepState =
      phase === "checking" ? "current" : phase === "stepUp" ? "blocked" : "pending";
    return [
      step("justification", "done"),
      step("stepUp", stepUp),
      step("approval", "pending"),
      step("activation", "pending"),
      step("connected", "pending"),
    ];
  }
  const started = session.startedAt !== null && session.startedAt !== undefined;
  const byStatus: Record<AccessSessionStatus, [StepState, StepState, StepState]> = {
    waiting_for_approval: ["current", "pending", "pending"],
    activating: ["done", "current", "pending"],
    active: ["done", "done", "done"],
    rejected: ["failed", "pending", "pending"],
    ended: started ? ["done", "done", "done"] : ["done", "failed", "pending"],
  };
  const [approval, activation, connected] = byStatus[session.status];
  return [
    step("justification", "done"),
    step("stepUp", "done"),
    step("approval", approval),
    step("activation", activation),
    step("connected", connected),
  ];
}

/** `h:mm:ss` from one hour on, `mm:ss` below; never negative. */
export function formatRemaining(ms: number): string {
  const total = Math.max(0, Math.ceil(ms / 1000));
  const hours = Math.floor(total / 3600);
  const minutes = Math.floor((total % 3600) / 60);
  const seconds = total % 60;
  const pad = (n: number) => String(n).padStart(2, "0");
  return hours > 0 ? `${hours}:${pad(minutes)}:${pad(seconds)}` : `${pad(minutes)}:${pad(seconds)}`;
}

export function remainingMs(session: AccessSession, now: number): number | undefined {
  if (session.expiresAt === null || session.expiresAt === undefined) return undefined;
  return Date.parse(session.expiresAt) - now;
}

/** Extension choices that keep the session within 4 hours of its start. */
export function extendChoices(session: AccessSession): number[] {
  if (session.status !== "active") return [];
  const { startedAt, expiresAt } = session;
  if (startedAt === null || startedAt === undefined) return [...EXTEND_CHOICES];
  if (expiresAt === null || expiresAt === undefined) return [...EXTEND_CHOICES];
  const left =
    (Date.parse(startedAt) + MAX_SESSION_MINUTES * MINUTE_MS - Date.parse(expiresAt)) / MINUTE_MS;
  return EXTEND_CHOICES.filter((minutes) => minutes <= left);
}
