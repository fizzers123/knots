import { JUSTIFICATION_MAX, isRole, oneLine, TICKET_ID_RE, type RoleName } from "./model";

/**
 * The activation waiting for a step-up (LV-041). The step-up leaves the page for the
 * identity provider and comes back to it; what the person entered is kept in this tab's
 * sessionStorage for at most ten minutes, read once and removed, so the dialog can retry
 * with it. It holds the role, the time box, the one-line justification (client data is
 * refused by the API) and an optional work item number; nothing else, never a token.
 */
export const PENDING_KEY = "knots.roles.pendingActivation";
export const PENDING_MAX_AGE_MS = 10 * 60_000;

export interface PendingActivation {
  role: RoleName;
  durationMinutes: number;
  justification: string;
  ticketId?: string;
  savedAt: number;
}

function storage(): Storage | undefined {
  try {
    return typeof window === "undefined" ? undefined : window.sessionStorage;
  } catch {
    return undefined;
  }
}

/**
 * Writes to this tab's sessionStorage and says whether it could. Without storage (private
 * mode) nothing is kept, and the person enters it again after the step-up.
 */
function writeStorage(write: (store: Storage) => void): boolean {
  try {
    const store = storage();
    if (store === undefined) return false;
    write(store);
    return true;
  } catch {
    return false;
  }
}

export function savePending(pending: PendingActivation): void {
  writeStorage((store) => store.setItem(PENDING_KEY, JSON.stringify(pending)));
}

export function clearPending(): void {
  writeStorage((store) => store.removeItem(PENDING_KEY));
}

/** Checks a stored value field by field; anything unexpected counts as nothing. */
export function parsePending(raw: string | null, now: number): PendingActivation | undefined {
  if (raw === null) return undefined;
  let value: unknown;
  try {
    value = JSON.parse(raw);
  } catch {
    return undefined;
  }
  if (typeof value !== "object" || value === null) return undefined;
  const v = value as Record<string, unknown>;
  const { role, durationMinutes, justification, ticketId, savedAt } = v;
  if (typeof role !== "string" || !isRole(role)) return undefined;
  if (typeof durationMinutes !== "number" || !Number.isInteger(durationMinutes)) return undefined;
  if (durationMinutes < 15 || durationMinutes > 480) return undefined;
  if (typeof justification !== "string") return undefined;
  const line = oneLine(justification);
  if (line.length === 0 || line.length > JUSTIFICATION_MAX) return undefined;
  if (ticketId !== undefined && (typeof ticketId !== "string" || !TICKET_ID_RE.test(ticketId))) {
    return undefined;
  }
  if (typeof savedAt !== "number" || now - savedAt > PENDING_MAX_AGE_MS || savedAt > now + 60_000) {
    return undefined;
  }
  return {
    role,
    durationMinutes,
    justification: line,
    ...(ticketId === undefined ? {} : { ticketId }),
    savedAt,
  };
}

/** The pending activation, removed from storage on read (one retry per step-up). */
export function takePending(now: number = Date.now()): PendingActivation | undefined {
  let raw: string | null;
  try {
    raw = storage()?.getItem(PENDING_KEY) ?? null;
  } catch {
    return undefined;
  }
  clearPending();
  return parsePending(raw, now);
}

let taken = false;
let onLoad: PendingActivation | undefined;

/**
 * The pending activation found when the page loaded (after the step-up's redirect back),
 * read from storage the first time only, so a remount or React's double render in
 * development sees the same value. `forgetPendingOnLoad` drops it once it is used.
 */
export function pendingOnLoad(): PendingActivation | undefined {
  if (!taken) {
    taken = true;
    onLoad = takePending();
  }
  return onLoad;
}

export function forgetPendingOnLoad(): void {
  onLoad = undefined;
}

/** For tests: read storage again on the next `pendingOnLoad`. */
export function resetPendingOnLoad(): void {
  taken = false;
  onLoad = undefined;
}
