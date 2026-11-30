import type { Translate } from "../i18n";
import { ApiError } from "../shell/api";
import type { LegalHold } from "./api";

/**
 * Pure helpers of the legal hold pages (AN-025, ADR 0029 IR7): who is offered which button
 * (a mirror of `config/rbac/next` and AN-024's four-eyes checks; the API decides),
 * and the refusal codes the catalog explains. No API text is interpreted here.
 */
export interface SessionUserLike {
  id: string;
  roles: readonly string[];
}

/** `legal_hold.read`: Legal and internal audit read every hold. */
export function readsHolds(user: SessionUserLike | undefined): boolean {
  return (
    user !== undefined && (user.roles.includes("legal_counsel") || user.roles.includes("auditor"))
  );
}

/** `legal_hold.order`, `.task`, `.release_request`: Legal only (the auditor reads). */
export function worksHolds(user: SessionUserLike | undefined): boolean {
  return user !== undefined && user.roles.includes("legal_counsel");
}

export function mayRequestRelease(user: SessionUserLike | undefined, hold: LegalHold): boolean {
  return worksHolds(user) && hold.status === "active";
}

/**
 * The release step (demo content: a second `legal_counsel` of `legal`): never the person who
 * asked for the release, never the one who ordered the hold (NFR-05).
 */
export function mayDecideRelease(user: SessionUserLike | undefined, hold: LegalHold): boolean {
  const release = hold.release;
  if (!worksHolds(user) || user === undefined || hold.status !== "release_requested") return false;
  if (release == null || release.decision != null) return false;
  return user.id !== release.requestedBy && user.id !== hold.orderedBy;
}

export const KNOWN_REFUSALS = [
  "hold_released",
  "release_pending",
  "no_open_release",
  "task_confirmed",
  "hold_too_large",
  "release_requester",
  "hold_orderer",
  "self_approval",
  "not_eligible_approver",
  "insider_config_unavailable",
  "insider_steps_missing",
  "no_rule",
  "out_of_scope",
] as const;

const KNOWN = new Set<string>(KNOWN_REFUSALS);

export function holdRefusal(error: unknown, t: Translate): string {
  if (!(error instanceof ApiError)) return t("legal-holds.error.other");
  if (error.reason !== undefined && KNOWN.has(error.reason)) {
    return t(`legal-holds.error.${error.reason}`);
  }
  if (error.status === 404) return t("legal-holds.error.not_found");
  if (error.status === 403) return t("legal-holds.error.forbidden");
  if (error.status === 422) return t("legal-holds.error.invalid");
  if (error.status === 503) return t("legal-holds.error.unavailable");
  return t("legal-holds.error.other");
}
