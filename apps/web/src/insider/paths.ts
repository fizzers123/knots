/**
 * Paths of the insider case pages (AN-025, ADR 0029). No API imports here, so the ticket
 * page and the lists can link to a case without loading this feature.
 */
export const insiderRoutePaths = {
  /** AN-041: the cases the API lists for the reader (HR, Legal, the owning team). */
  cases: "/insider-cases",
  /** The case page: the case for its readers (pseudonymised), the stub for the SOC. */
  case: "/insider-cases/$ticketId",
} as const;

/** `SEC-ITP-48401`: an `insider_case` (ADR 0029 IR1, prefix decided Q1 B). */
export const INSIDER_CASE_ID_RE = /^SEC-ITP-[0-9]{4,9}$/;

export function isInsiderCaseId(id: string): boolean {
  return INSIDER_CASE_ID_RE.test(id);
}
