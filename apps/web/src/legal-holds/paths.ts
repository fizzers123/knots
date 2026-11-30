/**
 * Paths of the legal hold pages (AN-025, ADR 0029 IR7). No API imports here.
 */
export const legalHoldRoutePaths = {
  /** Every hold, for `legal_counsel` and `auditor`; Legal orders a hold here. */
  holds: "/legal-holds",
} as const;
