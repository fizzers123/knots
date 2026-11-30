import type { FeatureMessages } from "../i18n";

/**
 * Message keys of KNOTS Simple Identity Governance (SM-012, ADR 0016). A decision flow's
 * findings carry one of these keys and a few typed fields, never free text; the UI renders
 * the key through this catalog as plain text (SM-021 shows them with their producer).
 * The worker's catalog (`vibesoar_worker.identity.decision_spec`) lists the same keys.
 *
 * `identity.sod.*` belongs to the flow `identity_sod` (segregation of duties of an access
 * request), `identity.jml.*` to `identity_jml` (joiner, mover and leaver proposals).
 */
export const messages = {
  en: {
    "identity.sod.conflict_held":
      "{entitlementId} must not be held together with {conflictsWith}, which the person has held since {heldSince}.",
    "identity.sod.conflict_requested":
      "{entitlementId} must not be held together with {conflictsWith}, which the person has also requested.",
    "identity.sod.privileged": "{entitlementId} is a {riskClass} risk entitlement.",
    "identity.sod.input_missing":
      "The request could not be assessed: the entitlement or the person's holdings are missing.",
    "identity.jml.grant": "Grant {entitlementId} (role template).",
    "identity.jml.grant_birthright": "Grant {entitlementId} (every employee).",
    "identity.jml.removal": "Remove {entitlementId} (previous role).",
    "identity.jml.removal_outside_role": "Remove {entitlementId} (outside the new role).",
    "identity.jml.removal_leaver": "Remove {entitlementId} (leaver).",
    "identity.jml.privileged": "{entitlementId} is privileged ({change}).",
    "identity.jml.nothing": "Nothing to grant or remove.",
    "identity.jml.more": "{count} more changes proposed.",
    "identity.jml.input_missing":
      "The work item could not be assessed: the role or the person's entitlements are missing.",
  },
} satisfies FeatureMessages;
