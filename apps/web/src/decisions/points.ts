import type { Capability, DecisionPoint, FallbackMode, FlowStage } from "@vibesoar/contracts-ts";

/** The steps of every capability (product model): detect, investigate, act, track. */
export const CAPABILITY_STEPS = ["detect", "investigate", "act", "track"] as const;
export type CapabilityStep = (typeof CAPABILITY_STEPS)[number];

export interface DecisionPointInfo {
  capability: Capability;
  stage: FlowStage;
  fallback: FallbackMode;
}

/**
 * The fixed shape of every decision point (`DECISION_POINTS` and `DECISION_POINT_STAGES`
 * in vibesoar_contracts), mirrored for the UI: which capability and stage it belongs to,
 * what happens without a flow, and which capability step it decides in. `points.test.ts`
 * reads the contract's Python source and fails when this table drifts from it.
 */
export const DECISION_POINT_INFO: Readonly<Record<DecisionPoint, DecisionPointInfo>> = {
  ueba_user_risk: { capability: "ueba", stage: "score", fallback: "knots_default" },
  firewall_change_risk: {
    capability: "firewall_policy",
    stage: "assess",
    fallback: "fail_closed",
  },
  firewall_recertification: {
    capability: "firewall_policy",
    stage: "assess",
    fallback: "knots_default",
  },
  identity_sod: { capability: "identity", stage: "assess", fallback: "fail_closed" },
  identity_jml: { capability: "identity", stage: "assess", fallback: "fail_closed" },
  detection_rules: { capability: "detection", stage: "detect", fallback: "knots_default" },
  phishing_triage: { capability: "detection", stage: "triage", fallback: "fail_closed" },
  vulnerability_priority: {
    capability: "ticketing",
    stage: "assess",
    fallback: "knots_default",
  },
  sample_score: { capability: "ueba", stage: "score", fallback: "knots_default" },
};

/**
 * The capability step a decision stage belongs to: rules over signals detect; a score,
 * an assessment of a proposal and the triage of a reported item are investigation.
 */
export function stepOfStage(stage: FlowStage): CapabilityStep | undefined {
  if (stage === "detect") return "detect";
  if (stage === "score" || stage === "assess" || stage === "triage") return "investigate";
  return undefined;
}

/** Catalog key of the product name that decides at `point` ("KNOTS Simple UEBA"). */
export function simpleNameKey(point: DecisionPoint): string {
  return `decisions.simpleName.${point}`;
}
