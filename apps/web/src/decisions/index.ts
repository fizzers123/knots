/**
 * The shared decision provenance of the KNOTS Simple capabilities (SM-021). See README.md.
 */
export { mayOpenFlows } from "./access";
export { DecisionProvenance } from "./DecisionProvenance";
export type { DecisionProvenanceProps } from "./DecisionProvenance";
export {
  CAPABILITY_STEPS,
  DECISION_POINT_INFO,
  simpleNameKey,
  stepOfStage,
  type CapabilityStep,
  type DecisionPointInfo,
} from "./points";
export {
  FALLBACK_FINDING,
  PLATFORM_MESSAGE_PREFIX,
  platformMessageKey,
  provenanceOf,
  provenanceText,
  visibleScore,
  type Provenance,
  type VisibleScore,
} from "./provenance";
export {
  FALLBACK_REASONS,
  readDecision,
  type AssessmentRecord,
  type Decision,
  type DecisionFinding,
  type DecisionRef,
  type DecisionStatus,
  type FallbackReason,
  type ScoreFactor,
  type ScoreRecord,
  type VerdictRecord,
} from "./types";
