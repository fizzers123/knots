import type {
  Capability,
  DecisionPoint,
  FlowStage,
  RiskClass,
  Verdict,
} from "@vibesoar/contracts-ts";
import {
  Capability as CAPABILITIES,
  DecisionPoint as POINTS,
  DecisionStatus as STATUSES,
  FlowStage as STAGES,
  RiskClass as RISKS,
  Verdict as VERDICTS,
} from "@vibesoar/contracts-ts";

export type DecisionStatus = (typeof STATUSES)[keyof typeof STATUSES];

/** `FallbackReason` in vibesoar_contracts.decisions. */
export const FALLBACK_REASONS = [
  "no_flow",
  "ambiguous_flows",
  "run_failed",
  "no_record",
  "record_rejected",
  "skipped",
] as const;
export type FallbackReason = (typeof FALLBACK_REASONS)[number];

export type FieldValue = string | number | boolean;

/** The flow version that produced a decision: "flow simple-ueba v3". */
export interface DecisionRef {
  flowId: string;
  version: number;
  commitSha: string;
}

export interface DecisionFinding {
  kind: string;
  severity: RiskClass;
  messageKey: string;
  fields: Readonly<Record<string, FieldValue>>;
}

export interface ScoreFactor {
  name: string;
  weight: number;
  value: number;
  points: number;
  messageKey?: string | undefined;
  fields: Readonly<Record<string, FieldValue>>;
  /** A restricted factor (`hr`): shown only to readers with that need-to-know. */
  needToKnow?: string | undefined;
}

export interface ScoreRecord {
  subject: string;
  score: number;
  factors: readonly ScoreFactor[];
  verdict?: Verdict | undefined;
}

export interface AssessmentRecord {
  subject: string;
  verdict: Verdict;
  riskClass: RiskClass;
  findings: readonly DecisionFinding[];
}

export interface VerdictRecord {
  subject: string;
  verdict: Verdict;
  findings: readonly DecisionFinding[];
}

export interface DetectionRecord {
  ruleId: string;
  subject: string;
  severity: string;
  title: string;
}

/**
 * A decision of a KNOTS Simple capability (SIMPLE S2 to S6, ADR 0016), as the contract
 * `vibesoar_contracts.decisions.Decision` describes it. No route returns a bare `Decision`
 * yet (capabilities embed it in their own records or entity attributes), so the generated
 * client has no zod schema for it: `readDecision` reads one defensively and returns
 * `undefined` for anything malformed, which then renders nothing.
 */
export interface Decision {
  id: string;
  point: DecisionPoint;
  capability: Capability;
  stage: FlowStage;
  subject: string;
  status: DecisionStatus;
  requestedAt: string;
  decidedAt?: string | null | undefined;
  decidedBy?: DecisionRef | null | undefined;
  fallbackReason?: FallbackReason | null | undefined;
  score?: ScoreRecord | null | undefined;
  assessment?: AssessmentRecord | null | undefined;
  verdict?: VerdictRecord | null | undefined;
  detections?: readonly DetectionRecord[] | undefined;
  testing?: boolean | undefined;
}

const SLUG = /^[a-z][a-z0-9_-]{1,63}$/;
const SHA = /^[0-9a-f]{40}([0-9a-f]{24})?$/;
const CATALOG_KEY = /^[a-z][a-z0-9_]{1,63}$/;
const MESSAGE_KEY = /^[a-z][a-z0-9_]{1,40}(\.[a-z0-9_]{1,40}){1,3}$/;
const SUBJECT = /^(user|device|firewall_rule|mail|ticket|signal):[^\s/]{1,250}$/;
/** `FieldText`: at most 200 characters, no control characters and no angle brackets. */
function fieldText(value: string): boolean {
  if (value.length > 200) return false;
  for (const char of value) {
    const code = char.charCodeAt(0);
    if (code < 0x20 || code === 0x7f || char === "<" || char === ">") return false;
  }
  return true;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function oneOf<T extends string>(
  values: Readonly<Record<string, T>>,
  value: unknown,
): T | undefined {
  return typeof value === "string" && Object.values(values).includes(value as T)
    ? (value as T)
    : undefined;
}

function finite(value: unknown): number | undefined {
  return typeof value === "number" && Number.isFinite(value) ? value : undefined;
}

function readFields(value: unknown): Record<string, FieldValue> {
  const fields: Record<string, FieldValue> = {};
  if (!isRecord(value)) return fields;
  for (const [key, field] of Object.entries(value)) {
    if (typeof field === "boolean" || finite(field) !== undefined)
      fields[key] = field as FieldValue;
    else if (typeof field === "string" && fieldText(field)) fields[key] = field;
  }
  return fields;
}

function readFinding(value: unknown): DecisionFinding | undefined {
  if (!isRecord(value)) return undefined;
  const severity = oneOf(RISKS, value.severity);
  if (
    typeof value.kind !== "string" ||
    !CATALOG_KEY.test(value.kind) ||
    typeof value.messageKey !== "string" ||
    !MESSAGE_KEY.test(value.messageKey) ||
    severity === undefined
  ) {
    return undefined;
  }
  return {
    kind: value.kind,
    severity,
    messageKey: value.messageKey,
    fields: readFields(value.fields),
  };
}

function readFindings(value: unknown): DecisionFinding[] {
  return Array.isArray(value)
    ? value.map(readFinding).filter((f): f is DecisionFinding => f !== undefined)
    : [];
}

function readFactor(value: unknown): ScoreFactor | undefined {
  if (!isRecord(value) || typeof value.name !== "string" || !CATALOG_KEY.test(value.name)) {
    return undefined;
  }
  const weight = finite(value.weight);
  const observed = finite(value.value);
  const points = finite(value.points);
  if (weight === undefined || observed === undefined || points === undefined) return undefined;
  const needToKnow =
    typeof value.needToKnow === "string" && SLUG.test(value.needToKnow)
      ? value.needToKnow
      : undefined;
  const restrictedEvenWithAnUnreadableTopic =
    value.needToKnow !== undefined && value.needToKnow !== null;
  return {
    name: value.name,
    weight,
    value: observed,
    points,
    messageKey:
      typeof value.messageKey === "string" && MESSAGE_KEY.test(value.messageKey)
        ? value.messageKey
        : undefined,
    fields: readFields(value.fields),
    needToKnow: restrictedEvenWithAnUnreadableTopic ? (needToKnow ?? "restricted") : undefined,
  };
}

function readRef(value: unknown): DecisionRef | undefined {
  if (!isRecord(value)) return undefined;
  const version = finite(value.version);
  if (
    typeof value.flowId !== "string" ||
    !SLUG.test(value.flowId) ||
    version === undefined ||
    !Number.isInteger(version) ||
    version < 1 ||
    typeof value.commitSha !== "string" ||
    !SHA.test(value.commitSha)
  ) {
    return undefined;
  }
  return { flowId: value.flowId, version, commitSha: value.commitSha };
}

function readScore(value: unknown): ScoreRecord | undefined {
  if (!isRecord(value) || typeof value.subject !== "string") return undefined;
  const score = finite(value.score);
  if (score === undefined) return undefined;
  const factors = Array.isArray(value.factors)
    ? value.factors.map(readFactor).filter((f): f is ScoreFactor => f !== undefined)
    : [];
  return { subject: value.subject, score, factors, verdict: oneOf(VERDICTS, value.verdict) };
}

function readAssessment(value: unknown): AssessmentRecord | undefined {
  if (!isRecord(value) || typeof value.subject !== "string") return undefined;
  const verdict = oneOf(VERDICTS, value.verdict);
  const riskClass = oneOf(RISKS, value.riskClass);
  if (verdict === undefined || riskClass === undefined) return undefined;
  return { subject: value.subject, verdict, riskClass, findings: readFindings(value.findings) };
}

function readVerdict(value: unknown): VerdictRecord | undefined {
  if (!isRecord(value) || typeof value.subject !== "string") return undefined;
  const verdict = oneOf(VERDICTS, value.verdict);
  if (verdict === undefined) return undefined;
  return { subject: value.subject, verdict, findings: readFindings(value.findings) };
}

function readDetections(value: unknown): DetectionRecord[] {
  if (!Array.isArray(value)) return [];
  const found: DetectionRecord[] = [];
  for (const item of value) {
    if (
      isRecord(item) &&
      typeof item.ruleId === "string" &&
      typeof item.subject === "string" &&
      typeof item.severity === "string" &&
      typeof item.title === "string"
    ) {
      found.push({
        ruleId: item.ruleId,
        subject: item.subject,
        severity: item.severity,
        title: item.title,
      });
    }
  }
  return found;
}

/**
 * The `Decision` in `value` (for example an entity attribute), or `undefined` when it is
 * missing or malformed. Only what the contract allows is kept; text fields of findings
 * that could carry markup are dropped (they are rendered as plain text anyway).
 */
export function readDecision(value: unknown): Decision | undefined {
  if (!isRecord(value) || typeof value.id !== "string") return undefined;
  const point = oneOf(POINTS, value.point);
  const capability = oneOf(CAPABILITIES, value.capability);
  const stage = oneOf(STAGES, value.stage);
  const status = oneOf(STATUSES, value.status);
  if (
    point === undefined ||
    capability === undefined ||
    stage === undefined ||
    status === undefined ||
    typeof value.subject !== "string" ||
    !SUBJECT.test(value.subject) ||
    typeof value.requestedAt !== "string"
  ) {
    return undefined;
  }
  const decidedBy = readRef(value.decidedBy);
  const claimsAFlowWithoutAReadableVersion = status === "decided" && decidedBy === undefined;
  if (claimsAFlowWithoutAReadableVersion) return undefined;
  const reason = (FALLBACK_REASONS as readonly unknown[]).includes(value.fallbackReason)
    ? (value.fallbackReason as FallbackReason)
    : null;
  return {
    id: value.id,
    point,
    capability,
    stage,
    subject: value.subject,
    status,
    requestedAt: value.requestedAt,
    decidedAt: typeof value.decidedAt === "string" ? value.decidedAt : null,
    decidedBy: status === "decided" ? decidedBy : null,
    fallbackReason: reason,
    score: readScore(value.score) ?? null,
    assessment: readAssessment(value.assessment) ?? null,
    verdict: readVerdict(value.verdict) ?? null,
    detections: readDetections(value.detections),
    testing: value.testing === true,
  };
}
