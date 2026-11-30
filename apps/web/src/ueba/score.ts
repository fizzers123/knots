export type Band = "low" | "medium" | "high";
export type Verdict = "likely_victim" | "low_risk" | "review";
export type FactorStatus = "observed" | "unavailable" | "restricted";

export interface UebaFactor {
  id: string;
  status: FactorStatus;
  points: number | undefined;
  maxPoints: number;
}

export type ScoredBy =
  | { kind: "flow"; flowId: string; version: number }
  | { kind: "default"; reason: string | undefined }
  | { kind: "product"; source: string };

export interface UebaSummary {
  score: number;
  maxScore: number;
  band: Band;
  verdict: Verdict | undefined;
  peerGroup: string | undefined;
  complete: boolean;
  factors: UebaFactor[];
  scoredBy: ScoredBy;
}

function isBand(value: unknown): value is Band {
  return value === "low" || value === "medium" || value === "high";
}

function isVerdict(value: unknown): value is Verdict {
  return value === "likely_victim" || value === "low_risk" || value === "review";
}

function isStatus(value: unknown): value is FactorStatus {
  return value === "observed" || value === "unavailable" || value === "restricted";
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function int(value: unknown): number | undefined {
  return typeof value === "number" && Number.isInteger(value) ? value : undefined;
}

function text(value: unknown): string | undefined {
  return typeof value === "string" && value !== "" ? value : undefined;
}

function factorOf(value: unknown): UebaFactor | undefined {
  if (!isRecord(value)) return undefined;
  const id = text(value.id);
  const status = value.status;
  const maxPoints = int(value.maxPoints);
  if (id === undefined || !isStatus(status) || maxPoints === undefined) return undefined;
  return { id, status, points: int(value.points), maxPoints };
}

function scoredByOf(attribute: Record<string, unknown>): ScoredBy {
  if (attribute.mode === "overlay") {
    return { kind: "product", source: text(attribute.source) ?? "" };
  }
  const decision = attribute.decision;
  if (isRecord(decision) && decision.status === "decided") {
    const flowId = text(decision.flowId);
    const version = int(decision.version);
    if (flowId !== undefined && version !== undefined) return { kind: "flow", flowId, version };
  }
  const reason = isRecord(decision) ? text(decision.fallbackReason) : undefined;
  return { kind: "default", reason };
}

/**
 * The UEBA summary of `attributes.ueba`, the public attribute of a user entity
 * (vibesoar_worker.ueba.models.UebaScore), or undefined when there is none. The entity
 * response itself is validated with the generated zod schema; attributes are free JSON, so
 * this reads defensively and ignores anything it does not know.
 */
export function uebaSummary(
  attributes: Readonly<Record<string, unknown>> | undefined,
): UebaSummary | undefined {
  const attribute = attributes?.ueba;
  if (!isRecord(attribute)) return undefined;
  const score = int(attribute.score);
  const band = attribute.band;
  if (score === undefined || !isBand(band)) return undefined;
  const verdict = attribute.verdict;
  const peerGroup = isRecord(attribute.peerGroup) ? text(attribute.peerGroup.label) : undefined;
  const factors = Array.isArray(attribute.factors)
    ? attribute.factors.map(factorOf).filter((f): f is UebaFactor => f !== undefined)
    : [];
  return {
    score,
    maxScore: int(attribute.maxScore) ?? 100,
    band,
    verdict: isVerdict(verdict) ? verdict : undefined,
    peerGroup,
    complete: attribute.complete !== false,
    factors,
    scoredBy: scoredByOf(attribute),
  };
}
