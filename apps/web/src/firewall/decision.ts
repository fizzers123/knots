export type DecisionStatus = "pending" | "decided" | "fallback" | "failed";

export interface DecisionFinding {
  kind: string;
  severity: string;
  messageKey: string;
  fields: Readonly<Record<string, string | number | boolean>>;
}

export interface DecisionView {
  id: string;
  status: DecisionStatus;
  decidedAt: string | null;
  decidedBy: { flowId: string; version: number } | null;
  fallbackReason: string | null;
  verdict: string | null;
  riskClass: string | null;
  findings: readonly DecisionFinding[];
}

const STATUSES: ReadonlySet<string> = new Set(["pending", "decided", "fallback", "failed"]);
const SLUG = /^[a-z][a-z0-9_.-]{0,99}$/;

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function slug(value: unknown): string | null {
  return typeof value === "string" && SLUG.test(value) ? value : null;
}

function readFields(value: unknown): Record<string, string | number | boolean> {
  const fields: Record<string, string | number | boolean> = {};
  if (!isRecord(value)) return fields;
  for (const [key, field] of Object.entries(value)) {
    if (typeof field === "string" || typeof field === "number" || typeof field === "boolean") {
      fields[key] = field;
    }
  }
  return fields;
}

function readFinding(value: unknown): DecisionFinding | null {
  if (!isRecord(value)) return null;
  const kind = slug(value.kind);
  const severity = slug(value.severity);
  const messageKey = slug(value.messageKey);
  if (kind === null || severity === null || messageKey === null) return null;
  return { kind, severity, messageKey, fields: readFields(value.fields) };
}

/**
 * A firewall decision as the firewall records carry it (SM-011): the contract `Decision`
 * stored in an entity's attributes (`assessment` on a change record,
 * `recertificationSelection` on a rule). Entity attributes are free JSON, so this reads
 * them defensively: anything malformed is "no decision" and renders nothing.
 *
 * The decision in `value`, or `undefined` when it is missing or malformed.
 */
export function readDecision(value: unknown): DecisionView | undefined {
  if (!isRecord(value) || typeof value.id !== "string") return undefined;
  const status = value.status;
  if (typeof status !== "string" || !STATUSES.has(status)) return undefined;
  const by = value.decidedBy;
  const decidedBy =
    isRecord(by) && slug(by.flowId) !== null && typeof by.version === "number"
      ? { flowId: String(by.flowId), version: by.version }
      : null;
  const record = isRecord(value.assessment) ? value.assessment : null;
  const findings = Array.isArray(record?.findings) ? record.findings : [];
  return {
    id: value.id,
    status: status as DecisionStatus,
    decidedAt: typeof value.decidedAt === "string" ? value.decidedAt : null,
    decidedBy,
    fallbackReason: slug(value.fallbackReason),
    verdict: slug(record?.verdict),
    riskClass: slug(record?.riskClass),
    findings: findings.map(readFinding).filter((f): f is DecisionFinding => f !== null),
  };
}

/** The change record of a FW-CHG ticket: entity `<rule id>~<ticket id, lower case>`. */
export function changeRecordId(ruleId: string, ticketId: string): string {
  return `${ruleId}~${ticketId.toLowerCase()}`;
}
