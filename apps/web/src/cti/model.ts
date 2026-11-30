/**
 * The entity attribute prefix: one attribute per CTI instance, `cti.<instance>`.
 *
 * This module is the pure reading of what the API answers about CTI (ADR 0030, AN-036): the
 * `cti.<instance>` attribute of an entity (AN-032's shape), the incident's candidate entities,
 * the sighting runs of a ticket (AN-034) and their outcome or refusal. Every value is checked
 * before it is shown; a value that does not pass is left out, never rendered raw.
 */
export const CTI_ATTRIBUTE_PREFIX = "cti.";
/** The action of a sighting run and its idempotency key prefix (AN-034). */
export const SIGHTING_ACTION = "cti.publish_objects";
export const SIGHTING_KEY_PREFIX = "cti-sighting:";
/** Candidate entities the incident panel looks up at most. */
export const MAX_CANDIDATES = 25;

const SLUG_RE = /^[a-z][a-z0-9_-]{1,63}$/;
const STIX_ID_RE =
  /^[a-z][a-z0-9-]{1,248}[a-z0-9]--[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const COLLECTION_RE = /^[A-Za-z0-9][A-Za-z0-9._~-]{0,127}$/;
const ISO_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(:\d{2}(\.\d{1,6})?)?(Z|[+-]\d{2}:\d{2})$/;
const NAME_RE = /^[^\p{Cc}]{1,200}$/u;
const TYPE_RE = /^[a-z][a-z0-9-]{0,63}$/;

export const TLPS = ["clear", "green", "amber", "amber_strict", "red"] as const;
export type Tlp = (typeof TLPS)[number];
/** TLPs that never leave the bank (CT4): a sighting of such an indicator is refused. */
export const NEVER_LEAVES: ReadonlySet<Tlp> = new Set(["amber_strict", "red"]);

export const INDICATOR_STATES = [
  "active",
  "revoked",
  "expired",
  "pending",
  "not_matchable",
] as const;
export type IndicatorState = (typeof INDICATOR_STATES)[number];

export interface CtiIndicator {
  instanceId: string;
  stixId: string;
  version: string | undefined;
  indicatorTypes: string[];
  confidence: number | undefined;
  validFrom: string | undefined;
  validUntil: string | undefined;
  tlp: Tlp | undefined;
  producer: string | undefined;
  collectionId: string | undefined;
  state: IndicatorState;
  active: boolean;
}

export interface CtiOnEntity {
  instanceId: string;
  active: boolean;
  indicators: CtiIndicator[];
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function matching(value: unknown, pattern: RegExp): string | undefined {
  return typeof value === "string" && pattern.test(value) ? value : undefined;
}

function oneOf<T extends string>(value: unknown, allowed: readonly T[]): T | undefined {
  return typeof value === "string" && (allowed as readonly string[]).includes(value)
    ? (value as T)
    : undefined;
}

function readIndicator(instanceId: string, raw: unknown): CtiIndicator | undefined {
  if (!isRecord(raw)) return undefined;
  const stixId = matching(raw.stixId, STIX_ID_RE);
  const state = oneOf(raw.state, INDICATOR_STATES);
  if (stixId === undefined || !stixId.startsWith("indicator--") || state === undefined) {
    return undefined;
  }
  const confidence =
    typeof raw.confidence === "number" &&
    Number.isInteger(raw.confidence) &&
    raw.confidence >= 0 &&
    raw.confidence <= 100
      ? raw.confidence
      : undefined;
  const types = Array.isArray(raw.indicatorTypes)
    ? raw.indicatorTypes.filter((t): t is string => typeof t === "string" && TYPE_RE.test(t))
    : [];
  return {
    instanceId,
    stixId,
    version: matching(raw.version, ISO_RE),
    indicatorTypes: types.slice(0, 10),
    confidence,
    validFrom: matching(raw.validFrom, ISO_RE),
    validUntil: matching(raw.validUntil, ISO_RE),
    tlp: oneOf(raw.tlp, TLPS),
    producer: matching(raw.producer, NAME_RE),
    collectionId: matching(raw.collectionId, COLLECTION_RE),
    state,
    active: raw.active === true && state === "active",
  };
}

/** Every `cti.<instance>` attribute of an entity, sorted by instance. */
export function ctiOfAttributes(attributes: Readonly<Record<string, unknown>>): CtiOnEntity[] {
  const found: CtiOnEntity[] = [];
  for (const [key, value] of Object.entries(attributes)) {
    if (!key.startsWith(CTI_ATTRIBUTE_PREFIX)) continue;
    const instanceId = key.slice(CTI_ATTRIBUTE_PREFIX.length);
    if (!SLUG_RE.test(instanceId) || !isRecord(value) || !Array.isArray(value.indicators)) continue;
    const indicators = value.indicators
      .map((raw) => readIndicator(instanceId, raw))
      .filter((i): i is CtiIndicator => i !== undefined);
    found.push({ instanceId, active: indicators.some((i) => i.active), indicators });
  }
  return found.sort((a, b) => a.instanceId.localeCompare(b.instanceId));
}

/** Past its `validUntil` at `now` although the attribute was written as active. */
export function pastValidity(indicator: CtiIndicator, now: number): boolean {
  if (indicator.validUntil === undefined) return false;
  const until = Date.parse(indicator.validUntil);
  return !Number.isNaN(until) && until <= now;
}

/** May be offered for a sighting: active now, and its TLP may leave the bank. */
export function sightable(indicator: CtiIndicator, now: number): boolean {
  return (
    indicator.active &&
    !pastValidity(indicator, now) &&
    (indicator.tlp === undefined || !NEVER_LEAVES.has(indicator.tlp))
  );
}

const QUOTED_RE = /`([^`\s]{1,256})`/g;
const SHA256_RE = /^[0-9a-f]{64}$/;
const IPV4_RE = /^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$/;
const IPV6_RE = /^[0-9a-f:]{2,39}$/;
const DOMAIN_RE =
  /^(?=.{4,253}$)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*\.[a-z][a-z0-9-]{0,62}$/;
const CTI_KIND_ID_RE = /^(ip|domain|file):[^\s/]{1,250}$/;
const ADDRESS_KEYS = /(^|[a-z])(ip|address|domain|host|sha256|hash)s?$/i;

function isIp(value: string): boolean {
  return IPV4_RE.test(value) || (value.includes(":") && IPV6_RE.test(value));
}

/** The entity id a plain value names, for the kinds a CTI indicator names (ip, domain, file). */
function entityIdOf(value: string, allowDomain: boolean): string | undefined {
  const lower = value.trim().toLowerCase();
  if (CTI_KIND_ID_RE.test(lower)) return lower;
  if (isIp(lower)) return `ip:${lower}`;
  if (SHA256_RE.test(lower)) return `file:${lower}`;
  if (allowDomain && DOMAIN_RE.test(lower) && !lower.includes("@")) return `domain:${lower}`;
  return undefined;
}

/** Ids quoted in backticks in a title or a description (as the API reads them). */
export function quotedIds(...texts: readonly string[]): string[] {
  const found: string[] = [];
  for (const text of texts) {
    for (const match of text.matchAll(QUOTED_RE)) {
      const id = match[1] === undefined ? undefined : entityIdOf(match[1], true);
      if (id !== undefined) found.push(id);
    }
  }
  return found;
}

/**
 * Entity ids of the kinds a CTI indicator names, found in a context section's data:
 * entity ids anywhere, addresses and hashes anywhere, domains only under a key that
 * says so (`domain`, `host`). At most `limit`.
 */
export function idsInData(data: unknown, limit = MAX_CANDIDATES): string[] {
  const found = new Set<string>();
  const walk = (value: unknown, key: string, depth: number) => {
    if (found.size >= limit || depth > 6) return;
    if (typeof value === "string") {
      const id = entityIdOf(value, /domain|host/i.test(key));
      if (id !== undefined && (CTI_KIND_ID_RE.test(value) || ADDRESS_KEYS.test(key) || isIp(value)))
        found.add(id);
      return;
    }
    if (Array.isArray(value)) {
      for (const item of value.slice(0, 200)) walk(item, key, depth + 1);
      return;
    }
    if (isRecord(value)) {
      for (const [k, v] of Object.entries(value)) walk(v, k, depth + 1);
    }
  };
  walk(data, "", 0);
  return [...found];
}

/** The candidates in order, unique, only ip, domain and file ids, at most `limit`. */
export function candidateIds(groups: readonly (readonly string[])[], limit = MAX_CANDIDATES) {
  const found: string[] = [];
  for (const group of groups) {
    for (const id of group) {
      if (CTI_KIND_ID_RE.test(id) && !found.includes(id)) found.push(id);
      if (found.length >= limit) return found;
    }
  }
  return found;
}

export type SightingState =
  | "waiting_for_approval"
  | "sending"
  | "published"
  | "not_confirmed"
  | "failed"
  | "rejected"
  | "cancelled";

/** Codes the page explains; anything else is "failed" without a reason. */
export const RUN_REFUSALS = [
  "sighting_leaks_internal_value",
  "indicator_not_active",
  "indicator_not_on_incident",
  "indicator_not_from_instance",
  "no_publish_collection",
  "tlp_never_leaves",
  "testing_dry_run_only",
  "instance_stopped",
  "instance_not_configured",
  "sighting_not_of_this_run",
  "sighting_shape_refused",
  "approval_requirement_raised",
] as const;
export type RunRefusal = (typeof RUN_REFUSALS)[number] | "cti_outage";

/** An outage as the connector SDK words it (HTTP 5xx, unreachable, timeout, circuit open). */
const OUTAGE_RE =
  /(\bHTTP 5\d\d\b|\bconnection failed\b|\btimed out\b|\btransport error\b|\bcircuit\b|\bunavailable\b)/i;

/**
 * The reason of a failed run, from its `result.error`: one of the known codes as a whole
 * word, or the outage pattern. `undefined` otherwise: the text itself is never shown.
 */
export function refusalOf(result: unknown): RunRefusal | undefined {
  if (!isRecord(result) || typeof result.error !== "string") return undefined;
  const text = result.error.slice(0, 1000);
  const words = new Set(text.split(/[^a-z0-9_]+/));
  const code = RUN_REFUSALS.find((c) => words.has(c));
  if (code !== undefined) return code;
  return OUTAGE_RE.test(text) ? "cti_outage" : undefined;
}

export interface PublishOutcome {
  outcome: "published" | "not_confirmed";
  checkedAt: string | undefined;
  servedId: string | undefined;
  markingConfirmed: boolean;
  collectionId: string | undefined;
}

/** `CtiPublishResult` in `result.data` of a succeeded run (AN-034). */
export function publishOutcomeOf(result: unknown): PublishOutcome | undefined {
  const data = isRecord(result) ? result.data : undefined;
  if (!isRecord(data)) return undefined;
  const outcome = oneOf(data.outcome, ["published", "not_confirmed"] as const);
  if (outcome === undefined) return undefined;
  return {
    outcome,
    checkedAt: matching(data.checkedAt, ISO_RE),
    servedId: matching(data.servedId, STIX_ID_RE),
    markingConfirmed: data.markingConfirmed === true,
    collectionId: matching(data.collectionId, COLLECTION_RE),
  };
}

export interface RunLike {
  id: string;
  actionId: string;
  status: string;
  idempotencyKey: string;
  params: Record<string, unknown>;
  result?: Record<string, unknown> | null | undefined;
  requestedBy: string;
  approvedBy?: string | null | undefined;
  createdAt: string;
  finishedAt?: string | null | undefined;
}

export interface Sighting {
  runId: string;
  indicatorId: string | undefined;
  sightingId: string | undefined;
  collectionId: string | undefined;
  state: SightingState;
  refusal: RunRefusal | undefined;
  outcome: PublishOutcome | undefined;
  requestedBy: string;
  approvedBy: string | undefined;
  createdAt: string;
  finishedAt: string | undefined;
}

function sightingObject(params: Record<string, unknown>): Record<string, unknown> | undefined {
  const objects = Array.isArray(params.objects) ? params.objects : [];
  return objects.find((o): o is Record<string, unknown> => isRecord(o) && o.type === "sighting");
}

/** A success without a readable outcome is not shown as published. */
function stateOf(run: RunLike, outcome: PublishOutcome | undefined): SightingState {
  switch (run.status) {
    case "waiting_for_approval":
    case "pending":
      return "waiting_for_approval";
    case "queued":
    case "running":
      return "sending";
    case "succeeded":
      return outcome?.outcome ?? "not_confirmed";
    case "rejected":
      return "rejected";
    case "cancelled":
      return "cancelled";
    default:
      return "failed";
  }
}

/** The ticket's sighting runs, newest first. */
export function sightingsOf(runs: readonly RunLike[]): Sighting[] {
  return runs
    .filter(
      (r) => r.actionId === SIGHTING_ACTION && r.idempotencyKey.startsWith(SIGHTING_KEY_PREFIX),
    )
    .map((run) => {
      const sighting = sightingObject(run.params);
      const outcome = run.status === "succeeded" ? publishOutcomeOf(run.result) : undefined;
      const state = stateOf(run, outcome);
      return {
        runId: run.id,
        indicatorId: matching(sighting?.sighting_of_ref, STIX_ID_RE),
        sightingId: matching(sighting?.id, STIX_ID_RE),
        collectionId: matching(run.params.collectionId, COLLECTION_RE),
        state,
        refusal: state === "failed" ? refusalOf(run.result) : undefined,
        outcome,
        requestedBy: run.requestedBy,
        approvedBy: run.approvedBy ?? undefined,
        createdAt: run.createdAt,
        finishedAt: run.finishedAt ?? undefined,
      };
    })
    .sort((a, b) => b.createdAt.localeCompare(a.createdAt));
}

export const API_REFUSALS = [
  "sighting_leaks_internal_value",
  "indicator_not_from_instance",
  "indicator_not_active",
  "indicator_not_on_incident",
  "no_publish_collection",
  "tlp_never_leaves",
  "preview_changed",
  "cti_unavailable",
  "not_an_incident",
  "idempotency_key_reused",
] as const;
export type ApiRefusal = (typeof API_REFUSALS)[number];

export function apiRefusalOf(reason: string | undefined): ApiRefusal | undefined {
  return oneOf(reason, API_REFUSALS);
}

/** The justification rule of `SightingRequest`: 10 to 500 characters, one line. */
export function justificationProblem(text: string): "short" | "long" | "lines" | undefined {
  if (/[\r\n]/.test(text)) return "lines";
  if (text.length < 10) return "short";
  if (text.length > 500) return "long";
  return undefined;
}
