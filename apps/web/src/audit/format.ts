/**
 * Presentation rules of the audit trail: times in Europe/Zurich (the bank's zone, the same
 * for every auditor), the day filters as Zurich days, and the record details as text with
 * client data kept masked. The audit writer already drops such keys before chaining
 * (`vibesoar_audit.scrub`); this is the second line (NFR-07).
 */
export const AUDIT_TIME_ZONE = "Europe/Zurich";

/** "Oct 27, 2026, 09:05:00 GMT+1": to the second, in Zurich time, with the zone. */
export function formatAuditTime(iso: string, locale: string): string {
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return iso;
  return new Intl.DateTimeFormat(locale, {
    timeZone: AUDIT_TIME_ZONE,
    year: "numeric",
    month: "short",
    day: "numeric",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
    hourCycle: "h23",
    timeZoneName: "short",
  }).format(date);
}

const DAY_RE = /^(\d{4})-(\d{2})-(\d{2})$/;

/** Milliseconds Zurich is ahead of UTC at `utcMs`. */
function zurichOffset(utcMs: number): number {
  const parts = new Intl.DateTimeFormat("en-US", {
    timeZone: AUDIT_TIME_ZONE,
    year: "numeric",
    month: "2-digit",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
    hourCycle: "h23",
  }).formatToParts(new Date(utcMs));
  const part = (type: string) => Number(parts.find((p) => p.type === type)?.value ?? "0");
  const wall = Date.UTC(
    part("year"),
    part("month") - 1,
    part("day"),
    part("hour"),
    part("minute"),
    part("second"),
  );
  return wall - utcMs;
}

/**
 * The start of a Zurich day (`yyyy-mm-dd`) as an ISO instant, `days` later; `undefined`
 * for anything that is not a date. DST switches at 02:00/03:00, so midnight is unique.
 */
export function zurichDayStartIso(day: string, days = 0): string | undefined {
  const match = DAY_RE.exec(day);
  if (match === null) return undefined;
  const guess = Date.UTC(Number(match[1]), Number(match[2]) - 1, Number(match[3]) + days);
  if (Number.isNaN(guess)) return undefined;
  return new Date(guess - zurichOffset(guess)).toISOString();
}

/** Mirrors `vibesoar_audit.scrub.is_denied`, plus any key naming client data (`cid…`). */
const DENIED_EXACT = new Set(["cid", "iban", "body", "text", "content", "rawtext"]);
const DENIED_SUFFIXES = ["md", "html"];
const DENIED_PARTS = [
  "password",
  "passwd",
  "secret",
  "token",
  "apikey",
  "api_key",
  "credential",
  "authorization",
  "cookie",
  "privatekey",
  "private_key",
];

/** `cid`, `cidFields`, `clientCid`, `client_cid`, but not `incident` or `decided`. */
const CID_KEY_RE = /^cid|Cid|_cid|CID/;

export function isMaskedKey(key: string): boolean {
  const lowered = key.toLowerCase();
  return (
    CID_KEY_RE.test(key) ||
    DENIED_EXACT.has(lowered) ||
    DENIED_SUFFIXES.some((suffix) => lowered.endsWith(suffix)) ||
    DENIED_PARTS.some((part) => lowered.includes(part))
  );
}

/** Values that look like client data even under an innocent key: IBAN, AHV number. */
const CLIENT_DATA_RE =
  /\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){3,7}(?: ?[A-Z0-9]{1,4})?\b|\b756\.\d{4}\.\d{4}\.\d{2}\b/;

export const MASK = "•••";

const MAX_VALUE = 300;

function maskValue(value: unknown): unknown {
  if (typeof value === "string") return CLIENT_DATA_RE.test(value) ? MASK : value;
  if (Array.isArray(value)) return value.map(maskValue);
  if (typeof value === "object" && value !== null) {
    return Object.fromEntries(
      Object.entries(value).map(([key, item]) => [key, isMaskedKey(key) ? MASK : maskValue(item)]),
    );
  }
  return value;
}

function text(value: unknown): string {
  const shown =
    typeof value === "string"
      ? value
      : value === null || value === undefined
        ? "–"
        : JSON.stringify(value);
  return shown.length > MAX_VALUE ? `${shown.slice(0, MAX_VALUE)}…` : shown;
}

export interface DetailRow {
  key: string;
  value: string;
  masked: boolean;
}

/**
 * The details of a record as text rows, masked keys and values replaced by `•••`. The
 * writer's own note of removed keys (`droppedKeys`, `droppedKeyPaths`) is shown as is:
 * it names paths, never values.
 */
export function detailRows(details: Readonly<Record<string, unknown>> | undefined): DetailRow[] {
  return Object.entries(details ?? {}).map(([key, value]) => {
    if (isMaskedKey(key)) return { key, value: MASK, masked: true };
    const masked = maskValue(value);
    return { key, value: text(masked), masked: masked === MASK };
  });
}

/** `ticket:SEC-INC-48213` → `SEC-INC-48213`, for a link to the work item. */
const TICKET_RESOURCE_RE = /^ticket:((?:SEC|FW|ACC|SVC)-[A-Z]{3}-\d{4,9})$/;

export function ticketOfResource(resource: string): string | undefined {
  return TICKET_RESOURCE_RE.exec(resource)?.[1];
}
