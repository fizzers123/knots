import type { Translate } from "../i18n";

/**
 * Readable labels for raw values the integrated products send (Entra's `atRisk`, a sandbox
 * verdict). Known values have a catalog entry (NFR-14); anything else is split at camelCase,
 * dashes and underscores ("leakedCredentials" -> "Leaked credentials").
 */
const KNOWN: Readonly<Record<string, readonly string[]>> = {
  riskLevel: ["none", "low", "medium", "high", "hidden"],
  riskState: ["none", "atRisk", "confirmedCompromised", "remediated", "dismissed", "confirmedSafe"],
  riskDetail: [
    "none",
    "leakedCredentials",
    "anomalousToken",
    "unfamiliarFeatures",
    "maliciousIPAddress",
    "passwordSpray",
    "adminConfirmedUserCompromised",
  ],
  verdict: ["malicious", "suspicious", "clean", "no_threats", "unknown"],
};

export type ReadableGroup = keyof typeof KNOWN;

export function humanize(value: string): string {
  const words = value
    .replace(/([a-z0-9])([A-Z])/g, "$1 $2")
    .replace(/[-_]+/g, " ")
    .trim()
    .toLowerCase();
  return words.charAt(0).toUpperCase() + words.slice(1);
}

export function readable(t: Translate, group: ReadableGroup, value: string): string {
  return KNOWN[group]?.includes(value) === true
    ? t(`ticket.readable.${group}.${value}`)
    : humanize(value);
}
