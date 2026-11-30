import type { ActionParams } from "../actions";
import { bool, rec, records, str, strings } from "./json";
import type { ActionDefinition, ContextSection, SectionKind } from "./types";

/**
 * Suggested next actions, derived from the context sections. Only actions that exist in
 * the catalog (`listActions`) are shown; they run through the actions feature's panel
 * (VS-035), prefilled with `presetParams`.
 */
export type SuggestionReason =
  | "deviceNotIsolated"
  | "c2Contact"
  | "maliciousFile"
  | "mailDelivered"
  | "phishingSender"
  | "riskyUser"
  | "exploitableVulnerability";

export interface Suggestion {
  actionId: string;
  reason: SuggestionReason;
  /** The entities the action would target, as entity ids. */
  targets: string[];
}

export interface CatalogSuggestion extends Suggestion {
  action: ActionDefinition;
}

function dataOf(sections: readonly ContextSection[], kind: SectionKind) {
  const section = sections.find((s) => s.kind === kind);
  return section === undefined || section.status === "pending" ? undefined : rec(section.data);
}

function unique(values: readonly string[]): string[] {
  return [...new Set(values)];
}

export function suggestActions(sections: readonly ContextSection[]): Suggestion[] {
  const out: Suggestion[] = [];

  const endpoint = dataOf(sections, "endpoint");
  const devices = records(endpoint?.devices);
  const exposed = devices
    .filter((d) => bool(d.isolated) === false && records(d.alerts).length > 0)
    .flatMap((d) => str(d.deviceId) ?? []);
  if (exposed.length > 0) {
    out.push({ actionId: "endpoint.isolate", reason: "deviceNotIsolated", targets: exposed });
  }

  const sandbox = dataOf(sections, "sandbox");
  const reports = records(sandbox?.reports).filter(
    (r) => str(rec(r.report).verdict) === "malicious",
  );
  const c2 = unique(
    reports.flatMap((r) =>
      records(rec(rec(r.report).network).connections).flatMap((c) => {
        const ip = str(c.ip);
        return ip === undefined ? [] : [`ip:${ip}`];
      }),
    ),
  );
  if (c2.length > 0) out.push({ actionId: "firewall.block_ip", reason: "c2Contact", targets: c2 });
  const files = unique(
    reports.flatMap((r) => [
      ...strings([r.fileId]),
      ...records(rec(r.report).droppedFiles).flatMap((f) => {
        const sha = str(f.sha256);
        return sha === undefined ? [] : [`file:${sha}`];
      }),
    ]),
  );
  if (files.length > 0) {
    out.push({ actionId: "endpoint.block_ioc", reason: "maliciousFile", targets: files });
  }

  const email = dataOf(sections, "email");
  const campaign = records(email?.campaign);
  const inMailboxes = campaign
    .filter((m) => str(m.latestDeliveryLocation) !== undefined)
    .filter(
      (m) =>
        !["Quarantine", "Deleted items", "Dropped"].includes(str(m.latestDeliveryLocation) ?? ""),
    )
    .flatMap((m) => str(m.mailId) ?? []);
  if (inMailboxes.length > 0) {
    out.push({ actionId: "mail.purge", reason: "mailDelivered", targets: unique(inMailboxes) });
  }
  const senders = unique(campaign.flatMap((m) => str(m.sender) ?? []));
  if (senders.length > 0 && reports.length > 0) {
    out.push({ actionId: "mail.block_sender", reason: "phishingSender", targets: senders });
  }

  const identity = dataOf(sections, "identity_risk");
  const risky = records(identity?.users)
    .filter((u) => ["high", "medium"].includes(str(u.riskLevel) ?? ""))
    .flatMap((u) => str(u.userId) ?? []);
  if (risky.length > 0) {
    out.push({ actionId: "entra.revoke_sessions", reason: "riskyUser", targets: risky });
    out.push({ actionId: "directory.reset_password", reason: "riskyUser", targets: risky });
  }

  const vulnerabilities = dataOf(sections, "vulnerabilities");
  const vulnerable = records(vulnerabilities?.devices)
    .filter((d) => records(d.findings).some((f) => bool(f.exploitAvailable) === true))
    .flatMap((d) => str(d.deviceId) ?? []);
  if (vulnerable.length > 0) {
    out.push({
      actionId: "vuln.start_scan",
      reason: "exploitableVulnerability",
      targets: vulnerable,
    });
  }

  return out;
}

/** Suggestions whose action exists in the catalog, with its definition. */
export function withCatalog(
  suggestions: readonly Suggestion[],
  catalog: readonly ActionDefinition[],
): CatalogSuggestion[] {
  const byId = new Map(catalog.map((action) => [action.id, action]));
  return suggestions.flatMap((suggestion) => {
    const action = byId.get(suggestion.actionId);
    return action === undefined ? [] : [{ ...suggestion, action }];
  });
}

const strip = (prefix: string) => (id: string) =>
  id.startsWith(prefix) ? id.slice(prefix.length) : id;

/**
 * Prefilled parameters for the action panel, for the actions whose parameter shape is
 * known (connectors-mock action catalog). The analyst still reviews them before a run.
 */
export function presetParams(suggestions: readonly Suggestion[]): Record<string, ActionParams> {
  const out: Record<string, ActionParams> = {};
  for (const { actionId, targets } of suggestions) {
    switch (actionId) {
      case "endpoint.isolate":
      case "vuln.start_scan":
        out[actionId] = { deviceIds: targets };
        break;
      case "firewall.block_ip":
        out[actionId] = { ipAddresses: targets.map(strip("ip:")) };
        break;
      case "mail.purge":
        out[actionId] = { messageIds: targets };
        break;
      default:
        break;
    }
  }
  return out;
}
