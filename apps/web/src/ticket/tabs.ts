import { list, num, rec, records } from "./json";
import { SECTION_KINDS, TAB_IDS, type ContextSection, type TabId, type Ticket } from "./types";
import { isCase } from "./workflow";

/**
 * Which context tabs a work item shows, and the count badge of each tab.
 *
 * Cases (incident, threat hunt, problem) show the overview and all seven context tabs.
 * Every other type (requests, reviews, reports, advisories, findings, exceptions, tasks)
 * shows its overview plus only the sections its context really holds, so a request never
 * shows seven "Not collected" incident tabs.
 */
export function visibleTabs(
  ticket: Pick<Ticket, "type">,
  sections: readonly ContextSection[] | undefined,
): TabId[] {
  if (isCase(ticket.type)) return [...TAB_IDS];
  const present = SECTION_KINDS.filter((kind) => {
    const section = sections?.find((s) => s.kind === kind);
    return section !== undefined && section.status !== "unavailable";
  });
  return ["overview", ...present];
}

/** How many things a section found, for the tab badge; undefined when it has no data. */
export function sectionCount(section: ContextSection | undefined): number | undefined {
  if (section === undefined || (section.status !== "ok" && section.status !== "degraded")) {
    return undefined;
  }
  const data = rec(section.data);
  switch (section.kind) {
    case "endpoint":
      return records(data.devices).length;
    case "network":
      return records(data.rules).length;
    case "email":
      return records(data.messages).length;
    case "sandbox":
      return records(data.reports).length;
    case "identity_risk":
      return records(data.users).length;
    case "vulnerabilities": {
      const findings = records(data.devices).reduce(
        (sum, device) => sum + list(device.findings).length,
        0,
      );
      return findings > 0 ? findings : num(data.exploitable);
    }
    case "access":
      return records(data.users).reduce((sum, user) => sum + records(user.groups).length, 0);
  }
}
