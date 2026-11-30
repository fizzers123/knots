import { Capability, Topic } from "@vibesoar/contracts-ts";

import { type MenuLink, type MenuSection, type PageLink, type QueueLink } from "../home/menu";
import { allows, knownRoles } from "../home/policy";
import { LAYERS, type Layer } from "../layers/format";
import { routePaths } from "./paths";
import type { Queue } from "./queries";

export type TopicName = (typeof Topic)[keyof typeof Topic];

/** Topic groups in contract order (ADR 0020 U4); headings are `shell.topic.<topic>`. */
export const TOPICS: readonly TopicName[] = Object.values(Topic);

export type SidebarGroupId = "portal" | "myWork" | "compliance" | TopicName | "platform";

/** A page entry; `labelParams` fills the label (the framework name in "NIS2 measures"). */
export interface SidebarPage extends PageLink {
  labelParams?: Readonly<Record<string, string>>;
}

export type SidebarEntry = SidebarPage | QueueLink;

/** A titled part of a group: a layer (Bronze, Silver, Gold) or "Owner review". */
export interface SidebarSubgroup {
  id: string;
  labelKey: string;
  /** Set for the layer sub-headings: shown as the layer's square plus its name. */
  layer?: Layer;
  entries: SidebarEntry[];
}

export interface SidebarGroup {
  id: SidebarGroupId;
  labelKey: string;
  entries: SidebarEntry[];
  subgroups: SidebarSubgroup[];
  /** Open unless the person folded it (section 2 of the backlog); see `defaultOpen`. */
  defaultOpen: boolean;
  /** Marked "read only" (internal audit reads every team and the platform). */
  readOnly: boolean;
  /** Shows the queues' loading, error and empty state (My work). */
  queueStatus: boolean;
  /** Sum of the entries' counts, shown on a folded heading. */
  total: number;
}

export interface SidebarModel {
  groups: SidebarGroup[];
  /** New ▾ in the top bar: one entry per creatable type, then the chooser. Empty: no button. */
  newMenu: SidebarPage[];
}

export interface GroupSidebarOptions {
  roles: readonly string[];
  /** The caller's teams (`GET /me` `groupIds`): their topic groups open by default. */
  groupIds: readonly string[];
  /** `listControlFrameworks`; undefined while it loads or after it failed. */
  frameworks?: readonly { name: string }[] | undefined;
  /**
   * A team queue without a topic breaks the contract (RD-001). `throw` fails loudly (dev
   * and tests); `fallback` puts the queue at the end of My work so it never disappears
   * (production). Default: `throw` in dev, `fallback` in a production build.
   */
  missingTopic?: "throw" | "fallback";
}

export class TopicContractError extends Error {
  override name = "TopicContractError";
}

/**
 * The Platform group (ADR 0021 section 8, NB-070): Capabilities, Pipeline, Topology,
 * CTI sources (AN-041: AN-036's connector page of taxii-cti), Access configuration, Automation rules, Tag catalog, without layer headings (the
 * capability page holds Bronze, Silver and Gold). This is the only place that says where
 * a Platform page goes. A Platform page missing here is listed at the end, never dropped.
 * A slot with a `layer` would still render as a sub-heading; none is left.
 */
export const PLATFORM_LAYOUT: readonly { layer: Layer | null; pageIds: readonly string[] }[] = [
  {
    layer: null,
    pageIds: [
      "admin-capabilities",
      "admin-layers",
      "admin-topology",
      "cti-instances",
      "admin-access-config",
      "automation-rules",
      "admin-tags",
    ],
  },
];

/** Labels that change with the sidebar: "Layers" is the Pipeline (backlog section 2). */
const RELABEL: Readonly<Record<string, string>> = {
  "admin-layers": "shell.nav.pipeline",
};

/**
 * The Compliance pages; anything else internal audit reads there moves to Platform. The
 * breach register (AN-014) and the legal holds (AN-025) are here for their readers (AN-041).
 */
const COMPLIANCE_PAGES: readonly string[] = [
  "audit-trail",
  "breach-register",
  "legal-holds",
  "compliance-frameworks",
  "compliance-reporting",
];
/** Under "Owner review" in Compliance: the approvers and auditors of the access rules. */
const OWNER_REVIEW_PAGES: readonly string[] = ["admin-access-config"];

const PORTAL_START_ID = "portal-start";
const CREATE_CHOOSER_ID = "create-chooser";

/** The two pages the sidebar may add to `buildMenu`'s set (ADR 0020 U5). */
export const ADDED_PAGE_IDS: readonly string[] = [PORTAL_START_ID, CREATE_CHOOSER_ID];

const CAPABILITY_ORDER: readonly string[] = Object.values(Capability);

const page = (id: string, to: string, labelKey: string): SidebarPage => ({
  kind: "page",
  id,
  to,
  labelKey,
});

/** The person reads but does not work: internal audit alone (the portal role aside). */
function readsOnly(roles: readonly string[]): boolean {
  const working = knownRoles(roles).filter((role) => role !== "employee");
  return working.length > 0 && working.every((role) => role === "auditor");
}

function countOf(entry: SidebarEntry): number {
  return entry.kind === "queue" ? entry.queue.count : (entry.count ?? 0);
}

/** Team queues inside a topic: by capability in contract order, then by name. */
function teamOrder(a: Queue, b: Queue): number {
  const rank = (queue: Queue) => {
    const index = CAPABILITY_ORDER.indexOf(queue.capability ?? "");
    return index === -1 ? CAPABILITY_ORDER.length : index;
  };
  return rank(a) - rank(b) || a.name.localeCompare(b.name);
}

function frameworksLabel(
  frameworks: GroupSidebarOptions["frameworks"],
): Pick<SidebarPage, "labelKey" | "labelParams"> {
  const only = frameworks?.length === 1 ? frameworks[0] : undefined;
  const short = only?.name.trim().split(/\s+/, 1)[0];
  return short === undefined || short === ""
    ? { labelKey: "shell.nav.complianceFrameworks" }
    : { labelKey: "shell.nav.frameworkMeasures", labelParams: { framework: short } };
}

function relabel(link: PageLink, options: GroupSidebarOptions): SidebarPage {
  if (link.id === "compliance-frameworks") {
    return { ...link, ...frameworksLabel(options.frameworks) };
  }
  const key = RELABEL[link.id];
  return key === undefined ? link : { ...link, labelKey: key };
}

const defaultMissingTopic = (): "throw" | "fallback" =>
  import.meta.env.DEV ? "throw" : "fallback";

/**
 * The topic sidebar (RD-003, ADR 0020 U3 and U5): `groupSidebar` regroups the unchanged
 * `buildMenu` result (src/home/menu.ts) into one sidebar, in the same order for everyone:
 *
 *   Portal (first for staff only) · My work · Compliance · the topic groups with the team
 *   queues · Portal (last, folded, for staff who also have a business role) · Platform
 *
 * It only moves and relabels what `buildMenu` returns. Two entries are added, both pages
 * the role can already open (U5): Portal › Start (`/portal`) for `portal.create`, and the
 * create chooser (`/create`) behind New ▾ for `ticket.create`. The create pages of the
 * menu leave the sidebar for New ▾. `groupSidebar.test.ts` proves the page set for every
 * role combination of the realm.
 */
export function groupSidebar(
  menu: readonly MenuSection[],
  options: GroupSidebarOptions,
): SidebarModel {
  const known = knownRoles(options.roles);
  const readOnly = readsOnly(known);
  const missingTopic = options.missingTopic ?? defaultMissingTopic();
  const myTeams = new Set(options.groupIds);

  const portal: SidebarEntry[] = [];
  const personal: SidebarEntry[] = [];
  const approvals: SidebarEntry[] = [];
  const involved: SidebarEntry[] = [];
  const myWorkPages: SidebarEntry[] = [];
  const unsorted: SidebarEntry[] = [];
  const compliance: SidebarEntry[] = [];
  const ownerReview: SidebarEntry[] = [];
  const platform: SidebarPage[] = [];
  const teams = new Map<TopicName, QueueLink[]>();
  const newMenu: SidebarPage[] = [];
  let portalFirst = false;
  let queueStatus = false;

  const team = (link: QueueLink) => {
    const topic = link.queue.topic;
    if (topic === null || topic === undefined) {
      if (missingTopic === "throw") {
        throw new TopicContractError(
          `Team queue ${link.queue.id} has no topic (Queue.topic is required on team queues)`,
        );
      }
      unsorted.push(link);
      return;
    }
    teams.set(topic, [...(teams.get(topic) ?? []), link]);
  };
  const toPlatform = (link: MenuLink) => {
    if (link.kind === "queue") team(link);
    else platform.push(relabel(link, options));
  };

  for (const [index, section] of menu.entries()) {
    const links = [...section.links, ...section.groups.flatMap((group) => group.links)];
    switch (section.id) {
      case "portal":
        if (index === 0) portalFirst = true;
        portal.push(...links);
        break;
      case "myWork":
        queueStatus = queueStatus || section.queueStatus;
        for (const link of links) {
          if (link.kind === "queue") {
            if (link.queue.kind === "group") team(link);
            else personal.push(link);
          } else if (link.id === "approvals") {
            approvals.push(link);
          } else {
            myWorkPages.push(relabel(link, options));
          }
        }
        break;
      case "involved":
        for (const link of links) {
          if (link.kind === "queue" && link.queue.kind === "group") team(link);
          else involved.push(link.kind === "queue" ? link : relabel(link, options));
        }
        break;
      case "teams":
        for (const link of links) {
          if (link.kind === "queue") team(link);
          else myWorkPages.push(relabel(link, options));
        }
        break;
      case "create":
        for (const link of links) {
          if (link.kind === "page") newMenu.push(link);
        }
        break;
      case "compliance":
        for (const link of links) {
          if (link.kind === "queue") team(link);
          else if (OWNER_REVIEW_PAGES.includes(link.id)) ownerReview.push(relabel(link, options));
          else if (COMPLIANCE_PAGES.includes(link.id)) compliance.push(relabel(link, options));
          else if (platformSlot(link.id) !== undefined) toPlatform(link);
          else compliance.push(relabel(link, options));
        }
        break;
      case "automations":
      case "admin":
        links.forEach(toPlatform);
        break;
    }
  }

  if (allows(known, "portal.create")) {
    portal.unshift(page(PORTAL_START_ID, routePaths.portal, "shell.nav.portalStart"));
  }
  if (newMenu.length > 0 && allows(known, "ticket.create")) {
    newMenu.push(page(CREATE_CHOOSER_ID, routePaths.create, "shell.new.all"));
  }

  const groups: SidebarGroup[] = [];
  const add = (
    group: Omit<SidebarGroup, "total" | "subgroups" | "readOnly" | "queueStatus"> &
      Partial<Pick<SidebarGroup, "subgroups" | "readOnly" | "queueStatus">>,
  ) => {
    const subgroups = (group.subgroups ?? []).filter((sub) => sub.entries.length > 0);
    const all = [...group.entries, ...subgroups.flatMap((sub) => sub.entries)];
    const queueStatusShown = group.queueStatus ?? false;
    if (all.length === 0 && !queueStatusShown) return;
    groups.push({
      readOnly: false,
      queueStatus: false,
      ...group,
      subgroups,
      total: all.reduce((sum, entry) => sum + countOf(entry), 0),
    });
  };

  const portalGroup = { id: "portal" as const, labelKey: "shell.nav.portal", entries: portal };
  if (portalFirst) add({ ...portalGroup, defaultOpen: true });

  add({
    id: "myWork",
    labelKey: "shell.nav.myWork",
    entries: [...personal, ...approvals, ...involved, ...myWorkPages, ...unsorted],
    defaultOpen: true,
    queueStatus,
  });

  add({
    id: "compliance",
    labelKey: "shell.nav.compliance",
    entries: compliance,
    subgroups: [{ id: "owner-review", labelKey: "shell.nav.ownerReview", entries: ownerReview }],
    defaultOpen: true,
  });

  for (const topic of TOPICS) {
    const queues = (teams.get(topic) ?? []).sort((a, b) => teamOrder(a.queue, b.queue));
    add({
      id: topic,
      labelKey: `shell.topic.${topic}`,
      entries: queues,
      defaultOpen: queues.some((link) => myTeams.has(link.queue.groupId ?? link.queue.id)),
      readOnly,
    });
  }

  if (!portalFirst) add({ ...portalGroup, defaultOpen: false });

  const placed = new Set(PLATFORM_LAYOUT.flatMap((slot) => slot.pageIds));
  const inSlot = (pageIds: readonly string[]) =>
    pageIds.flatMap((id) => platform.filter((link) => link.id === id));
  const overview = PLATFORM_LAYOUT.filter((slot) => slot.layer === null).flatMap((slot) =>
    inSlot(slot.pageIds),
  );
  const platformIsTheWholeSidebar = groups.length === 0;
  add({
    id: "platform",
    labelKey: "shell.nav.platform",
    entries: [...overview, ...platform.filter((link) => !placed.has(link.id))],
    subgroups: LAYERS.map((layer) => ({
      id: `layer-${layer}`,
      labelKey: `ui.layer.${layer}`,
      layer,
      entries: PLATFORM_LAYOUT.filter((slot) => slot.layer === layer).flatMap((slot) =>
        inSlot(slot.pageIds),
      ),
    })),
    defaultOpen: platformIsTheWholeSidebar,
    readOnly,
  });

  return { groups, newMenu };
}

/** Where `pageId` sits in the Platform layout, if it is a Platform page. */
export function platformSlot(pageId: string): Layer | null | undefined {
  return PLATFORM_LAYOUT.find((slot) => slot.pageIds.includes(pageId))?.layer;
}

/** Every entry of a group, in reading order. */
export function groupEntries(group: SidebarGroup): SidebarEntry[] {
  return [...group.entries, ...group.subgroups.flatMap((sub) => sub.entries)];
}

/** Stable key of an entry: the page id, or `queue:<id>`. */
export function entryKey(entry: SidebarEntry): string {
  return entry.kind === "queue" ? `queue:${entry.queue.id}` : entry.id;
}

/** The in-app path an entry opens. */
export function entryPath(entry: SidebarEntry): string {
  if (entry.kind === "queue") return `/queues/${encodeURIComponent(entry.queue.id)}`;
  return Object.entries(entry.params ?? {}).reduce(
    (path, [name, value]) => path.replace(`$${name}`, encodeURIComponent(value)),
    entry.to,
  );
}

const TICKET_PATH = /^\/tickets\/[^/]+\/?$/;

/**
 * The entry of the current page: the longest entry path the URL starts with ("/portal"
 * is Start only on the portal start page itself). On a work item, the queue of its team
 * (`ticketGroupId`, the work item's `assignmentGroupId`) when the person has it.
 */
export function currentEntry(
  model: SidebarModel,
  pathname: string,
  ticketGroupId?: string | null,
): string | undefined {
  const path = pathname.length > 1 ? pathname.replace(/\/+$/, "") : pathname;
  let best: { key: string; length: number } | undefined;
  for (const group of model.groups) {
    for (const entry of groupEntries(group)) {
      const target = entryPath(entry);
      if (
        (path === target || path.startsWith(`${target}/`)) &&
        target.length > (best?.length ?? 0)
      ) {
        best = { key: entryKey(entry), length: target.length };
      }
    }
  }
  if (best !== undefined) return best.key;
  if (TICKET_PATH.test(pathname) && ticketGroupId != null) {
    for (const group of model.groups) {
      for (const entry of groupEntries(group)) {
        if (
          entry.kind === "queue" &&
          entry.queue.kind === "group" &&
          (entry.queue.groupId ?? entry.queue.id) === ticketGroupId
        ) {
          return entryKey(entry);
        }
      }
    }
  }
  return undefined;
}

/** The group holding `key`, if any. */
export function groupOf(model: SidebarModel, key: string | undefined): SidebarGroupId | undefined {
  if (key === undefined) return undefined;
  return model.groups.find((group) => groupEntries(group).some((entry) => entryKey(entry) === key))
    ?.id;
}

/** Every page of the sidebar and of New ▾ (ids), for the access property test and RD-010. */
export function sidebarPageIds(model: SidebarModel): string[] {
  return [
    ...model.groups
      .flatMap(groupEntries)
      .flatMap((entry) => (entry.kind === "page" ? [entry.id] : [])),
    ...model.newMenu.map((entry) => entry.id),
  ];
}
