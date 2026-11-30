import { operations } from "@vibesoar/contracts-ts";
import { http, HttpResponse, type HttpHandler } from "msw";

import { allows, hasBusinessRole } from "../policy";

export const DEMO_USERS = [
  "avogel",
  "rkeller",
  "pfrei",
  "msteiner",
  "auditor1",
  "admin1",
  "jmeier",
] as const;
export type DemoUser = (typeof DEMO_USERS)[number];

export interface Persona {
  id: DemoUser;
  displayName: string;
  /** The active roles (pfrei with her SOC lead role switched on, REDESIGN_BACKLOG section 2). */
  roles: string[];
  groupIds: string[];
}

export const PERSONAS: Readonly<Record<DemoUser, Persona>> = {
  avogel: { id: "avogel", displayName: "A. Vogel", roles: ["analyst_l1"], groupIds: ["soc-l1"] },
  rkeller: {
    id: "rkeller",
    displayName: "R. Keller",
    roles: ["employee", "analyst_l2"],
    groupIds: ["soc-l2", "malware-analysis"],
  },
  pfrei: {
    id: "pfrei",
    displayName: "P. Frei",
    roles: ["analyst_l2", "incident_responder", "soc_lead"],
    groupIds: ["soc-l2", "soc-leads", "insider-risk"],
  },
  msteiner: {
    id: "msteiner",
    displayName: "M. Steiner",
    roles: ["approver"],
    groupIds: ["network-security"],
  },
  auditor1: {
    id: "auditor1",
    displayName: "Internal Auditor",
    roles: ["auditor"],
    groupIds: ["internal-audit"],
  },
  admin1: {
    id: "admin1",
    displayName: "Platform Admin",
    roles: ["platform_admin"],
    groupIds: ["platform"],
  },
  jmeier: { id: "jmeier", displayName: "Jana Meier", roles: ["employee"], groupIds: ["finance"] },
};

const TEAMS = [
  { id: "soc-l1", name: "SOC L1", capability: "detection", topic: "detection_response" },
  { id: "soc-l2", name: "SOC L2", capability: "detection", topic: "detection_response" },
  { id: "soc-leads", name: "SOC Leads", capability: "orchestration", topic: "detection_response" },
  { id: "insider-risk", name: "Insider Risk", capability: "ueba", topic: "detection_response" },
  {
    id: "malware-analysis",
    name: "Malware Analysis",
    capability: "sandbox",
    topic: "detection_response",
  },
  {
    id: "network-security",
    name: "Network Security",
    capability: "firewall_policy",
    topic: "network_firewall",
  },
] as const;

type Json = Record<string, unknown>;

const MINUTE = 60_000;
const HOUR = 60 * MINUTE;
const DAY = 24 * HOUR;

interface Item {
  id: string;
  type: string;
  title: string;
  state: string;
  priority: string;
  classification: string;
  group: string;
  assignee: string | null;
  /** Minutes until the open SLA clock is due (negative: breached); null: met. */
  due: number | null;
}

/** The work items of the demo world that Home lists (a subset of the seed). */
const ITEMS: readonly Item[] = [
  {
    id: "SEC-INC-48243",
    type: "incident",
    title: "DDoS against the e-banking login",
    state: "eradication",
    priority: "critical",
    classification: "confidential",
    group: "soc-l2",
    assignee: "rkeller",
    due: -70,
  },
  {
    id: "SEC-INC-48240",
    type: "incident",
    title: "Beacon to cdn-telemetry.example from PAY-ZH-T-APP01",
    state: "in_progress",
    priority: "high",
    classification: "confidential",
    group: "soc-l2",
    assignee: null,
    due: 42,
  },
  {
    id: "SEC-INC-48213",
    type: "incident",
    title: "Malware contained on LAPTOP-ZH-0412",
    state: "contained",
    priority: "high",
    classification: "confidential",
    group: "soc-l2",
    assignee: "rkeller",
    due: null,
  },
  {
    id: "SEC-INC-48226",
    type: "incident",
    title: "Supplier VPN account used from a new country",
    state: "in_progress",
    priority: "medium",
    classification: "cid",
    group: "soc-l2",
    assignee: null,
    due: 305,
  },
  {
    id: "SEC-HUN-48222",
    type: "threat_hunt",
    title: "Hunt: 7-Zip CVE-2025-0411 exploitation fleet-wide",
    state: "open",
    priority: "medium",
    classification: "internal",
    group: "soc-l2",
    assignee: "rkeller",
    due: 2 * 24 * 60 + 30,
  },
  {
    id: "SEC-PRB-48241",
    type: "problem",
    title: "Proxy lets uncategorised domains through",
    state: "open",
    priority: "low",
    classification: "internal",
    group: "soc-l2",
    assignee: "pfrei",
    due: 9 * 24 * 60,
  },
  {
    id: "SEC-VUL-48236",
    type: "vulnerability",
    title: "7-Zip before 24.09 on Finance clients",
    state: "in_progress",
    priority: "high",
    classification: "internal",
    group: "soc-l2",
    assignee: "rkeller",
    due: 6 * 60,
  },
  {
    id: "SEC-INC-48244",
    type: "incident",
    title: "Password spray against the VPN from 198.51.100.10",
    state: "in_progress",
    priority: "medium",
    classification: "internal",
    group: "soc-l1",
    assignee: "avogel",
    due: 95,
  },
  {
    id: "SEC-INC-48245",
    type: "incident",
    title: "Phishing mail reported by J. Meier",
    state: "new",
    priority: "low",
    classification: "internal",
    group: "soc-l1",
    assignee: null,
    due: 25,
  },
  {
    id: "SEC-INC-48246",
    type: "incident",
    title: "Impossible travel for a Finance user",
    state: "in_progress",
    priority: "medium",
    classification: "cid",
    group: "insider-risk",
    assignee: "pfrei",
    due: 180,
  },
  {
    id: "SEC-INC-48250",
    type: "incident",
    title: "Sandbox verdict: macro dropper in the invoice ZIP",
    state: "in_progress",
    priority: "high",
    classification: "confidential",
    group: "malware-analysis",
    assignee: null,
    due: 150,
  },
  {
    id: "FW-RCT-31460",
    type: "rule_recertification",
    title: "Recertify rule #88 Office-Clients to Srv-Finance",
    state: "open",
    priority: "high",
    classification: "confidential",
    group: "network-security",
    assignee: "msteiner",
    due: 2 * 24 * 60,
  },
  {
    id: "FW-CHG-31455",
    type: "firewall_change",
    title: "Allow the Srv-Finance backup to the DR site",
    state: "waiting_for_approval",
    priority: "medium",
    classification: "internal",
    group: "network-security",
    assignee: null,
    due: 26 * 60,
  },
];

const iso = (ms: number) => new Date(ms).toISOString();

function ticketOf(item: Item, now: number): Json {
  const base = (operations.listQueueTickets?.response as { items: Json[] }).items[0] ?? {};
  const sla =
    item.due === null
      ? [{ name: "response", dueAt: iso(now - 3 * HOUR), metAt: iso(now - 4 * HOUR) }]
      : [
          {
            name: item.type === "incident" ? "containment" : "resolution",
            dueAt: iso(now + item.due * MINUTE),
            metAt: null,
            breached: item.due < 0,
          },
        ];
  return {
    ...base,
    id: item.id,
    type: item.type,
    title: item.title,
    state: item.state,
    priority: item.priority,
    classification: item.classification,
    cidFields: [],
    assignmentGroupId: item.group,
    assigneeId: item.assignee,
    createdAt: iso(now - DAY),
    updatedAt: iso(now - HOUR),
    sla,
  };
}

const openDue = (item: Item) => item.due ?? Number.MAX_SAFE_INTEGER;

/** The SLA counts of a team queue, as the queues API computes them (at risk: 60 min). */
function slaCounts(items: readonly Item[]) {
  return {
    breached: items.filter((item) => item.due !== null && item.due < 0).length,
    atRisk: items.filter((item) => item.due !== null && item.due >= 0 && item.due <= 60).length,
  };
}

const personal = (id: string, name: string, kind: string, count: number): Json => ({
  id,
  name,
  kind,
  capability: null,
  groupId: null,
  topic: null,
  count,
});

/** The approvals inbox: one decision for approver roles, nothing for anyone else. */
function inbox(persona: Persona): Json {
  const decides =
    allows(persona.roles, "action_run.decide") || allows(persona.roles, "access_session.decide");
  const item = (operations.listApprovalInbox?.response as { items: Json[] }).items[0] ?? {};
  const items = decides
    ? [
        persona.roles.includes("approver")
          ? item
          : {
              ...item,
              title: "Isolate PAY-ZH-T-APP01",
              requestedBy: "pfrei",
              requesterName: "P. Frei",
            },
      ]
    : [];
  return { items, nextCursor: null, total: items.length };
}

/** What `GET /queues` lists for the persona (KN-011, see menu.test.ts `serverQueues`). */
export function queuesOf(persona: Persona): Json[] {
  const { roles } = persona;
  const reads = allows(roles, "ticket.read");
  const business = hasBusinessRole(roles);
  const queues: Json[] = [];
  const mine = ITEMS.filter((item) => item.assignee === persona.id);
  if (reads && business)
    queues.push(personal("mine", "Assigned to me", "assigned_to_me", mine.length));
  if (allows(roles, "ticket.decide")) {
    const waiting = (inbox(persona).items as unknown[]).length;
    queues.push(personal("approvals", "Approvals", "approvals", waiting));
  }
  if (reads) {
    queues.push(personal("involved", "Involving me", "involved", 3));
    queues.push(personal("requested_by_me", "Requested by me", "requested_by_me", 1));
  }
  if (reads && !(roles.length === 1 && roles[0] === "auditor")) {
    queues.push(personal("watching", "Watching", "watching", 2));
  }
  if (reads && business) {
    const all = roles.includes("auditor");
    for (const team of TEAMS) {
      if (!all && !persona.groupIds.includes(team.id)) continue;
      const items = ITEMS.filter((item) => item.group === team.id);
      queues.push({
        id: team.id,
        name: team.name,
        kind: "group",
        capability: team.capability,
        groupId: team.id,
        topic: team.topic,
        count: items.length,
        slaCounts: slaCounts(items),
      });
    }
  }
  return queues;
}

function regimes(): Json[] {
  const finma = (operations.listReportingRegimes?.response as Json[])[0] ?? {};
  return [
    finma,
    {
      id: "isg",
      name: "Swiss ISG cyber attack report to BACS",
      authority: "BACS",
      criteria: [{ id: "critical", description: "Attack on a critical infrastructure." }],
      deadlines: [
        {
          id: "report",
          name: "Report",
          offsets: [{ anchor: "discovered", amount: 24, unit: "hours" }],
        },
      ],
    },
    {
      id: "dora",
      name: "DORA major ICT-related incident",
      authority: "EU subsidiary NCA",
      criteria: [{ id: "major", description: "Major ICT-related incident." }],
      deadlines: [
        {
          id: "initial",
          name: "Initial notification",
          offsets: [{ anchor: "classified", amount: 4, unit: "hours" }],
        },
      ],
    },
  ];
}

function deadlines(now: number): Json[] {
  return [
    { ticketId: "SEC-INC-48213", regimeId: "finma", ruleId: "full", dueAt: iso(now - 70 * MINUTE) },
    {
      ticketId: "SEC-INC-48213",
      regimeId: "finma",
      ruleId: "initial",
      dueAt: iso(now - 2 * DAY + 70 * MINUTE),
      metAt: iso(now - 2 * DAY),
    },
    {
      ticketId: "SEC-INC-48213",
      regimeId: "isg",
      ruleId: "report",
      dueAt: iso(now - 2 * DAY + 70 * MINUTE),
      metAt: iso(now - 2 * DAY + 30 * MINUTE),
    },
  ];
}

function handovers(now: number): Json {
  const base = (operations.listShiftHandovers?.response as { items: Json[] }).items[0] ?? {};
  const shiftEnd = now - 3 * HOUR;
  return {
    items: [
      {
        ...base,
        shiftStart: iso(shiftEnd - 8 * HOUR),
        shiftEnd: iso(shiftEnd),
        createdAt: iso(shiftEnd - 5 * MINUTE),
        acknowledgedBy: "rkeller",
        acknowledgedAt: iso(shiftEnd + 4 * MINUTE),
      },
    ],
    nextCursor: null,
  };
}

const DIRECTORY = Object.values(PERSONAS).map((persona) => ({
  id: persona.id,
  displayName: persona.displayName,
}));

/**
 * The demo world as Home sees it (RD-012), per demo user: what `GET /me`, the queues, the
 * approvals inbox, the latest handover and the reporting deadlines answer for that person,
 * following the APIs' rules (the same as menu.test.ts's `serverQueues`). Times are relative
 * to `now`, so SLA clocks look as in the mockup ("−1 h 10", "0 h 42").
 *
 * Used by the Vitest per demo user and by the dev preview (./preview, Vite dev only, never
 * in the build). Everything is the fictional Example Privatbank AG world: `.example`
 * domains and documentation IP ranges only.
 *
 * The handlers of the persona's world. `base` is the API origin ("" in the browser, the
 * jsdom origin in tests).
 */
export function worldHandlers(persona: Persona, now: number, base = ""): HttpHandler[] {
  const api = (path: string) => `${base}/api/v1${path}`;
  const session = operations.getMe?.response as Json;
  return [
    http.get(api("/me"), () =>
      HttpResponse.json({
        ...session,
        user: {
          id: persona.id,
          displayName: persona.displayName,
          roles: persona.roles,
          groupIds: persona.groupIds,
        },
      }),
    ),
    http.get(api("/users"), () => HttpResponse.json({ items: DIRECTORY, nextCursor: null })),
    http.get(api("/queues"), () => HttpResponse.json(queuesOf(persona))),
    http.get(api("/queues/:queueId/tickets"), ({ params, request }) => {
      const queueId = String(params.queueId);
      const limit = Number(new URL(request.url).searchParams.get("limit") ?? "50");
      const items = ITEMS.filter((item) =>
        queueId === "mine" ? item.assignee === persona.id : item.group === queueId,
      )
        .slice()
        .sort((a, b) => openDue(a) - openDue(b))
        .slice(0, limit)
        .map((item) => ticketOf(item, now));
      return HttpResponse.json({ items, nextCursor: null });
    }),
    http.get(api("/approvals/inbox"), () => HttpResponse.json(inbox(persona))),
    http.get(api("/shift-handovers"), () => HttpResponse.json(handovers(now))),
    http.get(api("/reporting/regimes"), () => HttpResponse.json(regimes())),
    http.get(api("/reporting/deadlines"), () => HttpResponse.json(deadlines(now))),
  ];
}
