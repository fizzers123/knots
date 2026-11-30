import { schemas } from "@vibesoar/contracts-ts";
import { http, HttpResponse } from "msw";

import { fileServer, laptop, ticketServices } from "../../inventory/test/fixtures";
import { apiUrl, server } from "../../shell/test/server";
import type { ActionDefinition, ConnectorStatus, ContextSection, Ticket, Workflow } from "../types";

/**
 * Test data for SEC-INC-48213 in the shape the enrichment pipeline stores (VS-021,
 * apps/worker/.../enrichment/README.md). The contract's shared fixtures carry only one
 * section and one workflow, so the ticket tests serve these instead. Everything is
 * fictional: documentation IP ranges and .example domains only.
 */
export const TICKET_ID = "SEC-INC-48213";
/** The value the API puts in place of masked client data (vibesoar_policy.CID_MASK). The
 * app never reads it: it reads `maskedFields` (AN-079); the tests serve it to prove that. */
export const CID_MASK = "[CID masked]";
const FETCHED = "2026-10-27T07:44:00Z";

export const ticket: Ticket = schemas.GetTicketResponse.parse({
  id: TICKET_ID,
  type: "incident",
  title: "Malware contained on LAPTOP-ZH-0412",
  descriptionMd: "Credential stealer reached C2 `203.0.113.47` through the proxy.",
  state: "contained",
  priority: "high",
  classification: "confidential",
  cidFields: [],
  assignmentGroupId: "soc-l2",
  assigneeId: "rkeller",
  requesterId: null,
  parentId: null,
  createdAt: "2026-10-27T07:42:00Z",
  updatedAt: "2026-10-27T08:05:00Z",
  slaPolicyId: "incident-high",
  sla: [
    {
      name: "containment",
      dueAt: "2026-10-27T08:42:00Z",
      metAt: "2026-10-27T07:43:00Z",
      breached: false,
    },
    { name: "resolution", dueAt: "2099-10-30T07:42:00Z", metAt: null, breached: false },
  ],
});

/** Four workflows of packages/contracts/workflows.py (incident, request, task, report). */
export const workflows: Workflow[] = schemas.ListWorkflowsResponse.parse([
  {
    id: "incident",
    ticketTypes: ["incident"],
    initialState: "new",
    states: ["new", "in_progress", "contained", "eradication", "recovery", "resolved"],
    transitions: [
      { fromState: "new", toState: "in_progress" },
      { fromState: "in_progress", toState: "contained" },
      { fromState: "contained", toState: "eradication" },
      { fromState: "eradication", toState: "recovery" },
      { fromState: "recovery", toState: "resolved" },
      { fromState: "in_progress", toState: "resolved" },
      { fromState: "resolved", toState: "in_progress" },
    ],
    closedStates: ["resolved"],
  },
  {
    id: "request",
    ticketTypes: [
      "firewall_change",
      "firewall_request",
      "rule_recertification",
      "access_request",
      "joiner",
      "mover",
      "leaver",
      "access_review",
      "service_request",
    ],
    initialState: "open",
    states: ["open", "waiting_for_approval", "approved", "rejected", "implemented", "closed"],
    transitions: [
      { fromState: "open", toState: "waiting_for_approval" },
      { fromState: "waiting_for_approval", toState: "approved" },
      { fromState: "approved", toState: "implemented" },
      { fromState: "implemented", toState: "closed" },
      { fromState: "waiting_for_approval", toState: "rejected" },
      { fromState: "rejected", toState: "closed" },
      { fromState: "open", toState: "closed" },
    ],
    closedStates: ["rejected", "closed"],
  },
  {
    id: "task",
    ticketTypes: ["threat_hunt", "problem", "vulnerability"],
    initialState: "open",
    states: ["open", "in_progress", "resolved", "closed"],
    transitions: [
      { fromState: "open", toState: "in_progress" },
      { fromState: "in_progress", toState: "resolved" },
      { fromState: "resolved", toState: "closed" },
      { fromState: "resolved", toState: "in_progress" },
    ],
    closedStates: ["resolved", "closed"],
  },
  {
    id: "security_report",
    ticketTypes: ["security_report"],
    initialState: "new",
    states: ["new", "triage", "converted", "closed"],
    transitions: [
      { fromState: "new", toState: "triage" },
      { fromState: "triage", toState: "converted" },
      { fromState: "triage", toState: "closed" },
      { fromState: "new", toState: "closed" },
    ],
    closedStates: ["converted", "closed"],
  },
]);

const ZIP_SHA = "3b7d1e9a5c2f8046b1d7e3a9c5f2086b4d1e7a3c9f5b2068d4a1e7c3b9f50261";
const EXE_SHA = "e4a92c7f1b5d3086a2e4c9f71b5d3a08e6c2a4f9d1b7e305c8a2e6f4d0b9c713";
const MAIL = "mail:7f3c2a91-4b6e-4d1a-9c55-2e8f0b6d4a13";

function source(connectorId: string, status = "ok") {
  return { connectorId, status, fetchedAt: FETCHED, message: null };
}

export const sections: ContextSection[] = schemas.GetTicketContextResponse.parse([
  {
    kind: "endpoint",
    status: "ok",
    source: "defender-endpoint",
    fetchedAt: FETCHED,
    data: {
      sources: [source("defender-endpoint")],
      notFound: [],
      devices: [
        {
          deviceId: "device:laptop-zh-0412",
          isolated: true,
          riskScore: "High",
          machine: {
            id: "4f1c9e7a2b6d8035c1e4a9f70b2d6c8e1a3f5b79",
            computerDnsName: "laptop-zh-0412.corp.privatbank.example",
            osPlatform: "Windows11",
            osVersion: "10.0.22631",
            lastIpAddress: "192.0.2.45",
            rbacGroupName: "ZH-Clients",
            loggedOnUsers: [{ accountName: "jmeier", domainName: "PRIVATBANK" }],
          },
          alerts: [
            {
              id: "da638650000000000001",
              title: "Information stealing malware communicating with a known C2 server",
              severity: "High",
              status: "New",
              category: "CredentialAccess",
              alertCreationTime: "2026-10-27T07:38:00Z",
              mitreTechniques: ["T1566.001", "T1553.005", "T1555.003", "T1071.001"],
              relatedUser: { userName: "jmeier", domainName: "PRIVATBANK" },
            },
          ],
          machineActions: [
            {
              id: "ma-auto-0001",
              type: "Isolate",
              status: "Succeeded",
              requestor: "Automated investigation",
              creationDateTimeUtc: "2026-10-27T07:39:00Z",
            },
          ],
          timeline: [
            {
              timestamp: "2026-10-27T07:31:40Z",
              actionType: "FileCreated",
              fileName: "Rechnung_2026-10.pdf.exe",
            },
            {
              timestamp: "2026-10-27T07:37:10Z",
              actionType: "ConnectionSuccess",
              remoteIp: "203.0.113.47",
            },
          ],
        },
      ],
    },
  },
  {
    kind: "network",
    status: "ok",
    source: "fortigate",
    fetchedAt: FETCHED,
    data: {
      sources: [source("fortinac"), source("fortigate")],
      nac: [
        {
          deviceId: "device:laptop-zh-0412",
          zoneId: "zone:office-clients",
          vlan: 20,
          quarantined: false,
          ipAddress: "192.0.2.45",
          host: { hostName: "LAPTOP-ZH-0412", posture: "Compliant" },
        },
      ],
      indicatorTraffic: [
        {
          srcIp: "198.51.100.10",
          srcDeviceId: null,
          dstIp: "203.0.113.47",
          indicatorId: "ip:203.0.113.47",
          dstPort: 443,
          app: "HTTPS",
          policyId: 40,
          action: "accept",
          sessions: 1,
          lastSeen: "2026-10-27T07:38:06",
        },
      ],
      paths: [
        {
          deviceId: "device:laptop-zh-0412",
          srcIp: "192.0.2.45",
          dstIp: "198.51.100.20",
          dstPort: 445,
          app: "SMB",
          policyId: 88,
          action: "accept",
          sessions: 4,
          lastSeen: "2026-10-27T07:36:00",
          ruleId: "firewall_rule:fw-zh-01-88",
        },
        {
          deviceId: "device:laptop-zh-0412",
          srcIp: "192.0.2.45",
          dstIp: "198.51.100.10",
          dstPort: 8080,
          app: "HTTPS",
          policyId: 12,
          action: "accept",
          sessions: 9,
          lastSeen: "2026-10-27T07:37:00",
          ruleId: "firewall_rule:fw-zh-01-12",
        },
      ],
      rules: [
        {
          entityId: "firewall_rule:fw-zh-01-12",
          policyId: 12,
          name: "Office-Clients-to-Proxy",
          firewall: "fw-zh-01",
          srcZones: ["Office-Clients"],
          dstZones: ["DMZ-Proxy"],
          sources: ["Office-Clients-Net"],
          destinations: ["Proxy-ZH"],
          services: ["PROXY"],
          action: "accept",
          hitCount: 120344,
          comments: "Web access only through the proxy",
          provenance: {
            requestTicketId: null,
            businessOwnerId: null,
            technicalOwnerGroupId: "network-security",
            reason: "Baseline policy",
          },
          provenanceLink: null,
          orphaned: true,
          paths: [1],
        },
        {
          entityId: "firewall_rule:fw-zh-01-88",
          policyId: 88,
          name: "Office-Clients-to-Srv-Finance-SMB",
          firewall: "fw-zh-01",
          srcZones: ["Office-Clients"],
          dstZones: ["Srv-Finance"],
          sources: ["Office-Clients-Net"],
          destinations: ["FS-ZH01"],
          services: ["SMB"],
          action: "accept",
          hitCount: 5821,
          lastHit: "2026-10-27T07:36:00Z",
          comments: "FW-REQ-31402: Finance only. Opened to all clients until FSSO is live.",
          provenance: {
            requestTicketId: "FW-REQ-31402",
            businessOwnerId: "msteiner",
            technicalOwnerGroupId: "network-security",
            reason:
              "Finance staff need SMB access to FS-ZH01. Temporarily opened to all office clients until FSSO is live.",
            nextReviewAt: "2023-03-14T09:12:00Z",
          },
          provenanceLink: {
            objectId: "firewall_rule:fw-zh-01-88",
            requestTicketId: "FW-REQ-31402",
          },
          orphaned: false,
          paths: [0],
        },
      ],
      devicesWithoutIp: [],
    },
  },
  {
    kind: "email",
    status: "ok",
    source: "defender-office",
    fetchedAt: FETCHED,
    data: {
      sources: [source("defender-office")],
      notFound: [],
      messages: [
        {
          mailId: MAIL,
          message: {
            networkMessageId: "7f3c2a91-4b6e-4d1a-9c55-2e8f0b6d4a13",
            senderFromAddress: "billing@invoices-portal.example",
            recipientEmailAddress: "jmeier@privatbank.example",
            subject: "Offene Rechnung 2026-10 / Outstanding invoice",
            receivedDateTime: "2026-10-27T07:31:00Z",
            deliveryAction: "Delivered",
            latestDeliveryLocation: "Inbox",
            authentication: { spf: "pass", dkim: "none", dmarc: "fail" },
            attachments: [{ fileName: "Rechnung_2026-10.zip", sha256: ZIP_SHA }],
          },
        },
      ],
      campaign: [
        {
          mailId: MAIL,
          sender: "billing@invoices-portal.example",
          recipient: "jmeier@privatbank.example",
          subject: "Offene Rechnung 2026-10 / Outstanding invoice",
          receivedDateTime: "2026-10-27T07:31:00Z",
          deliveryAction: "Delivered",
          latestDeliveryLocation: "Inbox",
          onThisTicket: true,
        },
        {
          mailId: "mail:c2e95b17-8d3a-4f60-b1e4-7a9d2c5f8e30",
          sender: "billing@invoices-portal.example",
          recipient: "tmuster@privatbank.example",
          subject: "Offene Rechnung 2026-10 / Outstanding invoice",
          receivedDateTime: "2026-10-27T07:31:05Z",
          deliveryAction: "Delivered",
          latestDeliveryLocation: "Inbox",
          onThisTicket: false,
        },
      ],
    },
  },
  {
    kind: "sandbox",
    status: "ok",
    source: "anyrun",
    fetchedAt: FETCHED,
    data: {
      sources: [source("anyrun")],
      verdict: "malicious",
      notAnalysed: [],
      reports: [
        {
          fileId: `file:${ZIP_SHA}`,
          sha256: ZIP_SHA,
          report: {
            verdict: "malicious",
            score: 100,
            threatName: "VaultLeech Stealer",
            environment: "win11-x64",
            completedAt: "2026-10-27T07:41:00Z",
            mainObject: { filename: "Rechnung_2026-10.zip", sha256: ZIP_SHA, type: "zip" },
            tags: ["stealer", "cve-2025-0411"],
            mitre: [{ id: "T1566.001", name: "Spearphishing Attachment" }],
            droppedFiles: [{ filename: "Rechnung_2026-10.pdf.exe", sha256: EXE_SHA }],
            network: {
              dns: [{ domain: "update-check.example", ip: "203.0.113.47" }],
              connections: [{ ip: "203.0.113.47", port: 443, protocol: "https" }],
            },
          },
        },
      ],
    },
  },
  {
    kind: "identity_risk",
    status: "ok",
    source: "entra-id",
    fetchedAt: FETCHED,
    data: {
      sources: [source("entra-id")],
      riskLevel: "high",
      notFound: [],
      users: [
        {
          userId: "user:jmeier",
          riskLevel: "high",
          riskState: "atRisk",
          user: {
            displayName: "Jana Meier",
            userPrincipalName: "jmeier@privatbank.example",
            department: "Finance ZH",
          },
          risk: { riskDetail: "leakedCredentials" },
          riskySignIns: 1,
          signIns: [
            {
              id: "si-0001",
              createdDateTime: "2026-10-27T07:58:00Z",
              appDisplayName: "Office 365 Exchange Online",
              ipAddress: "203.0.113.88",
              location: { city: "Unknown" },
              status: { errorCode: 50126 },
              riskLevelDuringSignIn: "high",
            },
          ],
        },
      ],
    },
  },
  {
    kind: "vulnerabilities",
    status: "degraded",
    source: "tenable",
    fetchedAt: FETCHED,
    message: "tenable: no answer within 12 s",
    data: {
      sources: [source("tenable", "degraded")],
      summary: { critical: 0, high: 1, medium: 0, low: 0, info: 0 },
      exploitable: 1,
      notFound: [],
      devices: [
        {
          deviceId: "device:laptop-zh-0412",
          findings: [
            {
              pluginId: 214185,
              pluginName: "7-Zip < 24.09 Mark-of-the-Web Bypass (CVE-2025-0411)",
              cve: ["CVE-2025-0411"],
              entityId: "vulnerability:cve-2025-0411",
              installedVersion: "24.07",
              fixedVersion: "24.09",
              severity: "high",
              vpr: 8.4,
              exploitAvailable: true,
              lastFound: "2026-10-20T02:14:00Z",
            },
          ],
        },
      ],
    },
  },
  {
    kind: "access",
    status: "ok",
    source: "active-directory",
    fetchedAt: FETCHED,
    data: {
      sources: [source("active-directory")],
      notFound: [],
      users: [
        {
          userId: "user:jmeier",
          account: {
            displayName: "Jana Meier",
            department: "Finance ZH",
            title: "Client Advisor",
            enabled: true,
          },
          groups: [
            {
              groupId: "group:gg-client-advisory",
              groupName: "GG-Client-Advisory",
              grantedByRequestId: "ACC-JNR-20117",
              provenanceLink: {
                objectId: "group:gg-client-advisory",
                requestTicketId: "ACC-JNR-20117",
              },
              orphaned: false,
            },
            {
              groupId: "group:gg-legacy-share",
              groupName: "GG-Legacy-Share",
              grantedByRequestId: null,
              provenanceLink: null,
              orphaned: true,
            },
          ],
          resources: [
            {
              resourceId: "share:fs-zh01-finance",
              name: "FS-ZH01 Finance",
              rights: "read",
              viaGroupId: "group:gg-legacy-share",
              grantedByRequestId: null,
              provenanceLink: null,
              dataOwnerId: "msteiner",
            },
          ],
        },
      ],
    },
  },
]);

export const connectors: ConnectorStatus[] = schemas.ListConnectorsResponse.parse([
  {
    id: "defender-endpoint",
    product: "Microsoft Defender for Endpoint",
    capabilities: ["detection"],
    state: "ok",
    checkedAt: FETCHED,
  },
  {
    id: "tenable",
    product: "Tenable",
    capabilities: ["detection"],
    state: "circuit_open",
    checkedAt: FETCHED,
    message: "3 timeouts in 60 s",
  },
]);

function action(id: string, title: string, riskClass: string): unknown {
  return {
    id,
    capability: "orchestration",
    title,
    riskClass,
    paramsSchema: { type: "object" },
    supportsDryRun: true,
  };
}

export const actions: ActionDefinition[] = schemas.ListActionsResponse.parse([
  action("endpoint.isolate", "Isolate device", "high"),
  action("firewall.block_ip", "Block IP on the firewall", "medium"),
  action("endpoint.block_ioc", "Block file hash", "medium"),
  action("mail.purge", "Purge mails", "medium"),
  action("entra.revoke_sessions", "Revoke sign-in sessions", "medium"),
]);

export const childTicket: Ticket = schemas.GetTicketResponse.parse({
  ...ticket,
  id: "SEC-VUL-48230",
  type: "vulnerability",
  title: "Update 7-Zip on Zurich clients",
  state: "open",
  parentId: TICKET_ID,
  sla: [],
});

/**
 * Serves the full SEC-INC-48213 story; the contract fixtures answer everything else. The
 * team's people come by name (display names instead of logins); the description preview
 * is the server's rendering, here the text in a paragraph.
 */
export function serveTicketStory(overrides: { ticket?: Ticket; sections?: unknown } = {}) {
  const current = overrides.ticket ?? ticket;
  server.use(
    http.get(apiUrl(`/tickets/${current.id}`), () => HttpResponse.json(current)),
    http.get(apiUrl(`/tickets/${current.id}/context`), () =>
      HttpResponse.json((overrides.sections ?? sections) as never),
    ),
    http.get(apiUrl(`/tickets/${current.id}/children`), () =>
      HttpResponse.json([current, childTicket]),
    ),
    http.get(apiUrl("/workflows"), () => HttpResponse.json(workflows)),
    http.get(apiUrl("/connectors"), () => HttpResponse.json(connectors)),
    http.get(apiUrl("/actions"), () => HttpResponse.json(actions)),
    http.get(apiUrl(`/tickets/${current.id}/services`), () =>
      HttpResponse.json(ticketServices(current.id, [laptop, fileServer])),
    ),
    http.get(apiUrl("/users"), () => HttpResponse.json({ items: teamMembers, total: 3 })),
    http.post(apiUrl("/markdown/preview"), async ({ request }) => {
      const { textMd } = (await request.json()) as { textMd: string };
      const escaped = textMd.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
      return HttpResponse.json({ html: `<p>${escaped}</p>` });
    }),
  );
}

export const teamMembers = [
  { id: "rkeller", displayName: "R. Keller" },
  { id: "lmarti", displayName: "L. Marti" },
  { id: "jmeier", displayName: "Jana Meier" },
];
