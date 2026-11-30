import type {
  ActionDefinition,
  ActionRun,
  Approval,
  ApprovalInboxItem,
  Connector,
  Me,
} from "../queries";

export const ISOLATE: ActionDefinition = {
  id: "endpoint.isolate",
  capability: "orchestration",
  title: "Isolate device",
  riskClass: "high",
  paramsSchema: {
    type: "object",
    properties: { deviceIds: { type: "array", items: { type: "string" } } },
    required: ["deviceIds"],
  },
  supportsDryRun: true,
  blastRadiusLimit: 5,
  connectorId: "defender-endpoint",
};

export const SCAN: ActionDefinition = {
  id: "endpoint.scan",
  capability: "orchestration",
  title: "Run antivirus scan",
  riskClass: "low",
  paramsSchema: {
    type: "object",
    properties: {
      deviceIds: { type: "array", items: { type: "string" }, title: "Devices" },
      full: { type: "boolean", title: "Full scan" },
    },
    required: ["deviceIds"],
  },
  supportsDryRun: true,
  blastRadiusLimit: 2,
  connectorId: "defender-endpoint",
};

export const DISABLE_NO_DRY_RUN: ActionDefinition = {
  id: "identity.disable_account",
  capability: "identity",
  title: "Disable account",
  riskClass: "critical",
  paramsSchema: {
    type: "object",
    properties: { userId: { type: "string" } },
    required: ["userId"],
  },
  supportsDryRun: false,
  blastRadiusLimit: null,
  connectorId: null,
};

export function run(overrides: Partial<ActionRun> = {}): ActionRun {
  return {
    id: "9a8b7c6d-5e4f-4a3b-8c2d-1e0f9a8b7c6d",
    actionId: "endpoint.isolate",
    ticketId: "SEC-INC-48213",
    params: { deviceIds: ["device:laptop-zh-0412"] },
    dryRun: false,
    targets: ["device:laptop-zh-0412"],
    status: "succeeded",
    requestedBy: "rkeller",
    approvedBy: null,
    idempotencyKey: "sec-inc-48213-isolate-1",
    result: null,
    createdAt: "2026-10-27T07:42:00Z",
    finishedAt: null,
    ...overrides,
  };
}

export function me(overrides: Partial<Me["user"]> = {}): Me {
  return {
    user: {
      id: "rkeller",
      displayName: "R. Keller",
      roles: ["analyst_l2"],
      groupIds: ["soc-l2"],
      ...overrides,
    },
    expiresAt: "2026-10-27T09:30:00Z",
    idleExpiresAt: "2026-10-27T08:05:00Z",
    stepUpAt: null,
  };
}

export function approval(overrides: Partial<Approval> = {}): Approval {
  return {
    id: "6f1c2b0e-1d2a-4c3b-9e8f-0a1b2c3d4e5f",
    subjectType: "ticket",
    subjectId: "FW-REQ-31402",
    step: 1,
    requestedBy: "rhuber",
    approverGroupId: "network-security",
    approverId: null,
    decision: null,
    note: "",
    decidedAt: null,
    ...overrides,
  };
}

/** Purge mail, as the mock Defender for Office connector describes it (enum with default). */
export const PURGE: ActionDefinition = {
  id: "mail.purge",
  capability: "detection",
  title: "Purge mail from mailboxes",
  riskClass: "high",
  paramsSchema: {
    type: "object",
    properties: {
      messageIds: {
        type: "array",
        items: { type: "string" },
        title: "Messageids",
        minItems: 1,
      },
      purgeType: {
        type: "string",
        enum: ["softDelete", "hardDelete"],
        default: "softDelete",
        title: "Purgetype",
      },
    },
    required: ["messageIds"],
  },
  supportsDryRun: true,
  blastRadiusLimit: 50,
  connectorId: "defender-office",
};

/** A firewall action with an optional (`anyOf` with null) field. */
export const UPDATE_POLICY: ActionDefinition = {
  id: "firewall.update_policy",
  capability: "firewall_policy",
  title: "Update firewall policy",
  riskClass: "high",
  paramsSchema: {
    type: "object",
    properties: {
      policyId: { type: "integer", title: "Policyid" },
      status: {
        anyOf: [{ type: "string", enum: ["enable", "disable"] }, { type: "null" }],
        default: null,
        title: "Status",
      },
      comment: { type: "string", title: "Comment" },
    },
    required: ["policyId", "comment"],
  },
  supportsDryRun: true,
  blastRadiusLimit: null,
  connectorId: "fortigate",
};

export const CONNECTORS: Connector[] = [
  {
    id: "defender-endpoint",
    product: "Microsoft Defender for Endpoint",
    capabilities: ["detection"],
    state: "ok",
    checkedAt: "2026-10-27T07:00:00Z",
  },
  {
    id: "defender-office",
    product: "Microsoft Defender for Office 365",
    capabilities: ["detection"],
    state: "ok",
    checkedAt: "2026-10-27T07:00:00Z",
  },
];

export function inboxItem(overrides: Partial<ApprovalInboxItem> = {}): ApprovalInboxItem {
  return {
    subjectType: "ticket",
    subjectId: "ACC-REQ-48258",
    approvalId: null,
    ticketId: "ACC-REQ-48258",
    ticketType: "access_request",
    title: "Payments Hub: release payments for Jana Meier",
    requestedBy: "jmeier",
    requesterName: "Jana Meier",
    requestedForId: "jmeier",
    requestedForName: "Jana Meier",
    requestedAt: "2026-10-29T14:45:00Z",
    riskClass: "medium",
    entitlement: { id: "payments-release", name: "Payments release", kind: "application_role" },
    firewallRule: null,
    action: null,
    access: null,
    step: 2,
    stepsTotal: 2,
    steps: [
      {
        step: 1,
        label: "line_manager",
        status: "approved",
        decidedAt: "2026-10-30T08:15:00Z",
        approverId: "droth",
        approverName: "D. Roth",
      },
      { step: 2, label: "service_owner", status: "pending", decidedAt: null, approverId: null },
    ],
    rule: "routed_access_request",
    sodConflicts: [
      { entitlementId: "payments-release", conflictsWith: "payments-entry", heldSince: null },
    ],
    ...overrides,
  };
}

export const RUN_INBOX_ITEM = inboxItem({
  subjectType: "action_run",
  subjectId: "9a8b7c6d-5e4f-4a3b-8c2d-1e0f9a8b7c6d",
  approvalId: "33333333-3333-4333-8333-333333333333",
  ticketId: "SEC-INC-48213",
  ticketType: "incident",
  title: "Malware contained on LAPTOP-ZH-0412",
  requestedBy: "rkeller",
  requesterName: "R. Keller",
  requestedForId: null,
  requestedForName: null,
  riskClass: "high",
  entitlement: null,
  action: { actionId: "mail.purge", title: "Purge mail from mailboxes", targetCount: 2 },
  step: 1,
  stepsTotal: 1,
  steps: [
    { step: 1, label: "senior_analyst", status: "pending", decidedAt: null, approverId: null },
  ],
  rule: "action_one_approval",
  sodConflicts: [],
});
