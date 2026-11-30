import { http, HttpResponse, type JsonBodyType } from "msw";

import { apiError } from "../../findings/test/helpers";
import { apiUrl, server } from "../../shell/test/server";

/**
 * Test data of the insider case pages (AN-025): the demo case about SEC-INC-48198's subject
 * (`u10227`), as the API answers it to a reader without a reveal (pseudonymised), plus the
 * one answer that names the subject (`getCaseSubject`, for a reveal holder). Every person,
 * host and domain is fictional (`.example`).
 */
export const CASE_ID = "SEC-ITP-48401";
export const TRIGGER_ID = "SEC-INC-48198";
export const PSEUDONYM = { id: "psn-3f9a1c7e5b2d4068", label: "Subject A" };
export const REVEAL_ID = "6f1d2c3b-4a5e-4f60-8b7a-9c0d1e2f3a41";
export const SECOND_REVEAL_ID = "9c4a5f6e-7d81-4293-9eab-2f3a4b5c6d74";
export const COLLECTION_ID = "7a2e3d4c-5b6f-4071-9c8b-0d1e2f3a4b52";
export const EXTENSION_ID = "8b3f4e5d-6c70-4182-8d9c-1e2f3a4b5c63";

/** Every name of the subject the directory knows (AN-022's `SUBJECT_ALIASES`). */
export const SUBJECT_ALIASES = [
  "u10227",
  "u10227@privatbank.example",
  "Demo Employee C",
  "Demo Employee C (u10227)",
  "user:u10227",
  "LAPTOP-ZH-0322",
  "laptop-zh-0322.corp.privatbank.example",
];

export const REASON =
  "HR needs to know whether the DLP alert matches its open referral of the same person.";

export function reveal(overrides: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    id: REVEAL_ID,
    ticketId: CASE_ID,
    requestedBy: "pfrei",
    requestedAt: "2026-11-02T08:00:00Z",
    reason: REASON,
    readers: ["irt2"],
    durationDays: 14,
    status: "requested",
    approvedBy: [],
    approvedAt: null,
    expiresAt: null,
    ...overrides,
  };
}

export const HR_APPROVED = { approvedBy: ["hbaer"] };
export const APPROVED = {
  status: "approved",
  approvedBy: ["hbaer", "ylang"],
  approvedAt: "2026-11-03T09:00:00Z",
  expiresAt: "2026-11-17T09:00:00Z",
};
export const EXPIRED = { ...APPROVED, status: "expired" };

export function collection(overrides: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    id: COLLECTION_ID,
    ticketId: CASE_ID,
    sources: ["exchange-mailbox"],
    windowStart: "2026-08-01T00:00:00Z",
    windowEnd: "2026-10-27T00:00:00Z",
    reason: "Review whether the client list was also mailed out before the USB copy.",
    requestedBy: "pfrei",
    requestedAt: "2026-11-02T08:00:00Z",
    status: "requested",
    decidedBy: null,
    decidedAt: null,
    ...overrides,
  };
}

export function extension(overrides: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    id: EXTENSION_ID,
    ticketId: CASE_ID,
    days: 30,
    reason: "HR's interview with Subject A is scheduled after the review date.",
    requestedBy: "pfrei",
    requestedAt: "2026-11-20T09:00:00Z",
    status: "requested",
    decidedBy: null,
    decidedAt: null,
    reviewAt: null,
    ...overrides,
  };
}

export const START_ID = "1d2e3f40-5a6b-4c7d-8e9f-0a1b2c3d4e51";

/** Legal's approval of a whistleblowing case's start (AN-044): no request text. */
export function startApproval(overrides: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    id: START_ID,
    ticketId: CASE_ID,
    requestedBy: "pfrei",
    requestedAt: "2026-11-02T08:00:00Z",
    status: "requested",
    decidedBy: null,
    decidedAt: null,
    note: null,
    ...overrides,
  };
}

export const WHISTLEBLOWING_TRIGGER = {
  kind: "whistleblowing_report",
  reference: "WB-2026-0042",
  summary: "A report in the whistleblowing system names Subject A's conduct.",
};

export function insiderCase(overrides: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    ticketId: CASE_ID,
    pseudonym: PSEUDONYM,
    state: "investigating",
    classification: "cid",
    assignmentGroupId: "insider-risk",
    assigneeId: "pfrei",
    descriptionMd: "Subject A copied a client list to a USB stick on Subject A's device 1.",
    descriptionHtml:
      "<p>Subject A copied a client list to a USB stick on Subject A's device 1.</p>",
    trigger: {
      kind: "dlp_incident",
      reference: TRIGGER_ID,
      summary: "Subject A copied a client list to a USB stick, per the DLP alert of the incident.",
    },
    legalEntityId: "example-privatbank-ag",
    openedBy: "pfrei",
    openedAt: "2026-11-01T08:00:00Z",
    reviewAt: "2027-12-01T08:00:00Z",
    reviewOverdue: false,
    earlierCases: [],
    legalHoldIds: [],
    reveal: null,
    reveals: [],
    collections: [],
    extensions: [],
    startApprovals: [],
    ...overrides,
  };
}

export const STUB = {
  id: CASE_ID,
  type: "insider_case",
  state: "investigating",
  assignmentGroupId: "insider-risk",
  createdAt: "2026-11-01T08:00:00Z",
  reviewAt: "2027-12-01T08:00:00Z",
  title: "Insider risk case",
};

export const SUBJECT = {
  ticketId: CASE_ID,
  pseudonym: PSEUDONYM,
  userEntityId: "user:u10227",
  displayName: "Demo Employee C",
  legalEntityId: "example-privatbank-ag",
  revealId: REVEAL_ID,
  revealExpiresAt: "2026-11-17T09:00:00Z",
};

export const ACTIVITY = {
  items: [
    {
      id: "0d516a7f-8e92-43a4-8fb0-3a4b5c6d7e85",
      ticketId: CASE_ID,
      kind: "system",
      actorId: "pfrei",
      via: "web",
      textMd: "opened this insider risk case",
      html: "<p>opened this insider risk case</p>",
      entityRef: null,
      createdAt: "2026-11-01T08:00:00Z",
      attachments: [],
    },
    {
      id: "1e627b80-9fa3-44b5-90c1-4b5c6d7e8f96",
      ticketId: CASE_ID,
      kind: "comment",
      actorId: "pfrei",
      via: "web",
      textMd: "Subject A's badge log matches the USB copy.",
      html: "<p>Subject A's badge log matches the USB copy.</p>",
      entityRef: `${PSEUDONYM.id}/device-1`,
      createdAt: "2026-11-02T08:00:00Z",
      attachments: [
        {
          id: "2f738c91-a0b4-45c6-81d2-5c6d7e8f90a7",
          entryId: "1e627b80-9fa3-44b5-90c1-4b5c6d7e8f96",
          fileName: "usb-Subject A.png",
          mediaType: "image/png",
          kind: "image",
          sizeBytes: 2048,
          scanStatus: "not_needed",
          createdBy: "pfrei",
          createdAt: "2026-11-02T08:00:00Z",
        },
      ],
    },
  ],
  nextCursor: null,
};

/** The case file of the evidence (AN-061's download). */
export const FILE_ID = "2f738c91-a0b4-45c6-81d2-5c6d7e8f90a7";

export const EVIDENCE = {
  ticketId: CASE_ID,
  attachments: [ACTIVITY.items[1]?.attachments[0]],
  signals: [
    {
      id: "0b6f6c8e-5d0a-4a52-9a3e-2b5f3f2b9a24",
      sourceId: "dlp-gateway",
      kind: "alert",
      severity: "high",
      title: "Subject A copied 1 file to removable media",
      observedAt: "2026-10-27T07:41:00Z",
      entityRefs: [PSEUDONYM.id, `${PSEUDONYM.id}/device-1`, "ip:203.0.113.47"],
    },
  ],
  contextSections: [
    {
      kind: "identity_risk",
      status: "ok",
      source: "entra-id",
      fetchedAt: "2026-11-01T08:00:00Z",
      data: { user: "Subject A", devices: ["Subject A's device 1"] },
    },
  ],
  bronzeRows: 3,
};

export interface CaseWorld {
  insiderCase?: Record<string, unknown>;
  /** The status of `getInsiderCase`: 404 for a reader without a case read. */
  caseStatus?: number;
  stubStatus?: number;
  subjectStatus?: number;
  evidenceStatus?: number;
  /** The answer of `getInsiderCaseEvidence` (AN-061: other files). */
  evidence?: Record<string, unknown>;
}

/** Every read route of the case; records each path asked for. */
export function serveCase(world: CaseWorld = {}): string[] {
  const asked: string[] = [];
  const {
    insiderCase: answer = insiderCase(),
    caseStatus = 200,
    stubStatus = 200,
    subjectStatus = 404,
    evidenceStatus = 200,
    evidence = EVIDENCE,
  } = world;
  const reply = (path: string, status: number, body: JsonBodyType) => {
    asked.push(path);
    return status === 200
      ? HttpResponse.json(body)
      : HttpResponse.json(apiError(status === 404 ? "not_found" : "internal", "u10227 x"), {
          status,
        });
  };
  server.use(
    http.get(apiUrl(`/insider-cases/${CASE_ID}`), () => reply("case", caseStatus, answer)),
    http.get(apiUrl(`/insider-cases/${CASE_ID}/stub`), () => reply("stub", stubStatus, STUB)),
    http.get(apiUrl(`/insider-cases/${CASE_ID}/subject`), () =>
      reply("subject", subjectStatus, SUBJECT),
    ),
    http.get(apiUrl(`/insider-cases/${CASE_ID}/activity`), () =>
      reply("activity", caseStatus, ACTIVITY),
    ),
    http.get(apiUrl(`/insider-cases/${CASE_ID}/evidence`), () =>
      reply("evidence", evidenceStatus, evidence as JsonBodyType),
    ),
    http.get(apiUrl(`/tickets/${CASE_ID}`), () => reply("getTicket", 404, {})),
    http.get(apiUrl(`/tickets/${CASE_ID}/activity`), () => reply("listActivity", 404, {})),
    http.get(apiUrl("/legal-holds"), ({ request }) => {
      asked.push(`holds?${new URL(request.url).searchParams.toString()}`);
      return HttpResponse.json({ items: [], nextCursor: null });
    }),
  );
  return asked;
}

/** Every alias of the subject found in the page's text or attributes. */
export function aliasesInDom(): string[] {
  const html = document.body.innerHTML.toLowerCase();
  const text = (document.body.textContent ?? "").toLowerCase();
  return SUBJECT_ALIASES.filter(
    (a) => html.includes(a.toLowerCase()) || text.includes(a.toLowerCase()),
  );
}
