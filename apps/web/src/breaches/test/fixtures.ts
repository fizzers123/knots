import { http, HttpResponse, type JsonBodyType } from "msw";

import { apiError, serveMe, workItem, type TicketFields } from "../../findings/test/helpers";
import { apiUrl, server } from "../../shell/test/server";

/**
 * The breach world of the web tests (AN-014): SEC-INC-48213's credential stealer reached
 * Jana Meier's mailbox, so SEC-PDB-48301 of Example Privatbank AG is assessed by its DPO
 * team `dpo-ch`. Fictional people and references only.
 */
export const BREACH = "SEC-PDB-48301";
export const INCIDENT = "SEC-INC-48213";
export const SHA_REVISION = "a".repeat(64);
export const SHA_DRAFT = "b".repeat(64);
export const SHA_NOTICE = "c".repeat(64);
export const DRAFT_ID = "5b0f8d0e-2b1c-4f8e-9a51-3c2d1e0f4a01";
export const NOTICE_ID = "6c1e9e1f-3c2d-4a9f-8b62-4d3e2f1a5b02";
export const MASK = "[CID masked]";
/** Text an error body may carry; it never reaches the page. */
export const SECRET = "Jana Meier IBAN CH93 0076 2011 6238 5295 7";

export const VOCABULARIES = {
  validated: false,
  controllers: [
    {
      id: "eu-subsidiary",
      name: "Example Privatbank (Europe) S.A.",
      jurisdiction: "LU",
      dpoTeamId: "dpo-eu",
    },
    {
      id: "example-privatbank-ag",
      name: "Example Privatbank AG",
      jurisdiction: "CH",
      dpoTeamId: "dpo-ch",
    },
  ],
  dataCategories: [
    { id: "contact", label: "Contact data", sensitive: false, clientIdentifying: false },
    {
      id: "account_financial",
      label: "Account and financial data",
      sensitive: false,
      clientIdentifying: false,
    },
    { id: "credentials", label: "Credentials", sensitive: false, clientIdentifying: false },
    {
      id: "client_identifying",
      label: "Client-identifying data (CID)",
      sensitive: false,
      clientIdentifying: true,
    },
    { id: "health", label: "Health data", sensitive: true, clientIdentifying: false },
  ],
  subjectCategories: [
    { id: "clients", label: "Clients" },
    { id: "employees", label: "Employees" },
    { id: "counterparties", label: "Counterparties" },
  ],
  likelyHarms: [
    { id: "fraud", label: "Fraud" },
    { id: "phishing_follow_up", label: "Follow-up phishing" },
  ],
  ratingFloors: [
    {
      id: "sensitive_or_credentials",
      categories: ["special_category", "criminal_proceedings", "credentials"],
      severity: "medium",
      why: "special_category, criminal_proceedings or credentials in the categories (PD2)",
    },
  ],
  noticeTemplates: [
    {
      id: "letter",
      name: "Letter to the persons concerned",
      sections: [
        { section: "breach_type", heading: "What happened", guidance: "Plain language." },
        { section: "consequences", heading: "What this may mean for you", guidance: "Harms." },
        {
          section: "measures",
          heading: "What we have done and what you can do",
          guidance: "Measures.",
        },
        { section: "contact", heading: "Who to contact", guidance: "The DPO." },
      ],
    },
  ],
  retentionYears: 10,
};

export const CONTENT = {
  breachTypes: ["confidentiality"],
  occurredFrom: "2026-10-27T07:30:00Z",
  occurredTo: "2026-10-27T09:10:00Z",
  dataCategories: ["contact", "account_financial", "credentials"],
  subjectCategories: ["counterparties", "employees"],
  subjectsApprox: { min: 350, max: 350, estimate: true },
  recordsApprox: { min: 1200, max: 1500, estimate: true },
  subjectJurisdictions: ["CH"],
  processor: null,
  dataProtected: "none",
  consequencesMd: "Follow-up phishing and invoice fraud against the persons concerned.",
  likelyHarms: ["fraud", "phishing_follow_up"],
  measuresMd: "Sessions revoked, password reset, mailbox rules checked.",
  likelihood: "high",
  severity: "medium",
  riskRating: "high",
  subjectInformationNeeded: "yes",
  subjectInformationGround: null,
  rationaleMd: "Invoices with IBANs of suppliers' contacts were readable in the mailbox.",
};

export function assessment(overrides: Record<string, unknown> = {}) {
  return {
    ticketId: BREACH,
    controllerId: "example-privatbank-ag",
    revision: 2,
    sha256: SHA_REVISION,
    content: CONTENT,
    assessedBy: "dpo-ch-1",
    assessedAt: "2026-10-27T10:00:00Z",
    suggestedRating: "high",
    suggestionInputs: ["matrix_high_medium", "floor_sensitive_or_credentials"],
    suggestedDataCategories: ["credentials", "contact"],
    suggestedJurisdictions: ["CH"],
    signOff: null,
    ...overrides,
  };
}

export function signOff(overrides: Record<string, unknown> = {}) {
  return {
    revision: 2,
    sha256: SHA_REVISION,
    status: "pending",
    requestedBy: "dpo-ch-1",
    requestedAt: "2026-10-27T10:05:00Z",
    decidedBy: null,
    decidedAt: null,
    note: "",
    ...overrides,
  };
}

export function draft(overrides: Record<string, unknown> = {}) {
  return {
    id: DRAFT_ID,
    ticketId: BREACH,
    regimeId: "fadp-art24",
    ruleId: "report",
    textMd: "Breach of confidentiality: contact and account data of about 350 persons.",
    sha256: SHA_DRAFT,
    cidRemoved: true,
    assessmentRevision: 2,
    authorId: "dpo-ch-1",
    createdAt: "2026-10-27T11:00:00Z",
    status: "pending",
    decidedBy: null,
    decidedAt: null,
    ...overrides,
  };
}

export function notice(overrides: Record<string, unknown> = {}) {
  return {
    id: NOTICE_ID,
    ticketId: BREACH,
    templateId: "letter",
    sections: [
      { section: "breach_type", textMd: "Your contact data was readable." },
      { section: "consequences", textMd: "You may receive phishing mails." },
      { section: "measures", textMd: "We revoked the sessions. Check invoices." },
      { section: "contact", textMd: "The data protection officer." },
    ],
    sha256: SHA_NOTICE,
    assessmentRevision: 2,
    authorId: "dpo-ch-1",
    createdAt: "2026-10-27T12:00:00Z",
    status: "pending",
    decidedBy: null,
    decidedAt: null,
    sent: null,
    confirmedBy: null,
    ...overrides,
  };
}

export const REGIMES = [
  {
    id: "fadp-art24",
    name: "FADP Art. 24 report to the FDPIC",
    authority: "FDPIC",
    criteria: [{ id: "high_risk", description: "High risk" }],
    deadlines: [
      {
        id: "report",
        name: "Report to the FDPIC",
        kind: "target",
        offsets: [{ anchor: "discovered", amount: 72, unit: "hours" }],
      },
      {
        id: "subjects",
        name: "Inform the persons concerned",
        kind: "target",
        offsets: [{ anchor: "classified", amount: 72, unit: "hours" }],
      },
    ],
  },
  {
    id: "gdpr-art33",
    name: "GDPR Art. 33 notification",
    authority: "CNPD",
    criteria: [{ id: "risk", description: "Risk" }],
    deadlines: [
      {
        id: "notification",
        name: "Notification to the authority",
        offsets: [{ anchor: "discovered", amount: 72, unit: "hours" }],
      },
    ],
  },
];

export function obligation(
  regimeId: string,
  deadlines: Record<string, unknown>[],
  overrides: Record<string, unknown> = {},
) {
  return {
    ticketId: BREACH,
    regimeId,
    assessment: { status: "applies", criteriaMet: [], rationale: "Applies." },
    deadlines,
    submissions: [],
    ...overrides,
  };
}

export function breachTicket(fields: Partial<TicketFields> = {}): TicketFields {
  return {
    id: BREACH,
    type: "data_breach",
    title: "Mailbox reachable with stolen session cookies",
    state: "assessing",
    priority: "high",
    classification: "confidential",
    assignmentGroupId: "dpo-ch",
    parentId: INCIDENT,
    ...fields,
  };
}

export const SHA_DISCOVERY = "d".repeat(64);
export const DISCOVERY_REQUEST_ID = "7d2fa020-4d3e-4b0a-9c73-5e4f3a2b6c03";

/** `getBreachDiscovery` (AN-060): the awareness, never corrected, nothing asked. */
export function discovery(overrides: Record<string, unknown> = {}) {
  return {
    ticketId: BREACH,
    discoveredAt: "2026-10-27T08:12:00Z",
    discoveredRationale: "The analyst confirmed mailbox access with the stolen cookies.",
    corrections: [],
    requests: [],
    ...overrides,
  };
}

export function discoveryRequest(overrides: Record<string, unknown> = {}) {
  return {
    id: DISCOVERY_REQUEST_ID,
    previousAt: "2026-10-27T08:12:00Z",
    discoveredAt: "2026-10-27T07:42:00Z",
    reason: "The processor's first mail reached the DPO earlier than noted.",
    sha256: SHA_DISCOVERY,
    status: "pending",
    requestedBy: "dpo-ch-1",
    requestedAt: "2026-10-28T09:00:00Z",
    decidedBy: null,
    decidedAt: null,
    note: "",
    ...overrides,
  };
}

export const SUBMISSION_ID = "8e3fb131-5e4f-4c1b-8d84-6f5a4b3c7d04";
export const SHA_DELAY = "e".repeat(64);

/** A submission sent on time, late after a correction of awareness (AN-081). */
export function lateSubmission(overrides: Record<string, unknown> = {}) {
  return {
    submissionId: SUBMISSION_ID,
    regimeId: "gdpr-art33",
    ruleId: "notification",
    submittedAt: "2026-10-30T08:00:00Z",
    dueAt: "2026-10-30T07:42:00Z",
    late: true,
    reasonMissing: true,
    reasons: [],
    ...overrides,
  };
}

export function delayReason(overrides: Record<string, unknown> = {}) {
  return {
    id: "9f4ac242-6f5a-4d2c-9e95-7a6b5c4d8e05",
    dueAt: "2026-10-30T07:42:00Z",
    reason: "The awareness was corrected after the notification was sent.",
    sha256: SHA_DELAY,
    givenBy: "dpo-ch-1",
    givenAt: "2026-10-31T09:00:00Z",
    correctedAt: "2026-10-27T07:42:00Z",
    ...overrides,
  };
}

export interface BreachWorld {
  ticket?: Partial<TicketFields> & { assigneeId?: string | null; createdBy?: string };
  assessment?: Record<string, unknown> | null;
  discovery?: Record<string, unknown>;
  drafts?: unknown[];
  notices?: unknown[];
  obligations?: unknown[];
  /** Answer every breach route with this status (503: the privacy configuration is down). */
  outage?: number;
}

/** A breach page as `who` sees it (default the DPO dpo-ch-2, who did not assess it). */
export function serveBreach(
  world: BreachWorld = {},
  who = { id: "dpo-ch-2", roles: ["approver"], groups: ["dpo-ch"] },
) {
  serveMe(who.roles, who.groups, who.id);
  const { assigneeId, createdBy, ...fields } = world.ticket ?? {};
  const ticket = {
    ...workItem(breachTicket(fields)),
    requesterId: "rkeller",
    createdBy: createdBy ?? "rkeller",
    assigneeId: assigneeId === undefined ? "dpo-ch-1" : assigneeId,
  };
  server.use(http.get(apiUrl(`/tickets/${BREACH}`), () => HttpResponse.json(ticket)));
  const json = (body: JsonBodyType) => () =>
    world.outage === undefined
      ? HttpResponse.json(body)
      : HttpResponse.json(
          apiError("service_unavailable", SECRET, { reason: "privacy_config_unavailable" }),
          {
            status: world.outage,
          },
        );
  server.use(
    http.get(apiUrl("/breaches/vocabularies"), json(VOCABULARIES)),
    http.get(apiUrl(`/breaches/${BREACH}/assessment`), () =>
      world.outage !== undefined
        ? HttpResponse.json(
            apiError("service_unavailable", SECRET, { reason: "privacy_config_unavailable" }),
            {
              status: world.outage,
            },
          )
        : world.assessment === null
          ? HttpResponse.json(apiError("not_found", SECRET, { reason: "no_assessment" }), {
              status: 404,
            })
          : HttpResponse.json(world.assessment ?? assessment()),
    ),
    http.get(
      apiUrl(`/breaches/${BREACH}/discovered-at`),
      json((world.discovery ?? discovery()) as JsonBodyType),
    ),
    http.get(apiUrl(`/breaches/${BREACH}/drafts`), json((world.drafts ?? []) as JsonBodyType)),
    http.get(apiUrl(`/breaches/${BREACH}/notices`), json((world.notices ?? []) as JsonBodyType)),
    http.get(apiUrl(`/tickets/${BREACH}/reporting`), () =>
      HttpResponse.json((world.obligations ?? []) as JsonBodyType),
    ),
    http.get(apiUrl("/reporting/regimes"), () => HttpResponse.json(REGIMES)),
    http.get(apiUrl(`/tickets/${BREACH}/children`), () => HttpResponse.json([])),
  );
}

/** Records the JSON bodies posted (or put) to `path`, answering `body` with `status`. */
export function record(
  method: "post" | "put",
  path: string,
  status: number,
  body: JsonBodyType,
): unknown[] {
  const bodies: unknown[] = [];
  server.use(
    http[method](apiUrl(path), async ({ request }) => {
      const text = await request.text();
      bodies.push(text === "" ? undefined : JSON.parse(text));
      return HttpResponse.json(body, { status });
    }),
  );
  return bodies;
}
