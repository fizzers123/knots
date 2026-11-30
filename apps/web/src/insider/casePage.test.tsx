import { screen, waitFor, within } from "@testing-library/react";
import { http, HttpResponse } from "msw";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { apiError, capture, serveMe } from "../findings/test/helpers";
import { renderApp } from "../shell/test/render";
import { apiUrl, server } from "../shell/test/server";
import {
  aliasesInDom,
  APPROVED,
  CASE_ID,
  EVIDENCE,
  FILE_ID,
  collection,
  COLLECTION_ID,
  EXPIRED,
  extension,
  EXTENSION_ID,
  HR_APPROVED,
  insiderCase,
  REASON,
  reveal,
  REVEAL_ID,
  SECOND_REVEAL_ID,
  serveCase,
  type CaseWorld,
} from "./test/fixtures";

const NOW = "2026-11-05T10:00:00Z";
const PFREI = { id: "pfrei", roles: ["analyst_l2"], groups: ["insider-risk"] };
const IRT2 = { id: "irt2", roles: ["analyst_l2"], groups: ["insider-risk"] };
const RKELLER = { id: "rkeller", roles: ["analyst_l2"], groups: ["soc-l2"] };
const HBAER = { id: "hbaer", roles: ["hr_case_officer"], groups: ["hr-er"] };
const YLANG = { id: "ylang", roles: ["legal_counsel"], groups: ["legal"] };
const AWEBER = { id: "aweber", roles: ["auditor"], groups: [] };
const TADMIN = { id: "tadmin", roles: ["platform_admin"], groups: [] };

type Person = typeof PFREI;

beforeEach(() => {
  vi.useFakeTimers({ toFake: ["Date"] });
  vi.setSystemTime(new Date(NOW));
});

afterEach(() => {
  vi.useRealTimers();
});

async function openCase(who: Person = PFREI, world: CaseWorld = {}) {
  serveMe(who.roles, who.groups, who.id);
  const asked = serveCase(world);
  const rendered = await renderApp(`/insider-cases/${CASE_ID}`);
  return { ...rendered, asked };
}

/** The generic ticket routes are never asked: they answer 404 for a case. */
function expectNeitherTheIdentityNorTheTicketRoutes(asked: readonly string[]): void {
  expect(asked).not.toContain("subject");
  expect(asked).not.toContain("getTicket");
  expect(asked).not.toContain("listActivity");
}

async function caseView() {
  return screen.findByTestId("insider-case");
}

describe("the pseudonymised case", () => {
  it.each([
    ["the owning team", PFREI],
    ["a reader of the team", IRT2],
    ["the auditor", AWEBER],
    ["HR with its step pending", HBAER],
    ["Legal with its step pending", YLANG],
  ])("shows %s no alias of the subject anywhere in the DOM", async (_who, person) => {
    const { asked } = await openCase(person, {
      insiderCase: insiderCase({
        reveals: [reveal(HR_APPROVED)],
        collections: [collection()],
        extensions: [extension()],
      }),
      evidenceStatus: person === PFREI || person === IRT2 ? 200 : 404,
    });
    const view = await caseView();
    expect(within(view).getAllByText("Subject A").length).toBeGreaterThan(0);
    await screen.findByText("Subject A's badge log matches the USB copy.");
    if (person === PFREI) await screen.findByText("Subject A copied 1 file to removable media");
    expect(aliasesInDom()).toEqual([]);
    expectNeitherTheIdentityNorTheTicketRoutes(asked);
  });

  it("shows the trigger, the review date, the earlier cases and the fixed title", async () => {
    await openCase(PFREI, {
      insiderCase: insiderCase({ earlierCases: ["SEC-ITP-48390"], legalHoldIds: ["LH-3"] }),
    });
    const view = await caseView();
    expect(within(view).getByRole("heading", { level: 1 }).textContent).toBe("Insider risk case");
    expect(within(view).getByText("DLP incident")).toBeTruthy();
    expect(within(view).getByRole("link", { name: "SEC-INC-48198" })).toBeTruthy();
    const earlier = within(view).getByRole("link", { name: "SEC-ITP-48390" });
    expect(earlier.getAttribute("href")).toBe("/insider-cases/SEC-ITP-48390");
    expect(within(view).getByText("Review date")).toBeTruthy();
    const holds = within(view).getByTestId("legal-hold-panel");
    expect(within(holds).getByText("LH-3")).toBeTruthy();
  });

  it("shows review overdue and offers no comment past the review date", async () => {
    await openCase(PFREI, { insiderCase: insiderCase({ reviewOverdue: true }) });
    const view = await caseView();
    expect(within(view).getByText("Review overdue")).toBeTruthy();
    expect(
      within(view).getByText("No new comments on a closed case or past the review date."),
    ).toBeTruthy();
    expect(within(view).queryByRole("button", { name: "Request a review" })).toBeNull();
    expect(within(view).getByRole("button", { name: "Request an extension" })).toBeTruthy();
  });

  it("shows files as metadata only, with no download link, without a reveal", async () => {
    await openCase(PFREI);
    const evidence = await screen.findByTestId("insider-evidence");
    await within(evidence).findByText("usb-Subject A.png");
    expect(evidence.querySelector("a[href*='attachments']")).toBeNull();
    expect(evidence.querySelector("a[href*='/files/']")).toBeNull();
    expect(
      within(evidence).getByText("Download only from the evidence list, under a running reveal."),
    ).toBeTruthy();
    expect(within(evidence).getByText("Raw rows held as evidence: 3")).toBeTruthy();
    expect(within(evidence).getAllByText("Subject A's device 1").length).toBeGreaterThan(0);
  });

  it("leaves the evidence out for the auditor (the API answers 404)", async () => {
    await openCase(AWEBER, { evidenceStatus: 404 });
    await caseView();
    await screen.findByText("Subject A's badge log matches the USB copy.");
    expect(screen.queryByTestId("insider-evidence")).toBeNull();
    expect(screen.queryByRole("button", { name: "Request a reveal" })).toBeNull();
    expect(screen.queryByRole("form", { name: "Comment" })).toBeNull();
  });
});

describe("a case file's download (AN-061)", () => {
  const HOLDER = {
    reveals: [reveal(APPROVED)],
    reveal: {
      revealId: REVEAL_ID,
      expiresAt: "2026-11-17T09:00:00Z",
      approvedBy: ["hbaer", "ylang"],
    },
  };

  it("gives the reveal holder a link labelled with the pseudonymised file name", async () => {
    await openCase(PFREI, { insiderCase: insiderCase(HOLDER), subjectStatus: 200 });
    const evidence = await screen.findByTestId("insider-evidence");
    const link = await within(evidence).findByTestId("insider-file-download");
    expect(link.getAttribute("href")).toBe(`/api/v1/insider-cases/${CASE_ID}/files/${FILE_ID}`);
    expect(link.textContent).toBe("usb-Subject A.png");
    expect(link.getAttribute("download")).toBe("usb-Subject A.png");
    expect(link.getAttribute("aria-label")).toBe("Download usb-Subject A.png");
    expect(
      within(evidence).getByText(
        "Each download is recorded in the audit trail and in the case's activity, and shown on your reveal.",
      ),
    ).toBeTruthy();
    const bannerWithTheIdentity = await screen.findByTestId("reveal-banner");
    bannerWithTheIdentity.remove();
    expect(aliasesInDom()).toEqual([]);
  });

  it("offers no link for a document that is not scanned clean", async () => {
    await openCase(PFREI, {
      insiderCase: insiderCase(HOLDER),
      subjectStatus: 200,
      evidence: {
        ...EVIDENCE,
        attachments: [
          {
            ...EVIDENCE.attachments[0],
            fileName: "notes-Subject A.pdf",
            mediaType: "application/pdf",
            kind: "document",
            scanStatus: "scanning",
          },
        ],
      },
    });
    const evidence = await screen.findByTestId("insider-evidence");
    await within(evidence).findByText("Not downloadable: not scanned clean.");
    expect(within(evidence).queryByTestId("insider-file-download")).toBeNull();
  });

  it.each([
    ["Legal", YLANG],
    ["HR", HBAER],
    ["the auditor", AWEBER],
    ["the owning team", IRT2],
  ])("shows %s the reveal's use: who downloaded which file, and when", async (_who, person) => {
    await openCase(person, {
      insiderCase: insiderCase({
        reveals: [
          reveal({
            ...APPROVED,
            fileReads: [
              {
                attachmentId: FILE_ID,
                fileName: "usb-Subject A.png",
                sha256: "9f2c".repeat(16),
                readBy: "pfrei",
                readAt: "2026-11-04T08:30:00Z",
              },
            ],
          }),
        ],
      }),
      evidenceStatus: person === IRT2 ? 200 : 404,
    });
    const uses = await screen.findByTestId("insider-reveal-file-reads");
    expect(within(uses).getByText("Files downloaded under this reveal")).toBeTruthy();
    expect(within(uses).getByText("pfrei downloaded usb-Subject A.png")).toBeTruthy();
    expect(within(uses).getByRole("list").querySelectorAll("time").length).toBe(1);
    expect(screen.queryByTestId("insider-file-download")).toBeNull();
    expect(aliasesInDom()).toEqual([]);
  });

  it("says when an approved reveal was used for no download", async () => {
    await openCase(YLANG, {
      insiderCase: insiderCase({ reveals: [reveal(APPROVED)] }),
      evidenceStatus: 404,
    });
    const panel = await screen.findByTestId("insider-reveals");
    expect(within(panel).getByText("No file was downloaded under this reveal.")).toBeTruthy();
  });
});

describe("who sees what", () => {
  it("shows a SOC reader the stub only", async () => {
    const { asked } = await openCase(RKELLER, { caseStatus: 404 });
    const stub = await screen.findByTestId("insider-stub");
    expect(within(stub).getByText(CASE_ID)).toBeTruthy();
    expect(within(stub).getByText("insider-risk")).toBeTruthy();
    expect(within(stub).getAllByText("Investigating").length).toBeGreaterThan(0);
    expect(screen.queryByTestId("insider-case")).toBeNull();
    expect(screen.queryByText("DLP incident")).toBeNull();
    expect(screen.queryByText("Subject A")).toBeNull();
    expect(asked).toEqual(expect.arrayContaining(["case", "stub"]));
    expect(asked).not.toContain("activity");
    expect(aliasesInDom()).toEqual([]);
  });

  it("shows everyone else that there is no case to show", async () => {
    await openCase(TADMIN, { caseStatus: 404, stubStatus: 404 });
    expect(await screen.findByText("No insider risk case to show you")).toBeTruthy();
    expect(screen.queryByText("u10227 x")).toBeNull();
  });

  it("refuses a path that is not an insider case without any call", async () => {
    serveMe(PFREI.roles, PFREI.groups, PFREI.id);
    const asked = serveCase();
    await renderApp("/insider-cases/SEC-INC-48198");
    expect(await screen.findByText("No insider risk case to show you")).toBeTruthy();
    expect(asked).toEqual([]);
  });
});

describe("the reveal", () => {
  it("requested: the owning team asks HR and Legal with reason, readers and duration", async () => {
    const asks = capture("post", `/insider-cases/${CASE_ID}/reveals`, 201, reveal());
    const { user } = await openCase(PFREI);
    const panel = await screen.findByTestId("insider-reveals");
    expect(within(panel).getByText("No reveal was requested for this case.")).toBeTruthy();
    await user.click(within(panel).getByRole("button", { name: "Request a reveal" }));
    const form = within(panel).getByRole("form", { name: "Request a reveal" });
    await user.type(within(form).getByLabelText("Reason"), REASON);
    await user.type(within(form).getByLabelText(/Further readers/), "irt2");
    await user.clear(within(form).getByLabelText("Duration in days"));
    await user.type(within(form).getByLabelText("Duration in days"), "7");
    await user.click(within(form).getByRole("button", { name: "Ask HR and Legal" }));
    await waitFor(() =>
      expect(asks.bodies).toEqual([{ reason: REASON, readers: ["irt2"], durationDays: 7 }]),
    );
    expect(await within(panel).findByRole("status")).toBeTruthy();
  });

  it("refuses to name the requester as a reader before any call", async () => {
    const asks = capture("post", `/insider-cases/${CASE_ID}/reveals`, 201, reveal());
    const { user } = await openCase(PFREI);
    const panel = await screen.findByTestId("insider-reveals");
    await user.click(within(panel).getByRole("button", { name: "Request a reveal" }));
    const form = within(panel).getByRole("form", { name: "Request a reveal" });
    await user.type(within(form).getByLabelText("Reason"), REASON);
    await user.type(within(form).getByLabelText(/Further readers/), "pfrei");
    await user.click(within(form).getByRole("button", { name: "Ask HR and Legal" }));
    expect((await within(form).findByRole("alert")).textContent).toMatch(/without yourself/);
    expect(asks.count()).toBe(0);
  });

  it("requested: HR decides the first step, the requester and a reader cannot", async () => {
    const world = { insiderCase: insiderCase({ reveals: [reveal()] }) };
    const decided = capture(
      "post",
      `/insider-cases/${CASE_ID}/reveals/${REVEAL_ID}/decision`,
      200,
      reveal(HR_APPROVED),
    );
    const { user } = await openCase(HBAER, world);
    const item = (await screen.findByTestId("insider-reveals")).querySelector(
      `[data-reveal="${REVEAL_ID}"]`,
    ) as HTMLElement;
    expect(item.dataset.stage).toBe("requested");
    expect(within(item).getByText("Waits for HR's decision")).toBeTruthy();
    const group = within(item).getByRole("group", { name: "Decide the HR step" });
    await user.type(within(group).getByLabelText("Note (one line)"), "Proportionate.");
    await user.click(within(group).getByRole("button", { name: "Approve" }));
    await waitFor(() =>
      expect(decided.bodies).toEqual([{ decision: "approve", note: "Proportionate." }]),
    );
  });

  it.each([
    ["the requester", PFREI],
    ["a named reader", IRT2],
    ["Legal before HR", YLANG],
  ])("offers no decision to %s", async (_who, person) => {
    await openCase(person, { insiderCase: insiderCase({ reveals: [reveal()] }) });
    const panel = await screen.findByTestId("insider-reveals");
    expect(within(panel).queryByRole("button", { name: "Approve" })).toBeNull();
  });

  it("HR approved: waits for Legal, who decides; HR does not decide twice", async () => {
    const world = { insiderCase: insiderCase({ reveals: [reveal(HR_APPROVED)] }) };
    const { user } = await openCase(YLANG, world);
    const panel = await screen.findByTestId("insider-reveals");
    const item = panel.querySelector(`[data-reveal="${REVEAL_ID}"]`) as HTMLElement;
    expect(item.dataset.stage).toBe("hr_approved");
    expect(within(item).getByText("HR approved, waits for Legal")).toBeTruthy();
    expect(within(item).getByText("HR approved: hbaer")).toBeTruthy();
    const decided = capture(
      "post",
      `/insider-cases/${CASE_ID}/reveals/${REVEAL_ID}/decision`,
      200,
      reveal(APPROVED),
    );
    await user.click(
      within(within(item).getByRole("group", { name: "Decide the Legal step" })).getByRole(
        "button",
        { name: "Reject" },
      ),
    );
    await waitFor(() => expect(decided.bodies).toEqual([{ decision: "reject", note: "" }]));
  });

  it("HR approved: the HR officer who decided sees no second decision", async () => {
    await openCase(HBAER, { insiderCase: insiderCase({ reveals: [reveal(HR_APPROVED)] }) });
    const panel = await screen.findByTestId("insider-reveals");
    expect(within(panel).queryByRole("button", { name: "Approve" })).toBeNull();
  });

  it("revealed: the banner names the end and both approvers, and the identity for the holder only", async () => {
    const { asked } = await openCase(PFREI, {
      insiderCase: insiderCase({
        reveals: [reveal(APPROVED)],
        reveal: {
          revealId: REVEAL_ID,
          expiresAt: "2026-11-17T09:00:00Z",
          approvedBy: ["hbaer", "ylang"],
        },
      }),
      subjectStatus: 200,
    });
    const bannerWithTheIdentity = await screen.findByTestId("reveal-banner");
    expect(
      within(bannerWithTheIdentity).getByText(/^Revealed to you until .+ by hbaer and ylang\.$/),
    ).toBeTruthy();
    expect(await within(bannerWithTheIdentity).findByText("Demo Employee C")).toBeTruthy();
    expect(within(bannerWithTheIdentity).getByText("user:u10227")).toBeTruthy();
    expect(asked).toContain("subject");
    bannerWithTheIdentity.remove();
    expect(aliasesInDom()).toEqual([]);
    const item = (await screen.findByTestId("insider-reveals")).querySelector(
      `[data-reveal="${REVEAL_ID}"]`,
    ) as HTMLElement;
    expect(item.dataset.stage).toBe("approved");
    expect(within(item).getByText("Legal approved: ylang")).toBeTruthy();
  });

  it("ended: an expired reveal, and an approved one past its end, show no banner", async () => {
    const { asked } = await openCase(PFREI, {
      insiderCase: insiderCase({
        reveals: [
          reveal({ ...APPROVED, id: SECOND_REVEAL_ID, expiresAt: "2026-11-04T09:00:00Z" }),
          reveal(EXPIRED),
        ],
      }),
    });
    const panel = await screen.findByTestId("insider-reveals");
    const stages = [...panel.querySelectorAll("[data-reveal]")].map(
      (el) => (el as HTMLElement).dataset.stage,
    );
    expect(stages).toEqual(["expired", "expired"]);
    expect(within(panel).getAllByText("Ended")).toHaveLength(2);
    expect(screen.queryByTestId("reveal-banner")).toBeNull();
    expect(asked).not.toContain("subject");
  });

  it("rejected: one rejection ends the request", async () => {
    await openCase(PFREI, {
      insiderCase: insiderCase({ reveals: [reveal({ status: "rejected" })] }),
    });
    const panel = await screen.findByTestId("insider-reveals");
    expect(within(panel).getByText("Rejected")).toBeTruthy();
  });
});

describe("collections and extensions", () => {
  it("the owning team asks for a review of a past window, Legal decides", async () => {
    const asks = capture("post", `/insider-cases/${CASE_ID}/collections`, 201, collection());
    const { user } = await openCase(PFREI);
    const panel = await screen.findByTestId("insider-collections");
    await user.click(within(panel).getByRole("button", { name: "Request a review" }));
    const form = within(panel).getByRole("form", { name: "Request a review" });
    await user.type(within(form).getByLabelText(/Sources/), "exchange-mailbox");
    await user.type(within(form).getByLabelText("From"), "2026-08-01T00:00");
    await user.type(within(form).getByLabelText("To"), "2026-10-27T00:00");
    await user.type(
      within(form).getByLabelText("Reason"),
      "Review whether the client list was also mailed out before the USB copy.",
    );
    await user.click(within(form).getByRole("button", { name: "Ask Legal" }));
    await waitFor(() => expect(asks.count()).toBe(1));
    const [body] = asks.bodies as { sources: string[]; windowEnd: string }[];
    expect(body?.sources).toEqual(["exchange-mailbox"]);
    expect(Date.parse(body?.windowEnd ?? "")).toBeLessThan(Date.parse(NOW));
  });

  it("refuses a window that reaches into the future before any call (no watching, IRG3)", async () => {
    const asks = capture("post", `/insider-cases/${CASE_ID}/collections`, 201, collection());
    const { user } = await openCase(PFREI);
    const panel = await screen.findByTestId("insider-collections");
    await user.click(within(panel).getByRole("button", { name: "Request a review" }));
    const form = within(panel).getByRole("form", { name: "Request a review" });
    await user.type(within(form).getByLabelText(/Sources/), "exchange-mailbox");
    await user.type(within(form).getByLabelText("From"), "2026-10-01T00:00");
    await user.type(within(form).getByLabelText("To"), "2026-12-01T00:00");
    await user.type(within(form).getByLabelText("Reason"), REASON);
    await user.click(within(form).getByRole("button", { name: "Ask Legal" }));
    expect((await within(form).findByRole("alert")).textContent).toMatch(/in the past/);
    expect(asks.count()).toBe(0);
  });

  it("Legal approves a collection; its requester cannot", async () => {
    const decided = capture(
      "post",
      `/insider-cases/${CASE_ID}/collections/${COLLECTION_ID}/decision`,
      200,
      collection({ status: "approved", decidedBy: "ylang", decidedAt: NOW }),
    );
    const { user } = await openCase(YLANG, {
      insiderCase: insiderCase({ collections: [collection()] }),
    });
    const panel = await screen.findByTestId("insider-collections");
    expect(within(panel).getByText("Waits for Legal")).toBeTruthy();
    await user.click(within(panel).getByRole("button", { name: "Approve" }));
    await waitFor(() => expect(decided.bodies).toEqual([{ decision: "approve", note: "" }]));
  });

  it("the requester of an extension sees it wait, Legal sees the decision", async () => {
    await openCase(PFREI, { insiderCase: insiderCase({ extensions: [extension()] }) });
    const panel = await screen.findByTestId("insider-extensions");
    expect(within(panel).getByText("By 30 days")).toBeTruthy();
    expect(within(panel).queryByRole("button", { name: "Approve" })).toBeNull();
  });

  it("Legal extends; the approved extension shows the new review date", async () => {
    const decided = capture(
      "post",
      `/insider-cases/${CASE_ID}/extensions/${EXTENSION_ID}/decision`,
      200,
      extension({ status: "approved", decidedBy: "ylang", decidedAt: NOW, reviewAt: NOW }),
    );
    const { user } = await openCase(YLANG, {
      insiderCase: insiderCase({ extensions: [extension()] }),
    });
    const panel = await screen.findByTestId("insider-extensions");
    await user.click(within(panel).getByRole("button", { name: "Approve" }));
    await waitFor(() => expect(decided.count()).toBe(1));
  });

  it("requests an extension with its days and reason", async () => {
    const asks = capture("post", `/insider-cases/${CASE_ID}/extensions`, 201, extension());
    const { user } = await openCase(PFREI);
    const panel = await screen.findByTestId("insider-extensions");
    await user.click(within(panel).getByRole("button", { name: "Request an extension" }));
    const form = within(panel).getByRole("form", { name: "Request an extension" });
    await user.type(
      within(form).getByLabelText("Reason"),
      "HR's interview with Subject A is scheduled after the review date.",
    );
    await user.click(within(form).getByRole("button", { name: "Ask Legal" }));
    await waitFor(() =>
      expect(asks.bodies).toEqual([
        { days: 30, reason: "HR's interview with Subject A is scheduled after the review date." },
      ]),
    );
  });
});

describe("the workflow", () => {
  it("starts the investigation of an open case", async () => {
    const started = capture("post", `/insider-cases/${CASE_ID}/investigation`, 200, insiderCase());
    const { user } = await openCase(PFREI, { insiderCase: insiderCase({ state: "open" }) });
    await user.click(await screen.findByRole("button", { name: "Start the investigation" }));
    await waitFor(() => expect(started.count()).toBe(1));
  });

  it("shows a whistleblowing case waiting for Legal, and offers no start before it", async () => {
    const started = capture(
      "post",
      `/insider-cases/${CASE_ID}/investigation`,
      409,
      apiError("conflict", "Subject u10227 needs Legal", { reason: "legal_approval_missing" }),
    );
    await openCase(PFREI, {
      insiderCase: insiderCase({
        state: "open",
        trigger: {
          kind: "whistleblowing_report",
          reference: "WB-2026-0042",
          summary: "A report in the whistleblowing system names Subject A's conduct.",
        },
      }),
    });
    expect(
      await screen.findByText(
        "A case from a whistleblowing report stays open until Legal has approved it.",
      ),
    ).toBeTruthy();
    expect(screen.queryByRole("button", { name: "Start the investigation" })).toBeNull();
    expect(started.count()).toBe(0);
    expect(aliasesInDom()).toEqual([]);
  });

  it("refers an investigated case, and closes a referred one with the receiving reference", async () => {
    const referred = capture("post", `/insider-cases/${CASE_ID}/referral`, 200, insiderCase());
    const { user } = await openCase(PFREI);
    const form = await screen.findByRole("form", { name: "Refer the case" });
    await user.type(within(form).getByLabelText("Reference of the receiving function"), "HR-ER-1");
    await user.click(within(form).getByRole("button", { name: "Refer the case" }));
    await waitFor(() =>
      expect(referred.bodies).toEqual([{ outcome: "referred_hr", reference: "HR-ER-1" }]),
    );
  });

  it("closes a referred case with the receiving function's reference and date", async () => {
    const closed = capture("post", `/insider-cases/${CASE_ID}/close`, 200, insiderCase());
    const { user } = await openCase(PFREI, { insiderCase: insiderCase({ state: "referred" }) });
    const form = await screen.findByRole("form", {
      name: "Close with the receiving function's outcome",
    });
    await user.type(within(form).getByLabelText("Their reference"), "HR-ER-2026-0117-D");
    await user.type(within(form).getByLabelText("Recorded on"), "2026-11-04");
    await user.click(within(form).getByRole("button", { name: /Close with/ }));
    await waitFor(() =>
      expect(closed.bodies).toEqual([
        { receivingReference: "HR-ER-2026-0117-D", receivingRecordedOn: "2026-11-04" },
      ]),
    );
  });
});

describe("refusals by code", () => {
  it.each([
    ["review_overdue", 409, undefined, "Not possible: the review date has passed."],
    ["case_closed", 409, undefined, "Not possible: the case is closed."],
    ["request_decided", 409, undefined, "This request is decided already."],
    ["reader_not_allowed", 422, undefined, "A reader is not of the owning team, HR or Legal."],
    ["reveal_too_long", 422, "IR5", "Refused: the reveal is longer than allowed."],
    ["too_many_readers", 422, "IR5", "Refused: too many readers."],
    ["self_approval", 403, undefined, "You asked for this, so another person decides it."],
  ])("explains %s by its code, never the API's text", async (reason, status, floor, text) => {
    capture(
      "post",
      `/insider-cases/${CASE_ID}/reveals`,
      status,
      apiError(
        status === 403 ? "forbidden" : status === 409 ? "conflict" : "validation_failed",
        "user u10227 Demo Employee C",
        {
          reason,
          ...(floor === undefined ? {} : { floor, reasons: [reason] }),
        },
      ),
    );
    const { user } = await openCase(PFREI);
    const panel = await screen.findByTestId("insider-reveals");
    await user.click(within(panel).getByRole("button", { name: "Request a reveal" }));
    const form = within(panel).getByRole("form", { name: "Request a reveal" });
    await user.type(within(form).getByLabelText("Reason"), REASON);
    await user.click(within(form).getByRole("button", { name: "Ask HR and Legal" }));
    const alert = await within(form).findByRole("alert");
    expect(alert.textContent).toContain(text);
    if (floor !== undefined) expect(alert.textContent).toContain(`guardrail ${floor}`);
    expect(aliasesInDom()).toEqual([]);
  });
});

/** The facts, the trigger, the activity and the evidence stay. */
function expectTheReadsUntouched(view: HTMLElement): void {
  expect(within(view).getByText("DLP incident")).toBeTruthy();
  expect(within(view).getByText("Subject A's badge log matches the USB copy.")).toBeTruthy();
  expect(within(view).getByTestId("insider-evidence")).toBeTruthy();
}

describe("a configuration outage (IR8)", () => {
  it("stops the actions with the reason and keeps the case readable", async () => {
    const outage = apiError("internal", "The insider configuration is unavailable", {
      reason: "insider_config_unavailable",
      domain: "insider",
    });
    capture("post", `/insider-cases/${CASE_ID}/comments`, 503, outage);
    const { user } = await openCase(PFREI);
    const view = await caseView();
    const composer = within(view).getByRole("form", { name: "Comment" });
    await user.type(within(composer).getByLabelText("Comment"), "Subject A was on leave.");
    await user.click(within(composer).getByRole("button", { name: "Comment" }));
    expect((await within(composer).findByRole("alert")).textContent).toMatch(
      /insider configuration cannot be loaded/,
    );
    expect(await screen.findByTestId("insider-outage")).toBeTruthy();
    expectTheReadsUntouched(view);
    expect(screen.queryByText("The insider configuration is unavailable")).toBeNull();
  });

  it("keeps the case readable when only the activity fails", async () => {
    serveMe(PFREI.roles, PFREI.groups, PFREI.id);
    serveCase();
    server.use(
      http.get(apiUrl(`/insider-cases/${CASE_ID}/activity`), () =>
        HttpResponse.json(apiError("internal", "x"), { status: 500 }),
      ),
    );
    await renderApp(`/insider-cases/${CASE_ID}`);
    const view = await caseView();
    expect(await within(view).findByText("The activity could not be loaded.")).toBeTruthy();
    expect(within(view).getByText("DLP incident")).toBeTruthy();
  });
});
