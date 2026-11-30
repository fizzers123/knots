import { fireEvent, screen, waitFor, within } from "@testing-library/react";
import { http, HttpResponse } from "msw";
import { afterEach, describe, expect, it, vi } from "vitest";

import { toLocalInputValue } from "../findings/shared";
import { apiError } from "../findings/test/helpers";
import { apiUrl, server } from "../shell/test/server";
import { renderApp } from "../shell/test/render";
import {
  assessment,
  BREACH,
  CONTENT,
  draft,
  DRAFT_ID,
  MASK,
  notice,
  NOTICE_ID,
  obligation,
  record,
  SECRET,
  serveBreach,
  SHA_DRAFT,
  SHA_NOTICE,
  SHA_REVISION,
  signOff,
  type BreachWorld,
} from "./test/fixtures";

const ASSESSOR = { id: "dpo-ch-1", roles: ["approver"], groups: ["dpo-ch"] };
const DEPUTY = { id: "dpo-ch-2", roles: ["approver"], groups: ["dpo-ch"] };
const AUDITOR = { id: "aweber", roles: ["auditor"], groups: [] };
const NOW = "2026-10-30T12:00:00Z";

afterEach(() => {
  vi.useRealTimers();
});

async function openBreach(world: BreachWorld = {}, who = DEPUTY) {
  serveBreach(world, who);
  const rendered = await renderApp(`/tickets/${BREACH}`);
  const panel = await screen.findByTestId("breach-panel");
  return { ...rendered, panel };
}

describe("the states of a breach", () => {
  it("new: nothing assessed yet, the DPO starts the assessment and fills the form", async () => {
    const { panel, user } = await openBreach(
      { ticket: { state: "new" }, assessment: null },
      ASSESSOR,
    );
    expect(await within(panel).findByText("Not assessed yet.")).toBeTruthy();
    const moves = record("post", `/tickets/${BREACH}/transitions`, 200, {});
    await user.click(within(panel).getByRole("button", { name: "Start the assessment" }));
    await waitFor(() => expect(moves).toEqual([{ toState: "assessing" }]));
    const form = within(panel).getByRole("form", { name: "Breach assessment" });
    expect(
      within(form).getByRole("checkbox", { name: /Client-identifying data \(CID\)/ }),
    ).toBeTruthy();
    expect(within(form).getByText(/makes the breach CID/)).toBeTruthy();
  });

  it("assessing: the suggested rating with the inputs that produced it", async () => {
    const { panel } = await openBreach({}, ASSESSOR);
    const suggestion = await within(panel).findByTestId("suggestion");
    expect(within(suggestion).getByText("High risk")).toBeTruthy();
    expect(within(suggestion).getByText("Matrix: likelihood High, severity Medium")).toBeTruthy();
    expect(
      within(suggestion).getByText(
        "Floor: special_category, criminal_proceedings or credentials in the categories (PD2)",
      ),
    ).toBeTruthy();
    expect(
      within(suggestion).getByText(/The incident's graph suggests: Credentials, Contact data/),
    ).toBeTruthy();
  });

  it("assessing: a save is a revision against the one seen, counts as number or range", async () => {
    const { panel, user } = await openBreach({}, ASSESSOR);
    const form = await within(panel).findByRole("form", { name: "Breach assessment" });
    const saved = record("put", `/breaches/${BREACH}/assessment`, 200, assessment({ revision: 3 }));
    await user.click(within(form).getByRole("button", { name: "Save revision" }));
    await waitFor(() => expect(saved).toHaveLength(1));
    const body = saved[0] as { baseRevision: number; content: typeof CONTENT };
    expect(body.baseRevision).toBe(2);
    expect(body.content.subjectsApprox).toEqual({ min: 350, max: 350, estimate: true });
    expect(body.content.recordsApprox).toEqual({ min: 1200, max: 1500, estimate: true });
    expect(body.content.rationaleMd).toBe(CONTENT.rationaleMd);
  });

  it("assessing: a newer revision in between answers 409 and is shown by its code", async () => {
    const { panel, user } = await openBreach({}, ASSESSOR);
    const form = await within(panel).findByRole("form", { name: "Breach assessment" });
    record(
      "put",
      `/breaches/${BREACH}/assessment`,
      409,
      apiError("conflict", SECRET, { reason: "stale_revision" }),
    );
    await user.click(within(form).getByRole("button", { name: "Save revision" }));
    expect(await within(panel).findByText(/Someone saved a newer revision/)).toBeTruthy();
    expect(document.body.textContent).not.toContain(SECRET);
  });

  it("assessing: the assessor asks for the sign-off and never signs it", async () => {
    const { panel, user } = await openBreach({}, ASSESSOR);
    const asked = record(
      "post",
      `/breaches/${BREACH}/sign-off`,
      200,
      assessment({ signOff: signOff() }),
    );
    await user.click(await within(panel).findByRole("button", { name: "Ask for the sign-off" }));
    await waitFor(() => expect(asked).toEqual([{ revision: 2, sha256: SHA_REVISION }]));
    expect(within(panel).queryByRole("button", { name: "Sign off" })).toBeNull();
  });

  it("assessing: a pending sign-off is decided by another approver of the team, bound to the hash", async () => {
    const pending = assessment({ signOff: signOff() });
    const { panel: assessorView } = await openBreach({ assessment: pending }, ASSESSOR);
    expect(
      await within(assessorView).findByText(/Waiting for an approver of the DPO team/),
    ).toBeTruthy();
    expect(within(assessorView).queryByRole("button", { name: "Sign off" })).toBeNull();
  });

  it("assessing: the deputy signs off", async () => {
    const { panel, user } = await openBreach(
      { assessment: assessment({ signOff: signOff() }) },
      DEPUTY,
    );
    const decided = record("post", `/breaches/${BREACH}/sign-off/decision`, 200, assessment());
    await user.click(await within(panel).findByRole("button", { name: "Sign off" }));
    await waitFor(() =>
      expect(decided).toEqual([{ decision: "approve", sha256: SHA_REVISION, note: "" }]),
    );
  });

  it("signed off: the sign-off with its signer, and the next steps", async () => {
    const approved = signOff({
      status: "approved",
      decidedBy: "dpo-ch-2",
      decidedAt: "2026-10-27T10:30:00Z",
    });
    const { panel } = await openBreach(
      { ticket: { state: "signed_off" }, assessment: assessment({ signOff: approved }) },
      ASSESSOR,
    );
    const facts = await within(panel).findByTestId("sign-off");
    expect(within(facts).getByText("Approved")).toBeTruthy();
    expect(within(facts).getByText("dpo-ch-2")).toBeTruthy();
    expect(within(panel).getByRole("button", { name: "Start notifying" })).toBeTruthy();
    expect(within(panel).getByRole("button", { name: "Close the breach" })).toBeTruthy();
  });

  it("closing with missing documentation names the missing parts, from the codes", async () => {
    const { panel, user } = await openBreach({ ticket: { state: "signed_off" } }, ASSESSOR);
    record(
      "post",
      `/tickets/${BREACH}/transitions`,
      409,
      apiError("conflict", SECRET, {
        reason: "documentation_incomplete",
        missingParts: ["measures", "risk_rating"],
      }),
    );
    await user.click(await within(panel).findByRole("button", { name: "Close the breach" }));
    const alert = await within(panel).findByText("The breach documentation is incomplete.");
    const missing = within(alert.parentElement as HTMLElement).getByRole("list", {
      name: "What is missing",
    });
    expect(within(missing).getByText("Measures")).toBeTruthy();
    expect(within(missing).getByText("Risk rating")).toBeTruthy();
    expect(document.body.textContent).not.toContain(SECRET);
  });

  it("closed: read only, no form and no step", async () => {
    const { panel } = await openBreach(
      {
        ticket: { state: "closed" },
        assessment: assessment({
          signOff: signOff({
            status: "approved",
            decidedBy: "dpo-ch-2",
            decidedAt: "2026-10-27T10:30:00Z",
          }),
        }),
      },
      ASSESSOR,
    );
    expect(await within(panel).findByTestId("assessment-view")).toBeTruthy();
    expect(within(panel).queryByRole("form", { name: "Breach assessment" })).toBeNull();
    expect(within(panel).queryByRole("button", { name: /Close the breach|Start/ })).toBeNull();
    expect(within(panel).queryByRole("button", { name: "Write draft" })).toBeNull();
  });
});

describe("the clocks per regime", () => {
  const LATE = [
    obligation("gdpr-art33", [
      { ruleId: "notification", dueAt: "2026-10-30T07:42:00Z", metAt: null },
    ]),
    obligation("fadp-art24", [
      { ruleId: "report", dueAt: "2026-10-30T07:42:00Z", metAt: null, kind: "target" },
      { ruleId: "subjects", dueAt: null, metAt: null, kind: "target" },
    ]),
  ];

  it("labels a legal deadline and a bank target differently", async () => {
    const { panel } = await openBreach({ ticket: { state: "notifying" }, obligations: LATE });
    const clocks = await within(panel).findByTestId("breach-clocks");
    const legal = await within(clocks).findByText("Notification to the authority");
    const target = within(clocks).getByText("Report to the FDPIC");
    const legalRow = legal.closest("li") as HTMLElement;
    const targetRow = target.closest("li") as HTMLElement;
    expect(within(legalRow).getByText("Legal deadline")).toBeTruthy();
    expect(within(legalRow).queryByText("Bank target")).toBeNull();
    expect(within(targetRow).getByText("Bank target")).toBeTruthy();
    expect(within(targetRow).queryByText("Legal deadline")).toBeNull();
    expect(legalRow.querySelector("[data-deadline-kind]")?.getAttribute("data-deadline-kind")).toBe(
      "statutory",
    );
    expect(
      targetRow.querySelector("[data-deadline-kind]")?.getAttribute("data-deadline-kind"),
    ).toBe("target");
  });

  it("a clock that needs no notice is not required, with its ground and signer (AN-059)", async () => {
    const dispensed = [
      obligation("fadp-art24", [
        {
          ruleId: "report",
          dueAt: "2026-10-30T07:42:00Z",
          metAt: "2026-10-28T09:00:00Z",
          kind: "target",
        },
        {
          ruleId: "subjects",
          dueAt: "2026-10-29T07:42:00Z",
          metAt: null,
          kind: "target",
          notRequired: {
            subjectInformation: "dispensed",
            ground: "encrypted",
            revision: 1,
            decidedBy: "dpo-ch-2",
            decidedAt: "2026-10-27T10:00:00Z",
          },
        },
      ]),
    ];
    const { panel } = await openBreach({ ticket: { state: "notifying" }, obligations: dispensed });
    const clocks = await within(panel).findByTestId("breach-clocks");
    const row = (await within(clocks).findByText("Inform the persons concerned")).closest(
      "li",
    ) as HTMLElement;
    expect(within(row).getByTestId("not-required").textContent).toContain(
      "Notice dispensed with: the data were unintelligible (encrypted)",
    );
    expect(row.textContent).toContain("signed off by");
    expect(row.textContent).not.toMatch(/Overdue/);
    const report = within(clocks).getByText("Report to the FDPIC").closest("li") as HTMLElement;
    expect(within(report).queryByTestId("not-required")).toBeNull();
  });

  it("a notice sent after the due time meets the clock, late (AN-059)", async () => {
    const late = [
      obligation("fadp-art24", [
        {
          ruleId: "subjects",
          dueAt: "2026-10-29T07:42:00Z",
          metAt: "2026-10-30T09:00:00Z",
          kind: "target",
        },
      ]),
    ];
    const { panel } = await openBreach({ ticket: { state: "notifying" }, obligations: late });
    const clocks = await within(panel).findByTestId("breach-clocks");
    const row = (await within(clocks).findByText("Inform the persons concerned")).closest(
      "li",
    ) as HTMLElement;
    expect(row.textContent).toContain("Met");
    expect(row.querySelector('[data-clock="met_late"]')?.textContent).toBe("after the due time");
  });

  it("notifying with a late statutory deadline: the submission asks for the reasons for the delay", async () => {
    vi.useFakeTimers({ toFake: ["Date"] });
    vi.setSystemTime(new Date(NOW));
    const { panel, user } = await openBreach({ ticket: { state: "notifying" }, obligations: LATE });
    const clocks = await within(panel).findByTestId("breach-clocks");
    const regime = (await within(clocks).findByText("GDPR Art. 33 notification")).closest(
      "li",
    ) as HTMLElement;
    expect(within(regime).getByText(/Overdue/)).toBeTruthy();
    await user.click(within(regime).getByRole("button", { name: "Record submission" }));
    const dialog = within(regime).getByRole("dialog");
    await user.type(within(dialog).getByLabelText("Authority reference"), "CNPD-2026-0042");
    const reason = within(dialog).getByLabelText("Reasons for the delay");
    const sent = record(
      "post",
      `/tickets/${BREACH}/reporting/gdpr-art33/submissions`,
      201,
      LATE[0] as object,
    );
    await user.click(within(dialog).getByRole("button", { name: "Record submission" }));
    expect(within(dialog).getByText("Give the reasons for the delay.")).toBeTruthy();
    expect(sent).toHaveLength(0);
    await user.type(reason, "The processor's report came in late.");
    await user.click(within(dialog).getByRole("button", { name: "Record submission" }));
    await waitFor(() => expect(sent).toHaveLength(1));
    expect(sent[0]).toMatchObject({
      ruleId: "notification",
      authorityReference: "CNPD-2026-0042",
      delayReason: "The processor's report came in late.",
    });
  });

  it("a bank target that passed asks for no reason; a missing approved draft is refused by its code", async () => {
    vi.useFakeTimers({ toFake: ["Date"] });
    vi.setSystemTime(new Date(NOW));
    const { panel, user } = await openBreach({ ticket: { state: "notifying" }, obligations: LATE });
    const clocks = await within(panel).findByTestId("breach-clocks");
    const regime = (await within(clocks).findByText("FADP Art. 24 report to the FDPIC")).closest(
      "li",
    ) as HTMLElement;
    await user.click(within(regime).getByRole("button", { name: "Record submission" }));
    const dialog = within(regime).getByRole("dialog");
    expect(within(dialog).queryByLabelText("Reasons for the delay")).toBeNull();
    await user.type(within(dialog).getByLabelText("Authority reference"), "FDPIC-DEMO-1");
    record(
      "post",
      `/tickets/${BREACH}/reporting/fadp-art24/submissions`,
      409,
      apiError("conflict", SECRET, { reason: "draft_not_approved" }),
    );
    await user.click(within(dialog).getByRole("button", { name: "Record submission" }));
    expect(
      await within(dialog).findByText(/once a draft for this report is approved/),
    ).toBeTruthy();
    expect(document.body.textContent).not.toContain(SECRET);
  });
});

describe("drafts and notices", () => {
  it("another approver of the team approves a draft with the hash the list gave", async () => {
    const { panel, user } = await openBreach({ ticket: { state: "notifying" }, drafts: [draft()] });
    const drafts = await within(panel).findByTestId("breach-drafts");
    expect(await within(drafts).findByText("Waiting for approval")).toBeTruthy();
    const decided = record(
      "post",
      `/breaches/${BREACH}/drafts/${DRAFT_ID}/decision`,
      200,
      draft({ status: "approved", decidedBy: "dpo-ch-2", decidedAt: NOW }),
    );
    await user.click(within(drafts).getByRole("button", { name: "Approve" }));
    await waitFor(() =>
      expect(decided).toEqual([{ decision: "approve", note: "", sha256: SHA_DRAFT }]),
    );
  });

  it("the author sees no approve on their own draft", async () => {
    const { panel } = await openBreach(
      { ticket: { state: "notifying" }, drafts: [draft()] },
      ASSESSOR,
    );
    const drafts = await within(panel).findByTestId("breach-drafts");
    await within(drafts).findByText("Waiting for approval");
    expect(within(drafts).queryByRole("button", { name: "Approve" })).toBeNull();
  });

  it("a lapsed draft is refused by its code and the list reloads, nothing is resubmitted", async () => {
    let reads = 0;
    serveBreach({ ticket: { state: "notifying" } }, DEPUTY);
    server.use(
      http.get(apiUrl(`/breaches/${BREACH}/drafts`), () => {
        reads += 1;
        return HttpResponse.json([draft()]);
      }),
    );
    const { user } = await renderApp(`/tickets/${BREACH}`);
    const drafts = await screen.findByTestId("breach-drafts");
    await within(drafts).findByText("Waiting for approval");
    const decided = record(
      "post",
      `/breaches/${BREACH}/drafts/${DRAFT_ID}/decision`,
      409,
      apiError("conflict", SECRET, { reason: "draft_lapsed" }),
    );
    const before = reads;
    await user.click(within(drafts).getByRole("button", { name: "Approve" }));
    expect(
      await within(drafts).findByText(/written from an older revision\. The list was reloaded/),
    ).toBeTruthy();
    await waitFor(() => expect(reads).toBeGreaterThan(before));
    expect(decided).toHaveLength(1);
  });

  it("a notice without a section says so and offers no approve", async () => {
    const partial = notice({ sections: [{ section: "contact", textMd: "The DPO." }] });
    const { panel } = await openBreach({ ticket: { state: "notifying" }, notices: [partial] });
    const notices = await within(panel).findByTestId("breach-notices");
    expect(
      await within(notices).findByText(/Missing: Type of breach, Likely consequences/),
    ).toBeTruthy();
    expect(within(notices).queryByRole("button", { name: "Approve" })).toBeNull();
  });

  it("a complete notice is approved by another approver with its hash", async () => {
    const { panel, user } = await openBreach({
      ticket: { state: "notifying" },
      notices: [notice()],
    });
    const notices = await within(panel).findByTestId("breach-notices");
    const decided = record(
      "post",
      `/breaches/${BREACH}/notices/${NOTICE_ID}/decision`,
      200,
      notice(),
    );
    await user.click(await within(notices).findByRole("button", { name: "Approve" }));
    await waitFor(() =>
      expect(decided).toEqual([{ decision: "approve", note: "", sha256: SHA_NOTICE }]),
    );
  });

  it("records an approved notice as sent: channel, count, time and reference, never recipients", async () => {
    const approved = notice({
      status: "approved",
      decidedBy: "dpo-ch-2",
      decidedAt: "2026-10-27T13:00:00Z",
    });
    const { panel, user } = await openBreach(
      { ticket: { state: "notifying" }, notices: [approved] },
      ASSESSOR,
    );
    const notices = await within(panel).findByTestId("breach-notices");
    await user.click(await within(notices).findByRole("button", { name: "Record as sent" }));
    const form = within(notices).getByRole("form", { name: "Record as sent" });
    await user.type(within(form).getByLabelText("Number of recipients"), "350");
    await user.type(within(form).getByLabelText("Mailing reference"), "MAIL-DEMO-48301");
    const sent = record("post", `/breaches/${BREACH}/notices/${NOTICE_ID}/sent`, 200, approved);
    await user.click(within(form).getByRole("button", { name: "Record sending" }));
    await waitFor(() => expect(sent).toHaveLength(1));
    expect(sent[0]).toMatchObject({
      channel: "letter",
      recipientCount: 350,
      mailingReference: "MAIL-DEMO-48301",
    });
    expect(Object.keys(sent[0] as object).sort()).toEqual([
      "channel",
      "mailingReference",
      "recipientCount",
      "sentAt",
    ]);
  });
});

describe("the notice's Sent at (AN-041)", () => {
  /**
   * The field has minute precision; the API refuses a sending before the approval
   * (422 `sent_before_approval`), found by spec 22 when both fell in the same minute.
   */
  const APPROVED_AT = "2026-10-30T11:58:30Z";

  async function openSentForm(decidedAt: string | null) {
    const approved = notice({ status: "approved", decidedBy: "dpo-ch-2", decidedAt });
    const { panel, user } = await openBreach(
      { ticket: { state: "notifying" }, notices: [approved] },
      ASSESSOR,
    );
    const notices = await within(panel).findByTestId("breach-notices");
    await user.click(await within(notices).findByRole("button", { name: "Record as sent" }));
    const form = within(notices).getByRole("form", { name: "Record as sent" });
    await user.type(within(form).getByLabelText("Number of recipients"), "350");
    await user.type(within(form).getByLabelText("Mailing reference"), "MAIL-DEMO-48301");
    const sent = record("post", `/breaches/${BREACH}/notices/${NOTICE_ID}/sent`, 200, approved);
    const sentAt = within(form).getByLabelText<HTMLInputElement>("Sent at");
    const submit = () => user.click(within(form).getByRole("button", { name: "Record sending" }));
    return { form, sent, sentAt, submit };
  }

  it("never defaults before an approval made in the same minute", async () => {
    vi.useFakeTimers({ toFake: ["Date"] });
    const fifteenSecondsAfterTheApproval = new Date("2026-10-30T11:58:45Z");
    vi.setSystemTime(fifteenSecondsAfterTheApproval);
    const { sent, sentAt, submit } = await openSentForm(APPROVED_AT);
    const theMinuteAfterTheApproval = "2026-10-30T11:59:00Z";
    expect(sentAt.value).toBe(toLocalInputValue(theMinuteAfterTheApproval));
    await submit();
    await waitFor(() => expect(sent).toHaveLength(1));
    const at = (sent[0] as { sentAt: string }).sentAt;
    expect(Date.parse(at)).toBeGreaterThanOrEqual(Date.parse(APPROVED_AT));
    expect(at).toBe("2026-10-30T11:59:00.000Z");
  });

  it("defaults to the current minute when the approval lies before it", async () => {
    vi.useFakeTimers({ toFake: ["Date"] });
    vi.setSystemTime(new Date("2026-10-30T12:03:20Z"));
    const { sent, sentAt, submit } = await openSentForm(APPROVED_AT);
    expect(sentAt.value).toBe(toLocalInputValue("2026-10-30T12:03:00Z"));
    await submit();
    await waitFor(() => expect(sent).toHaveLength(1));
    expect((sent[0] as { sentAt: string }).sentAt).toBe("2026-10-30T12:03:00.000Z");
  });

  it("never defaults before an approval the client clock has not reached yet", async () => {
    vi.useFakeTimers({ toFake: ["Date"] });
    const aClientClockBehindTheServersApproval = new Date("2026-10-30T11:57:10Z");
    vi.setSystemTime(aClientClockBehindTheServersApproval);
    const { sentAt } = await openSentForm(APPROVED_AT);
    expect(sentAt.value).toBe(toLocalInputValue("2026-10-30T11:59:00Z"));
  });

  it("refuses a time before the approval with the API's code, before any call", async () => {
    vi.useFakeTimers({ toFake: ["Date"] });
    vi.setSystemTime(new Date("2026-10-30T12:03:20Z"));
    const { form, sent, sentAt, submit } = await openSentForm(APPROVED_AT);
    const theApprovalsOwnMinute = "2026-10-30T11:58:00Z";
    for (const earlier of [theApprovalsOwnMinute, "2026-10-29T09:00:00Z"]) {
      fireEvent.change(sentAt, { target: { value: toLocalInputValue(earlier) } });
      await submit();
      expect(within(form).getByRole("alert").textContent).toBe(
        "The sending cannot be before the approval.",
      );
    }
    expect(sent).toHaveLength(0);
    const theApprovalsMinuteRoundedUp = "2026-10-30T11:59:00Z";
    fireEvent.change(sentAt, { target: { value: toLocalInputValue(theApprovalsMinuteRoundedUp) } });
    await submit();
    await waitFor(() => expect(sent).toHaveLength(1));
  });

  it("shows the approval the sending may not precede", async () => {
    const { form } = await openSentForm(APPROVED_AT);
    expect(within(form).getByText(/Not before the approval:/)).toBeTruthy();
  });

  it("without an approval time, defaults to the current minute and leaves the rule to the API", async () => {
    vi.useFakeTimers({ toFake: ["Date"] });
    vi.setSystemTime(new Date("2026-10-30T12:03:20Z"));
    const { form, sentAt } = await openSentForm(null);
    expect(sentAt.value).toBe(toLocalInputValue("2026-10-30T12:03:00Z"));
    expect(within(form).queryByText(/Not before the approval:/)).toBeNull();
  });
});

describe("a cid breach for a reader without need-to-know", () => {
  const masked = assessment({
    content: {
      ...CONTENT,
      consequencesMd: MASK,
      measuresMd: MASK,
      rationaleMd: MASK,
      dataCategories: ["client_identifying"],
    },
    maskedFields: ["content.consequencesMd", "content.measuresMd", "content.rationaleMd"],
  });

  it("shows the mask as the API returns it, and nothing tries to unmask", async () => {
    const { panel } = await openBreach(
      {
        ticket: { classification: "cid", state: "closed" },
        assessment: masked,
        drafts: [
          draft({
            textMd: MASK,
            status: "approved",
            decidedBy: "dpo-ch-2",
            decidedAt: NOW,
            maskedFields: ["textMd"],
          }),
        ],
        notices: [
          notice({
            sections: [{ section: "contact", textMd: MASK }],
            maskedFields: ["sections.textMd"],
          }),
        ],
      },
      AUDITOR,
    );
    const view = await within(panel).findByTestId("assessment-view");
    expect(view.querySelectorAll("[data-cid-masked]").length).toBeGreaterThanOrEqual(3);
    const drafts = within(panel).getByTestId("breach-drafts");
    await waitFor(() => expect(drafts.querySelector("[data-cid-masked]")).not.toBeNull());
    expect(within(panel).queryByRole("button", { name: /reveal|unmask|show/i })).toBeNull();
    expect(document.body.textContent).not.toContain("Invoices with IBANs");
  });

  it("a masked editor sends the mask back, never a guess", async () => {
    const { panel, user } = await openBreach(
      { ticket: { classification: "cid" }, assessment: masked },
      ASSESSOR,
    );
    const form = await within(panel).findByRole("form", { name: "Breach assessment" });
    expect(within(form).getAllByText(/Saving keeps the stored text/)).toHaveLength(3);
    const saved = record("put", `/breaches/${BREACH}/assessment`, 200, masked);
    await user.click(within(form).getByRole("button", { name: "Save revision" }));
    await waitFor(() => expect(saved).toHaveLength(1));
    expect((saved[0] as { content: Record<string, unknown> }).content).toMatchObject({
      consequencesMd: MASK,
      measuresMd: MASK,
      rationaleMd: MASK,
    });
  });
});

describe("a cleared reader whose real text reads like the marker (AN-079)", () => {
  it("reads it as text: only maskedFields masks, never the value", async () => {
    const { panel } = await openBreach(
      {
        assessment: assessment({ content: { ...CONTENT, rationaleMd: MASK }, maskedFields: [] }),
        drafts: [draft({ textMd: MASK, maskedFields: [] })],
        notices: [notice({ sections: [{ section: "contact", textMd: MASK }], maskedFields: [] })],
      },
      AUDITOR,
    );
    const view = await within(panel).findByTestId("assessment-view");
    expect(view.textContent).toContain(MASK);
    expect(view.querySelector("[data-cid-masked]")).toBeNull();
    const drafts = within(panel).getByTestId("breach-drafts");
    await waitFor(() => expect(drafts.textContent).toContain(MASK));
    expect(drafts.querySelector("[data-cid-masked]")).toBeNull();
    await waitFor(() =>
      expect(within(panel).getByTestId("breach-notices").textContent).toContain(MASK),
    );
    expect(panel.querySelector("[data-cid-masked]")).toBeNull();
  });
});

describe("resilience and access", () => {
  it("a breach API outage degrades only the breach section; the work item page loads", async () => {
    const { panel } = await openBreach({ outage: 503 });
    expect(
      await screen.findByRole("heading", { level: 1, name: /Mailbox reachable/ }),
    ).toBeTruthy();
    expect(
      (await within(panel).findAllByText(/Breach handling is not available right now/)).length,
    ).toBeGreaterThan(0);
    expect(document.body.textContent).not.toContain(SECRET);
  });

  it("the auditor reads, with no step and no form", async () => {
    const { panel } = await openBreach({ drafts: [draft()] }, AUDITOR);
    expect(await within(panel).findByTestId("assessment-view")).toBeTruthy();
    expect(within(panel).getByText(/You read this breach/)).toBeTruthy();
    expect(within(panel).queryByRole("button")).toBeNull();
  });
});

describe("the reasons for the delay: the server decides (AN-051)", () => {
  /** The cached clock says the notification is still ahead (stale): the server says late. */
  const AHEAD = [
    obligation("gdpr-art33", [
      { ruleId: "notification", dueAt: "2026-10-30T18:00:00Z", metAt: null },
    ]),
  ];

  it("a 422 delay_reason_required shows the field, keeps it, and the retry sends the reason", async () => {
    vi.useFakeTimers({ toFake: ["Date"] });
    vi.setSystemTime(new Date(NOW));
    const { panel, user } = await openBreach({
      ticket: { state: "notifying" },
      obligations: AHEAD,
    });
    const clocks = await within(panel).findByTestId("breach-clocks");
    const regime = (await within(clocks).findByText("GDPR Art. 33 notification")).closest(
      "li",
    ) as HTMLElement;
    await user.click(within(regime).getByRole("button", { name: "Record submission" }));
    const dialog = within(regime).getByRole("dialog");
    expect(within(dialog).queryByLabelText("Reasons for the delay")).toBeNull();
    await user.type(within(dialog).getByLabelText("Authority reference"), "CNPD-2026-0043");
    const path = `/tickets/${BREACH}/reporting/gdpr-art33/submissions`;
    const refused = record(
      "post",
      path,
      422,
      apiError("validation_failed", SECRET, {
        field: "delayReason",
        reason: "delay_reason_required",
      }),
    );
    await user.click(within(dialog).getByRole("button", { name: "Record submission" }));
    await waitFor(() => expect(refused).toHaveLength(1));
    /** The breach is refetched after the refusal (still "ahead"): the field stays. */
    const reason = await within(dialog).findByLabelText("Reasons for the delay");
    await waitFor(() =>
      expect(within(dialog).getByLabelText("Reasons for the delay")).toBe(reason),
    );
    await user.click(within(dialog).getByRole("button", { name: "Record submission" }));
    expect(within(dialog).getByText("Give the reasons for the delay.")).toBeTruthy();
    expect(refused).toHaveLength(1);
    const sent = record("post", path, 201, AHEAD[0] as object);
    await user.type(reason, "The supervisory authority's portal was unavailable.");
    await user.click(within(dialog).getByRole("button", { name: "Record submission" }));
    await waitFor(() => expect(sent).toHaveLength(1));
    expect(sent[0]).toMatchObject({
      ruleId: "notification",
      delayReason: "The supervisory authority's portal was unavailable.",
    });
  });
});
