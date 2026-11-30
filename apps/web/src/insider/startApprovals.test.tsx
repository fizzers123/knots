import { screen, waitFor, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { apiError, capture, serveMe } from "../findings/test/helpers";
import { renderApp } from "../shell/test/render";
import {
  aliasesInDom,
  CASE_ID,
  insiderCase,
  serveCase,
  START_ID,
  startApproval,
  WHISTLEBLOWING_TRIGGER,
  type CaseWorld,
} from "./test/fixtures";

const NOW = "2026-11-05T10:00:00Z";
const PFREI = { id: "pfrei", roles: ["analyst_l2"], groups: ["insider-risk"] };
const YLANG = { id: "ylang", roles: ["legal_counsel"], groups: ["legal"] };
const HBAER = { id: "hbaer", roles: ["hr_case_officer"], groups: ["hr-er"] };
const AWEBER = { id: "aweber", roles: ["auditor"], groups: [] };
const TEAM_AND_LEGAL = {
  id: "pfrei",
  roles: ["analyst_l2", "legal_counsel"],
  groups: ["insider-risk", "legal"],
};
type Person = typeof PFREI;
const NOTE = "The report names a concrete act; an investigation is proportionate.";

beforeEach(() => {
  vi.useFakeTimers({ toFake: ["Date"] });
  vi.setSystemTime(new Date(NOW));
});

afterEach(() => {
  vi.useRealTimers();
});

function whistleblowing(overrides: Record<string, unknown> = {}) {
  return insiderCase({ state: "open", trigger: WHISTLEBLOWING_TRIGGER, ...overrides });
}

async function openCase(who: Person, world: CaseWorld) {
  serveMe(who.roles, who.groups, who.id);
  serveCase(world);
  const rendered = await renderApp(`/insider-cases/${CASE_ID}`);
  const panel = await screen.findByTestId("insider-start-approvals");
  return { ...rendered, panel };
}

const ASK = "Ask Legal to approve the start";
const DECISION = `/insider-cases/${CASE_ID}/start-approvals/${START_ID}/decision`;

describe("the states of Legal's approval to start", () => {
  it("none: the owning team asks Legal, with no body", async () => {
    const asked = capture(
      "post",
      `/insider-cases/${CASE_ID}/start-approvals`,
      201,
      startApproval(),
    );
    const { user, panel } = await openCase(PFREI, { insiderCase: whistleblowing() });
    expect(within(panel).getByText("Legal has not been asked yet.")).toBeTruthy();
    await user.click(within(panel).getByRole("button", { name: ASK }));
    await waitFor(() => expect(asked.count()).toBe(1));
    expect(
      await within(panel).findByText("Legal is asked. The case stays open until Legal decides."),
    ).toBeTruthy();
    expect(aliasesInDom()).toEqual([]);
  });

  it("requested: the requester waits and is offered no decision", async () => {
    const { panel } = await openCase(PFREI, {
      insiderCase: whistleblowing({ startApprovals: [startApproval()] }),
    });
    expect(within(panel).getByText("Waits for Legal's decision.")).toBeTruthy();
    expect(within(panel).getByText("Waits for Legal")).toBeTruthy();
    expect(within(panel).queryByRole("button", { name: ASK })).toBeNull();
    expect(within(panel).queryByRole("group", { name: "Decide the start" })).toBeNull();
  });

  it("requested: Legal decides with a required note", async () => {
    const decided = capture(
      "post",
      DECISION,
      200,
      startApproval({
        status: "approved",
        decidedBy: "ylang",
        decidedAt: NOW,
        note: NOTE,
      }),
    );
    const { user, panel } = await openCase(YLANG, {
      insiderCase: whistleblowing({ startApprovals: [startApproval()] }),
    });
    const form = within(panel).getByRole("group", { name: "Decide the start" });
    const approveWithoutANote = within(form).getByRole("button", { name: "Approve" });
    expect(approveWithoutANote.hasAttribute("disabled")).toBe(true);
    expect(decided.count()).toBe(0);
    await user.type(within(form).getByLabelText("Note (one line)"), NOTE);
    await user.click(within(form).getByRole("button", { name: "Approve" }));
    await waitFor(() => expect(decided.bodies).toEqual([{ decision: "approve", note: NOTE }]));
  });

  it("requested: Legal who asked as a team member is never offered the decision", async () => {
    const { panel } = await openCase(TEAM_AND_LEGAL, {
      insiderCase: whistleblowing({ startApprovals: [startApproval()] }),
    });
    expect(within(panel).queryByRole("group", { name: "Decide the start" })).toBeNull();
  });

  it("rejected: shows Legal's note and the team may ask again", async () => {
    const { panel } = await openCase(PFREI, {
      insiderCase: whistleblowing({
        startApprovals: [
          startApproval({
            status: "rejected",
            decidedBy: "ylang",
            decidedAt: "2026-11-03T09:00:00Z",
            note: "The report needs the reporter's follow-up first.",
          }),
        ],
      }),
    });
    expect(within(panel).getByText("Rejected")).toBeTruthy();
    expect(
      within(panel).getByText("The report needs the reporter's follow-up first."),
    ).toBeTruthy();
    expect(within(panel).getByRole("button", { name: ASK })).toBeTruthy();
  });

  it("approved: the start is open to the team, and nobody asks again", async () => {
    const { panel } = await openCase(PFREI, {
      insiderCase: whistleblowing({
        startApprovals: [
          startApproval({ status: "approved", decidedBy: "ylang", decidedAt: NOW, note: NOTE }),
        ],
      }),
    });
    expect(
      within(panel).getByText("Legal approved the start. The investigation can begin."),
    ).toBeTruthy();
    expect(within(panel).queryByRole("button", { name: ASK })).toBeNull();
    expect(
      screen.queryByText(
        "A case from a whistleblowing report stays open until Legal has approved it.",
      ),
    ).toBeNull();
    expect(screen.getByRole("button", { name: "Start the investigation" })).toBeTruthy();
  });

  it.each([
    ["HR", HBAER],
    ["the auditor", AWEBER],
  ])("offers %s neither the request nor the decision", async (_who, person) => {
    const { panel } = await openCase(person, {
      insiderCase: whistleblowing({ startApprovals: [startApproval()] }),
      evidenceStatus: 404,
    });
    expect(within(panel).queryByRole("button", { name: ASK })).toBeNull();
    expect(within(panel).queryByRole("group", { name: "Decide the start" })).toBeNull();
  });

  it("is absent for a case from any other trigger", async () => {
    serveMe(PFREI.roles, PFREI.groups, PFREI.id);
    serveCase({ insiderCase: insiderCase({ state: "open" }) });
    await renderApp(`/insider-cases/${CASE_ID}`);
    await screen.findByTestId("insider-case");
    expect(screen.queryByTestId("insider-start-approvals")).toBeNull();
  });
});

describe("refusals by code", () => {
  it.each([
    ["request_pending", 409, "A request waits for Legal already."],
    ["legal_approval_given", 409, "Legal approved the start already."],
    [
      "legal_approval_not_required",
      409,
      "Not needed: only a case from a whistleblowing report needs Legal's approval to start.",
    ],
    ["case_not_open", 409, "Not possible: the case is no longer open."],
    ["no_rule", 403, "Not permitted for your role."],
  ])("explains a refused request %s by its code", async (reason, status, text) => {
    capture(
      "post",
      `/insider-cases/${CASE_ID}/start-approvals`,
      status,
      apiError(status === 403 ? "forbidden" : "conflict", "user u10227 Demo Employee C", {
        reason,
      }),
    );
    const { user, panel } = await openCase(PFREI, { insiderCase: whistleblowing() });
    await user.click(within(panel).getByRole("button", { name: ASK }));
    const alert = await within(panel).findByRole("alert");
    expect(alert.textContent).toContain(text);
    expect(aliasesInDom()).toEqual([]);
  });

  it.each([
    ["self_approval", 403, "You asked for this, so another person decides it."],
    ["not_eligible_approver", 403, "This step is not yours to decide."],
    ["request_decided", 409, "This request is decided already."],
    ["note_required", 422, "Write a note with the decision."],
  ])("explains a refused decision %s by its code", async (reason, status, text) => {
    capture(
      "post",
      DECISION,
      status,
      apiError(
        status === 403 ? "forbidden" : status === 409 ? "conflict" : "validation_failed",
        "Demo Employee C (u10227)",
        { reason },
      ),
    );
    const { user, panel } = await openCase(YLANG, {
      insiderCase: whistleblowing({ startApprovals: [startApproval()] }),
    });
    const form = within(panel).getByRole("group", { name: "Decide the start" });
    await user.type(within(form).getByLabelText("Note (one line)"), NOTE);
    await user.click(within(form).getByRole("button", { name: "Reject" }));
    const alert = await within(form).findByRole("alert");
    expect(alert.textContent).toContain(text);
    expect(aliasesInDom()).toEqual([]);
  });
});
