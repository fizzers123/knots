import { screen, waitFor, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { apiError, capture, serveMe } from "../findings/test/helpers";
import { renderApp } from "../shell/test/render";
import { raiseTargets } from "./model";
import {
  aliasesInDom,
  CASE_ID,
  insiderCase,
  serveCase,
  TRIGGER_ID,
  type CaseWorld,
} from "./test/fixtures";

const NOW = "2026-11-05T10:00:00Z";
const ESUTTER = { id: "esutter", roles: ["analyst_l2"], groups: ["insider-risk"] };
const AWEBER = { id: "aweber", roles: ["auditor"], groups: [] };
type Person = typeof ESUTTER;
const NOTE = "HR's referral now quotes the client list Subject A copied to USB.";
const RAISE = `/insider-cases/${CASE_ID}/classification`;

const TRIGGER_RAISE = {
  id: "2e3f4051-6b7c-4d8e-9fa0-1b2c3d4e5f62",
  ticketId: CASE_ID,
  source: "trigger",
  fromClassification: "confidential",
  toClassification: "cid",
  triggerTicketId: TRIGGER_ID,
  raisedBy: null,
  raisedAt: "2026-11-03T08:30:00Z",
  note: null,
};
const PERSON_RAISE = {
  ...TRIGGER_RAISE,
  id: "3f405162-7c8d-4e9f-8a01-2c3d4e5f6a73",
  source: "investigator",
  triggerTicketId: null,
  raisedBy: "esutter",
  note: NOTE,
};

beforeEach(() => {
  vi.useFakeTimers({ toFake: ["Date"] });
  vi.setSystemTime(new Date(NOW));
});

afterEach(() => {
  vi.useRealTimers();
});

async function openCase(who: Person, world: CaseWorld) {
  serveMe(who.roles, who.groups, who.id);
  serveCase(world);
  const rendered = await renderApp(`/insider-cases/${CASE_ID}`);
  const panel = await screen.findByTestId("insider-classification");
  return { ...rendered, panel };
}

describe("where the classification came from", () => {
  it("a case never raised says it was classified at the opening", async () => {
    const { panel } = await openCase(ESUTTER, { insiderCase: insiderCase() });
    expect(within(panel).getByText(/Classified at the opening/)).toBeTruthy();
    expect(within(panel).queryByTestId("insider-raise")).toBeNull();
  });

  it("a raise by the trigger names the trigger and when", async () => {
    const { panel } = await openCase(AWEBER, {
      insiderCase: insiderCase({ classificationRaises: [TRIGGER_RAISE] }),
    });
    const [raise] = within(panel).getAllByTestId("insider-raise");
    expect(raise?.textContent).toContain(
      "Raised from Confidential to Client identifying data because its trigger rose:",
    );
    expect(raise?.textContent).toContain(TRIGGER_ID);
    expect(raise?.querySelector("time")).not.toBeNull();
    expect(aliasesInDom()).toEqual([]);
  });

  it("a person's raise shows who and the note, masked for a reader without clearance", async () => {
    const { panel } = await openCase(ESUTTER, {
      insiderCase: insiderCase({
        classificationRaises: [
          PERSON_RAISE,
          { ...PERSON_RAISE, id: TRIGGER_RAISE.id, note: "[CID masked]", masked: true },
        ],
      }),
    });
    const [shown, masked] = within(panel).getAllByTestId("insider-raise");
    expect(shown?.textContent).toContain("by esutter");
    expect(shown?.textContent).toContain(NOTE);
    expect(masked?.textContent).not.toContain("[CID masked]");
    expect(masked?.querySelector("[data-cid-masked='true']")).not.toBeNull();
  });
});

describe("raising the case", () => {
  it("the owning team raises a confidential case to cid with a note", async () => {
    const raised = capture(
      "post",
      RAISE,
      200,
      insiderCase({ classificationRaises: [PERSON_RAISE] }),
    );
    const { user, panel } = await openCase(ESUTTER, {
      insiderCase: insiderCase({ classification: "confidential" }),
    });
    const form = within(panel).getByRole("form", { name: "Raise the classification" });
    await user.click(within(form).getByRole("button", { name: "Raise" }));
    expect(await within(form).findByRole("alert")).toBeTruthy();
    expect(raised.count()).toBe(0);
    await user.type(within(form).getByLabelText("Note"), NOTE);
    await user.click(within(form).getByRole("button", { name: "Raise" }));
    await waitFor(() => expect(raised.bodies).toEqual([{ classification: "cid", note: NOTE }]));
  });

  it("a cid case offers no raise, and nobody outside the team gets the form", async () => {
    await openCase(ESUTTER, { insiderCase: insiderCase({ classification: "cid" }) });
    expect(screen.queryByRole("form", { name: "Raise the classification" })).toBeNull();
  });

  it("an auditor gets no form", async () => {
    await openCase(AWEBER, { insiderCase: insiderCase({ classification: "confidential" }) });
    expect(screen.queryByRole("form", { name: "Raise the classification" })).toBeNull();
  });

  it("a refusal shows by its code, never the API's text", async () => {
    capture(
      "post",
      RAISE,
      422,
      apiError("validation_failed", "u10227 is cid", { reason: "classification_not_raised" }),
    );
    const { user, panel } = await openCase(ESUTTER, {
      insiderCase: insiderCase({ classification: "confidential" }),
    });
    const form = within(panel).getByRole("form", { name: "Raise the classification" });
    await user.type(within(form).getByLabelText("Note"), NOTE);
    await user.click(within(form).getByRole("button", { name: "Raise" }));
    expect(
      await within(form).findByText(/only ever raised. Choose a level above its own/),
    ).toBeTruthy();
    expect(aliasesInDom()).toEqual([]);
  });
});

describe("the levels above", () => {
  it("are above the case's own only", () => {
    expect(raiseTargets("confidential")).toEqual(["cid"]);
    expect(raiseTargets("cid")).toEqual([]);
    expect(raiseTargets("internal")).toEqual([]);
  });
});
