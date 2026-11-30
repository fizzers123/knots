import { screen, waitFor, within } from "@testing-library/react";
import { describe, expect, it } from "vitest";

import { apiError } from "../findings/test/helpers";
import { renderApp } from "../shell/test/render";
import {
  BREACH,
  delayReason,
  discovery,
  lateSubmission,
  MASK,
  obligation,
  record,
  SECRET,
  serveBreach,
  SUBMISSION_ID,
  type BreachWorld,
} from "./test/fixtures";

const DPO = { id: "dpo-ch-1", roles: ["approver"], groups: ["dpo-ch"] };
const AUDITOR = { id: "aweber", roles: ["auditor"], groups: [] };
const REASON = "The awareness was corrected after the notification was sent.";
const OBLIGATIONS = [
  obligation("gdpr-art33", [
    {
      ruleId: "notification",
      dueAt: "2026-10-30T07:42:00Z",
      metAt: "2026-10-30T08:00:00Z",
    },
  ]),
];

async function openLate(world: BreachWorld, who = DPO) {
  serveBreach({ ticket: { state: "notifying" }, obligations: OBLIGATIONS, ...world }, who);
  const rendered = await renderApp(`/tickets/${BREACH}`);
  const section = await screen.findByTestId("breach-late-submissions");
  return { ...rendered, section };
}

describe("a submission late after a correction of awareness", () => {
  it("shows nothing while every submission is on time", async () => {
    serveBreach({ obligations: OBLIGATIONS }, DPO);
    await renderApp(`/tickets/${BREACH}`);
    await screen.findByTestId("breach-clocks");
    await screen.findByTestId("discovered-at");
    expect(screen.queryByTestId("breach-late-submissions")).toBeNull();
  });

  it("the DPO gives the reasons, bound to the due time shown", async () => {
    const world = { discovery: discovery({ lateSubmissions: [lateSubmission()] }) };
    const { section, user } = await openLate(world);
    expect(within(section).getByText("Late, reason missing")).toBeTruthy();
    const form = within(section).getByRole("form", { name: "Give the reasons for the delay" });
    const given = record(
      "post",
      `/breaches/${BREACH}/delay-reasons`,
      200,
      discovery({
        lateSubmissions: [lateSubmission({ reasonMissing: false, reasons: [delayReason()] })],
      }),
    );
    await user.type(within(form).getByLabelText("Reasons for the delay"), REASON);
    await user.click(within(form).getByRole("button", { name: "Give the reasons for the delay" }));
    await waitFor(() =>
      expect(given).toEqual([
        { submissionId: SUBMISSION_ID, dueAt: "2026-10-30T07:42:00Z", reason: REASON },
      ]),
    );
  });

  it("refuses a short reason before sending", async () => {
    const world = { discovery: discovery({ lateSubmissions: [lateSubmission()] }) };
    const { section, user } = await openLate(world);
    const form = within(section).getByRole("form", { name: "Give the reasons for the delay" });
    const given = record("post", `/breaches/${BREACH}/delay-reasons`, 200, discovery());
    await user.type(within(form).getByLabelText("Reasons for the delay"), "Late.");
    await user.click(within(form).getByRole("button", { name: "Give the reasons for the delay" }));
    expect(await within(form).findByText(/at least 20 characters/)).toBeTruthy();
    expect(given).toEqual([]);
  });

  it("shows a refusal by its code, never by its text", async () => {
    const world = { discovery: discovery({ lateSubmissions: [lateSubmission()] }) };
    const { section, user } = await openLate(world);
    record(
      "post",
      `/breaches/${BREACH}/delay-reasons`,
      409,
      apiError("conflict", SECRET, { reason: "due_moved" }),
    );
    const form = within(section).getByRole("form", { name: "Give the reasons for the delay" });
    await user.type(within(form).getByLabelText("Reasons for the delay"), REASON);
    await user.click(within(form).getByRole("button", { name: "Give the reasons for the delay" }));
    expect(await within(section).findByText(/The due time moved/)).toBeTruthy();
    expect(document.body.textContent).not.toContain(SECRET);
  });

  it("the auditor reads the reasons given, masked as the API names them, and gets no form", async () => {
    const world = {
      discovery: discovery({
        lateSubmissions: [
          lateSubmission({ reasonMissing: false, reasons: [delayReason({ reason: MASK })] }),
        ],
        maskedFields: ["lateSubmissions.reasons.reason"],
      }),
    };
    const { section } = await openLate(world, AUDITOR);
    expect(within(section).getByText("Late, reasons given")).toBeTruthy();
    expect(within(section).getAllByTestId("delay-reason")).toHaveLength(1);
    expect(section.querySelectorAll("[data-cid-masked]").length).toBe(1);
    expect(
      within(section).queryByRole("form", { name: "Give the reasons for the delay" }),
    ).toBeNull();
  });

  it("a reason that reads like the marker is text unless the API names it masked", async () => {
    const world = {
      discovery: discovery({
        lateSubmissions: [
          lateSubmission({ reasonMissing: false, reasons: [delayReason({ reason: MASK })] }),
        ],
      }),
    };
    const { section } = await openLate(world, AUDITOR);
    expect(section.querySelectorAll("[data-cid-masked]").length).toBe(0);
    expect(within(section).getByTestId("delay-reason").textContent).toContain(MASK);
  });

  it("a second correction asks again: the first reason stays and the form returns", async () => {
    const world = {
      discovery: discovery({
        lateSubmissions: [
          lateSubmission({
            dueAt: "2026-10-30T07:12:00Z",
            reasons: [delayReason()],
          }),
        ],
      }),
    };
    const { section } = await openLate(world);
    expect(within(section).getByText("Late, reason missing")).toBeTruthy();
    expect(within(section).getAllByTestId("delay-reason")).toHaveLength(1);
    expect(
      within(section).getByRole("form", { name: "Give the reasons for the delay" }),
    ).toBeTruthy();
  });
});
