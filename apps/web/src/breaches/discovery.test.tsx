import { fireEvent, screen, waitFor, within } from "@testing-library/react";
import { describe, expect, it } from "vitest";

import { toLocalInputValue } from "../findings/shared";
import { apiError } from "../findings/test/helpers";
import { renderApp } from "../shell/test/render";
import {
  BREACH,
  discovery,
  discoveryRequest,
  MASK,
  record,
  SECRET,
  serveBreach,
  SHA_DISCOVERY,
  type BreachWorld,
} from "./test/fixtures";

const ASSESSOR = { id: "dpo-ch-1", roles: ["approver"], groups: ["dpo-ch"] };
const DEPUTY = { id: "dpo-ch-2", roles: ["approver"], groups: ["dpo-ch"] };
const AUDITOR = { id: "aweber", roles: ["auditor"], groups: [] };
const REASON = "The processor's first mail reached the DPO earlier than noted.";

async function openDiscovery(world: BreachWorld = {}, who = DEPUTY) {
  serveBreach(world, who);
  const rendered = await renderApp(`/tickets/${BREACH}`);
  const section = await screen.findByTestId("breach-discovery");
  await within(section).findByTestId("discovered-at");
  return { ...rendered, section };
}

describe("the awareness of a breach", () => {
  it("shows when the controller became aware and why", async () => {
    const { section } = await openDiscovery({}, AUDITOR);
    expect(within(section).getByTestId("discovered-at").textContent).not.toBe("");
    expect(within(section).getByText(/The analyst confirmed mailbox access/)).toBeTruthy();
    expect(within(section).getByText("Never corrected.")).toBeTruthy();
    expect(within(section).queryByRole("form", { name: "Ask for a correction" })).toBeNull();
  });

  it("the DPO asks for an earlier moment with a reason; nothing moves yet", async () => {
    const { section, user } = await openDiscovery({}, ASSESSOR);
    const form = within(section).getByRole("form", { name: "Ask for a correction" });
    const asked = record(
      "put",
      `/breaches/${BREACH}/discovered-at`,
      200,
      discovery({ requests: [discoveryRequest()] }),
    );
    fireEvent.change(within(form).getByLabelText("Aware since (corrected)"), {
      target: { value: toLocalInputValue("2026-10-27T07:42:00Z") },
    });
    await user.type(within(form).getByLabelText("Reason"), REASON);
    await user.click(within(form).getByRole("button", { name: "Ask for a correction" }));
    await waitFor(() =>
      expect(asked).toEqual([{ discoveredAt: "2026-10-27T07:42:00.000Z", reason: REASON }]),
    );
  });

  it("refuses a later moment and a short reason before sending", async () => {
    const { section, user } = await openDiscovery({}, ASSESSOR);
    const form = within(section).getByRole("form", { name: "Ask for a correction" });
    const asked = record("put", `/breaches/${BREACH}/discovered-at`, 200, discovery());
    fireEvent.change(within(form).getByLabelText("Aware since (corrected)"), {
      target: { value: toLocalInputValue("2026-10-27T09:00:00Z") },
    });
    await user.type(within(form).getByLabelText("Reason"), REASON);
    await user.click(within(form).getByRole("button", { name: "Ask for a correction" }));
    expect(await within(form).findByText(/moves awareness earlier only/)).toBeTruthy();
    fireEvent.change(within(form).getByLabelText("Aware since (corrected)"), {
      target: { value: toLocalInputValue("2026-10-27T07:42:00Z") },
    });
    await user.clear(within(form).getByLabelText("Reason"));
    await user.type(within(form).getByLabelText("Reason"), "Earlier.");
    await user.click(within(form).getByRole("button", { name: "Ask for a correction" }));
    expect(await within(form).findByText(/at least 20 characters/)).toBeTruthy();
    expect(asked).toEqual([]);
  });

  it("the requester waits; another member of the team approves, bound to the hash", async () => {
    const world = { discovery: discovery({ requests: [discoveryRequest()] }) };
    const { section: mine } = await openDiscovery(world, ASSESSOR);
    const waiting = within(mine).getByTestId("discovery-pending");
    expect(within(waiting).getByText(/Another member of the DPO team decides/)).toBeTruthy();
    expect(within(waiting).queryByRole("button", { name: "Approve the correction" })).toBeNull();
    expect(within(mine).queryByRole("form", { name: "Ask for a correction" })).toBeNull();
  });

  it("the deputy approves the pending correction", async () => {
    const world = { discovery: discovery({ requests: [discoveryRequest()] }) };
    const { section, user } = await openDiscovery(world, DEPUTY);
    const decided = record(
      "post",
      `/breaches/${BREACH}/discovered-at/decision`,
      200,
      discovery({ discoveredAt: "2026-10-27T07:42:00Z" }),
    );
    await user.click(within(section).getByRole("button", { name: "Approve the correction" }));
    await waitFor(() =>
      expect(decided).toEqual([{ decision: "approve", sha256: SHA_DISCOVERY, note: "" }]),
    );
  });

  it("shows a refusal by its code, never by its text", async () => {
    const world = { discovery: discovery({ requests: [discoveryRequest()] }) };
    const { section, user } = await openDiscovery(world, DEPUTY);
    record(
      "post",
      `/breaches/${BREACH}/discovered-at/decision`,
      409,
      apiError("conflict", SECRET, { reason: "correction_lapsed" }),
    );
    await user.click(within(section).getByRole("button", { name: "Reject" }));
    expect(await within(section).findByText(/changed since the correction was asked/)).toBeTruthy();
    expect(document.body.textContent).not.toContain(SECRET);
  });

  it("lists the corrections applied, and the reasons masked as the API returns them", async () => {
    const world = {
      discovery: discovery({
        discoveredAt: "2026-10-27T07:42:00Z",
        discoveredRationale: MASK,
        corrections: [
          {
            previousAt: "2026-10-27T08:12:00Z",
            correctedAt: "2026-10-27T07:42:00Z",
            reason: MASK,
            requestedBy: "dpo-ch-1",
            approvedBy: "dpo-ch-2",
            appliedAt: "2026-10-28T10:00:00Z",
          },
        ],
        requests: [
          discoveryRequest({
            reason: MASK,
            status: "approved",
            decidedBy: "dpo-ch-2",
            decidedAt: "2026-10-28T10:00:00Z",
          }),
        ],
        maskedFields: ["discoveredRationale", "corrections.reason", "requests.reason"],
      }),
    };
    const { section } = await openDiscovery(world, AUDITOR);
    const applied = within(section).getByTestId("discovery-correction");
    expect(applied.querySelectorAll("[data-cid-masked]").length).toBe(1);
    expect(section.querySelectorAll("[data-cid-masked]").length).toBe(2);
    expect(within(section).queryByTestId("discovery-pending")).toBeNull();
  });

  it("shows a reason that only reads like the marker as text (AN-079)", async () => {
    const world = {
      discovery: discovery({
        discoveredRationale: MASK,
        corrections: [
          {
            previousAt: "2026-10-27T08:12:00Z",
            correctedAt: "2026-10-27T07:42:00Z",
            reason: MASK,
            requestedBy: "dpo-ch-1",
            approvedBy: "dpo-ch-2",
            appliedAt: "2026-10-28T10:00:00Z",
          },
        ],
        maskedFields: [],
      }),
    };
    const { section } = await openDiscovery(world, AUDITOR);
    expect(section.querySelector("[data-cid-masked]")).toBeNull();
    expect((section.textContent ?? "").split(MASK)).toHaveLength(3);
  });
});
