import { screen, waitFor, within } from "@testing-library/react";
import { operations } from "@vibesoar/contracts-ts";
import { http } from "msw";
import { describe, expect, it } from "vitest";

import { capture } from "../findings/test/helpers";
import { apiUrl, server } from "../shell/test/server";
import { gate, json, NOTEBOOK_PATH, openAs } from "./test/fixtures";

/**
 * The read shadow waiver on a notebook's version (AN-048) against MSW: the gate and the
 * evidence show "read shadow waived" with the reason and both people, never "passed"; the
 * version's history lists every request and decision; a platform admin requests with a
 * reason, another decides with a note; the requester, the author and the deployer get no
 * decision button and the page says who can. Fictional data from the contract's fixtures.
 */
const main = () => screen.getByRole("main");
const WAIVERS = "/capabilities/:capability/notebooks/:stem/versions/:version/shadow-waivers";
const BASE = "/capabilities/detection/notebooks/bronze-defender-endpoint/versions/4";
const ENDPOINTS = {
  prodSha256: "a".repeat(64),
  candidateSha256: "b".repeat(64),
  apiRootChanged: true,
  instanceChanged: true,
};
const WAIVER_ID = "4b6d8f0a-2c4e-4a6b-8d0f-2a4c6e8b0d09";
const REQUESTED = {
  id: WAIVER_ID,
  notebookId: "detection/bronze-defender-endpoint",
  version: 4,
  shadowKind: "read",
  prodVersion: 3,
  endpoints: ENDPOINTS,
  status: "requested",
  requestedBy: "admin3",
  requestedAt: "2026-11-06T14:00:00Z",
  reason: "The intake reads the bank's own TAXII server.",
  reasonHtml:
    '<p>The intake reads the <strong>bank</strong> server.<img src="x" onerror="alert(1)"></p>',
  decisionNote: "",
  decisionNoteHtml: "",
  binding: true,
};
const APPROVED = {
  ...REQUESTED,
  status: "approved",
  decidedBy: "admin2",
  decidedAt: "2026-11-06T14:32:00Z",
  decisionNote: "Reviewed the TEST scenarios.",
  decisionNoteHtml: "<p>Reviewed the TEST scenarios.</p>",
};
const ELIGIBLE = { applicable: true, prodVersion: 3, endpoints: ENDPOINTS };

function serveWaivers(waivers: unknown[], eligibility: unknown = ELIGIBLE) {
  server.use(http.get(apiUrl(WAIVERS), () => json({ eligibility, waivers })));
}

async function panel() {
  const test = await within(main()).findByRole("article", { name: "TEST v4" });
  return within(test).findByRole("region", { name: "Read shadow waiver" });
}

describe("the read shadow waiver of a version", { timeout: 20_000 }, () => {
  it("shows the waived shadow in the gate with both people, never as passed alone", async () => {
    const checks = (gate()["checks"] as Record<string, unknown>[]).map((check) =>
      check["name"] === "shadow"
        ? {
            name: "shadow",
            passed: true,
            shadowReviewed: 0,
            shadowRequired: 3,
            waiver: {
              id: WAIVER_ID,
              requestedBy: "admin3",
              approvedBy: "admin2",
              approvedAt: "2026-11-06T14:32:00Z",
            },
          }
        : check,
    );
    server.use(
      http.get(apiUrl(`${BASE}/promotion-gate`), () => json(gate({ checks, allowed: true }))),
    );
    serveWaivers([APPROVED]);
    await openAs(NOTEBOOK_PATH, ["auditor"], "auditor1");
    const checklist = await within(main()).findByRole("region", { name: "Promotion checklist" });
    await within(checklist).findByText(/read shadow waived/);
    expect(checklist.textContent).toContain(
      "read shadow waived: the endpoint changed; requested by admin3, approved by admin2",
    );
    const history = await panel();
    expect(history.textContent).toContain("Read shadow waived");
    expect(history.textContent).toContain("Approved by admin2");
    expect(history.textContent).toContain("Requested by admin3");
    expect(history.textContent).toContain("API root and instance changed");
    const reasonAsSanitisedMarkdown = within(history).getByText("bank");
    expect(reasonAsSanitisedMarkdown.tagName).toBe("STRONG");
    expect(history.querySelector("img[onerror]")).toBeNull();
    const auditorsControls = within(history).queryAllByRole("button");
    expect(auditorsControls).toEqual([]);
  });

  it("says when a waiver no longer binds, and the gate's refusal", async () => {
    const checks = (gate()["checks"] as Record<string, unknown>[]).map((check) =>
      check["name"] === "shadow"
        ? {
            name: "shadow",
            passed: false,
            refusal: "shadow_waiver_stale",
            waiver: {
              id: WAIVER_ID,
              requestedBy: "admin3",
              approvedBy: "admin2",
              approvedAt: "2026-11-06T14:32:00Z",
            },
          }
        : check,
    );
    server.use(
      http.get(apiUrl(`${BASE}/promotion-gate`), () => json(gate({ checks, allowed: false }))),
    );
    serveWaivers([{ ...APPROVED, binding: false }]);
    await openAs(NOTEBOOK_PATH, ["platform_admin"], "admin2");
    const checklist = await within(main()).findByRole("region", { name: "Promotion checklist" });
    await within(checklist).findByText(/^The approved waiver no longer binds/);
    expect(checklist.textContent).toContain(
      "the waiver requested by admin3 and approved by admin2 no longer binds",
    );
    expect(checklist.textContent).toContain(
      "The approved waiver no longer binds: PROD, the deployment or the endpoint changed.",
    );
    expect(checklist.textContent).not.toContain("shadow_waiver_stale");
    expect((await panel()).textContent).toContain("no longer binds this deployment");
  });

  it("lets a platform admin request a waiver with a reason and the pair the page read", async () => {
    serveWaivers([]);
    const request = capture("post", `${BASE}/shadow-waivers`, 201, REQUESTED);
    const { user } = await openAs(NOTEBOOK_PATH, ["platform_admin"], "admin3");
    const found = await panel();
    await user.click(within(found).getByRole("button", { name: "Request a waiver…" }));
    const dialog = await screen.findByRole("dialog", {
      name: /^Request a read shadow waiver for bronze-defender-endpoint\.ipynb version 4/,
    });
    const submit = within(dialog).getByRole("button", { name: "Request the waiver" });
    const submitWithoutAReason = submit;
    expect(submitWithoutAReason).toHaveProperty("disabled", true);
    await user.type(
      within(dialog).getByRole("textbox", { name: /^Reason/ }),
      "The intake reads the bank's own TAXII server; CHG-48412.",
    );
    await user.click(submit);
    await waitFor(() => expect(request.count()).toBe(1));
    expect(request.bodies[0]).toEqual({
      reason: "The intake reads the bank's own TAXII server; CHG-48412.",
      prodVersion: 3,
      prodEndpointSha256: ENDPOINTS.prodSha256,
      candidateEndpointSha256: ENDPOINTS.candidateSha256,
    });
  });

  it("offers no request for an unchanged endpoint and says why", async () => {
    serveWaivers([], { applicable: false, refusal: "endpoint_unchanged", prodVersion: 3 });
    await openAs(NOTEBOOK_PATH, ["platform_admin"], "admin3");
    const found = await panel();
    await within(found).findByText(/reads at PROD's endpoint/);
    expect(within(found).queryByRole("button", { name: "Request a waiver…" })).toBeNull();
    expect(found.textContent).not.toContain("endpoint_unchanged");
  });

  it.each([
    ["admin3", "Who requested the waiver neither decides it nor promotes on it."],
    ["admin1", "The author does not promote their own version."],
  ])("gives %s no decision on an open waiver and says who can", async (user, reason) => {
    serveWaivers([REQUESTED]);
    await openAs(NOTEBOOK_PATH, ["platform_admin"], user);
    const found = await panel();
    await within(found).findByText(/Requested by admin3/);
    expect(within(found).queryByRole("button", { name: "Approve the waiver…" })).toBeNull();
    expect(found.textContent).toContain(reason);
    expect(found.textContent).toContain("Another platform admin with the promotion right decides");
  });

  it("lets a second platform admin approve with a note", async () => {
    serveWaivers([REQUESTED]);
    const decide = capture("post", `${BASE}/shadow-waivers/${WAIVER_ID}/decision`, 200, APPROVED);
    const { user } = await openAs(NOTEBOOK_PATH, ["platform_admin"], "admin2");
    const found = await panel();
    await user.click(await within(found).findByRole("button", { name: "Approve the waiver…" }));
    const dialog = await screen.findByRole("dialog", {
      name: /^Approve the read shadow waiver of bronze-defender-endpoint\.ipynb version 4/,
    });
    await user.type(
      within(dialog).getByRole("textbox", { name: /^Note/ }),
      "Reviewed the TEST scenarios at the new root.",
    );
    await user.click(within(dialog).getByRole("button", { name: "Approve the waiver" }));
    await waitFor(() => expect(decide.count()).toBe(1));
    expect(decide.bodies[0]).toEqual({
      decision: "approve",
      note: "Reviewed the TEST scenarios at the new root.",
    });
  });

  it("shows a refused decision with its translated reason", async () => {
    serveWaivers([REQUESTED]);
    server.use(
      http.post(apiUrl(`${BASE}/shadow-waivers/${WAIVER_ID}/decision`), () =>
        json(
          {
            code: "conflict",
            message: "Shadow waiver decision refused",
            details: { reason: "waiver_stale" },
          },
          409,
        ),
      ),
    );
    const { user } = await openAs(NOTEBOOK_PATH, ["platform_admin"], "admin2");
    const found = await panel();
    await user.click(await within(found).findByRole("button", { name: "Reject the waiver…" }));
    const dialog = await screen.findByRole("dialog", { name: /^Reject the read shadow waiver/ });
    await user.type(
      within(dialog).getByRole("textbox", { name: /^Note/ }),
      "The bank's server is not on the egress allowlist yet.",
    );
    await user.click(within(dialog).getByRole("button", { name: "Reject the waiver" }));
    expect(
      await within(dialog).findByText(
        "PROD, the deployment or the endpoint changed since this page read it; reload.",
      ),
    ).toBeTruthy();
  });

  it("lists every request and decision in the evidence", async () => {
    server.use(
      http.get(apiUrl(`${BASE.replace("/4", "/3")}/evidence`), () => {
        const base = structuredClone(operations["getNotebookEvidence"]?.response) as Record<
          string,
          unknown
        >;
        return json({ ...base, shadowWaivers: [{ ...APPROVED, binding: null }] });
      }),
    );
    await openAs(`${NOTEBOOK_PATH}?view=evidence&version=3`, ["auditor"], "auditor1");
    const history = await within(main()).findByRole("region", {
      name: "Waiver requests and decisions",
    });
    expect(history.textContent).toContain("Read shadow waived");
    expect(history.textContent).toContain("Requested by admin3");
    expect(history.textContent).toContain("Approved by admin2");
    expect(history.textContent).toContain("Reviewed the TEST scenarios.");
  });
});
