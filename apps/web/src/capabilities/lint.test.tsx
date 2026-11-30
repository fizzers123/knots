import { screen, waitFor, within } from "@testing-library/react";
import { http } from "msw";
import { describe, expect, it } from "vitest";

import { capture } from "../findings/test/helpers";
import { apiUrl, server } from "../shell/test/server";
import { gate, json, NOTEBOOK_PATH, openAs } from "./test/fixtures";
import { expiryDaysValid, expiryOf, LINT_WAIVER_MAX_DAYS } from "./lint";

/**
 * The content lint on a notebook's TEST card (AN-071) against MSW: every finding with what is
 * wrong, what to write instead and a good example; the gate's lint check with its counts;
 * a platform admin requests a waiver of one blocking finding with a reason and an expiry of
 * at most 90 days; another decides; the requester, the author and the deployer get no
 * decision button; the version's history lists every request and decision; a rule that
 * cannot be waived offers no request. Fictional data from the contract's fixtures.
 */
const main = () => screen.getByRole("main");
const LINT = "/capabilities/:capability/notebooks/:stem/versions/:version/lint";
const BASE = "/capabilities/detection/notebooks/bronze-defender-endpoint/versions/4";
const WAIVER_ID = "6e8a0c2e-4b6d-4f8a-9c0e-2b4d6f8a0c11";
const SHA = "c".repeat(64);
const SECRET = {
  contentKind: "notebook",
  contentSha256: SHA,
  contentPath: "capabilities/detection/bronze/bronze-defender-endpoint.ipynb",
  ruleId: "KL-16",
  severity: "blocking",
  title: "An error swallowed by a broad except",
  location: "cell2:line5",
  cell: 2,
  line: 5,
  message: "a broad except catches every error and never raises it again",
  fix: "Let the error raise, or catch the SDK's named errors.",
  example: "capabilities/detection/bronze/bronze-defender-xdr.ipynb",
  alias: null,
  waivable: true,
  waiverId: null,
};
const SLEEP = {
  ...SECRET,
  ruleId: "KL-18",
  severity: "warning",
  title: "A sleep in content",
  location: "cell2:line9",
  message: "the step waits with time.sleep",
  fix: "Let the schedule run the step again.",
};
const IMPORT = {
  ...SECRET,
  ruleId: "KL-2",
  title: "An import outside the allowed modules",
  location: "cell2:line1",
  waivable: false,
};
const REQUESTED = {
  id: WAIVER_ID,
  subjectKind: "notebook",
  subjectId: "detection/bronze-defender-endpoint",
  version: 4,
  contentSha256: SHA,
  ruleId: "KL-16",
  location: "cell2:line5",
  status: "requested",
  requestedBy: "admin3",
  requestedAt: "2026-11-06T14:00:00Z",
  expiresAt: "2026-12-06T14:00:00Z",
  reason: "The vendor SDK raises a bare Exception for a retry hint.",
  reasonHtml:
    '<p>The vendor SDK raises a <strong>bare</strong> Exception.<img src="x" onerror="alert(1)"></p>',
  decisionNote: "",
  decisionNoteHtml: "",
  binding: true,
};
const APPROVED = {
  ...REQUESTED,
  status: "approved",
  decidedBy: "admin2",
  decidedAt: "2026-11-06T14:32:00Z",
  decisionNote: "Reviewed the vendor's retry contract.",
  decisionNoteHtml: "<p>Reviewed the vendor's retry contract.</p>",
};

function serveLint(findings: unknown[], waivers: unknown[] = [], extra: object = {}) {
  const blocking = (findings as { severity: string; waiverId: string | null }[]).filter(
    (f) => f.severity === "blocking" && f.waiverId == null,
  ).length;
  const warnings = (findings as { severity: string }[]).filter(
    (f) => f.severity === "warning",
  ).length;
  server.use(
    http.get(apiUrl(LINT), () =>
      json({
        subjectKind: "notebook",
        subjectId: "detection/bronze-defender-endpoint",
        version: 4,
        rulesSha256: "d".repeat(64),
        available: true,
        ruffRan: false,
        blocking,
        warnings,
        findings,
        waivers,
        canWaive: true,
        ...extra,
      }),
    ),
  );
}

async function panel() {
  const test = await within(main()).findByRole("article", { name: "TEST v4" });
  return within(test).findByRole("region", { name: "Content lint" });
}

describe("the expiry of a lint waiver", () => {
  it("is a whole number of days, at most 90", () => {
    expect(LINT_WAIVER_MAX_DAYS).toBe(90);
    expect(expiryDaysValid(1)).toBe(true);
    expect(expiryDaysValid(90)).toBe(true);
    expect(expiryDaysValid(91)).toBe(false);
    expect(expiryDaysValid(0)).toBe(false);
    expect(expiryDaysValid(1.5)).toBe(false);
    expect(expiryOf(30, new Date("2026-11-24T09:00:00Z"))).toBe("2026-12-24T09:00:00.000Z");
  });
});

describe("the content lint of a version", { timeout: 20_000 }, () => {
  it("shows each finding with what is wrong, the fix and a good example", async () => {
    serveLint([SECRET, SLEEP]);
    await openAs(NOTEBOOK_PATH, ["auditor"], "auditor1");
    const found = await panel();
    await within(found).findByText(/^1 blocking findings without a waiver, 1 warnings/);
    const secret = found.querySelector('[data-rule="KL-16"]');
    expect(secret?.textContent).toContain("What is wrong: a broad except catches every error");
    expect(secret?.textContent).toContain(
      "What to write instead: Let the error raise, or catch the SDK's named errors.",
    );
    expect(secret?.textContent).toContain(
      "capabilities/detection/bronze/bronze-defender-xdr.ipynb",
    );
    expect(secret?.textContent).toContain(
      "capabilities/detection/bronze/bronze-defender-endpoint.ipynb:cell2:line5",
    );
    expect(found.querySelector('[data-rule="KL-18"]')?.textContent).toContain("Warning");
    const auditorsControls = within(found).queryAllByRole("button");
    expect(auditorsControls).toEqual([]);
  });

  it("shows the gate's lint check with its counts", async () => {
    const checks = (gate()["checks"] as Record<string, unknown>[]).map((check) =>
      check["name"] === "lint"
        ? {
            name: "lint",
            passed: false,
            refusal: "lint_blocking",
            lint: { blocking: 1, warnings: 2, waived: 0, waiverIds: [] },
          }
        : check,
    );
    server.use(
      http.get(apiUrl(`${BASE}/promotion-gate`), () => json(gate({ checks, allowed: false }))),
    );
    serveLint([SECRET]);
    await openAs(NOTEBOOK_PATH, ["platform_admin"], "admin2");
    const checklist = await within(main()).findByRole("region", { name: "Promotion checklist" });
    await within(checklist).findByText(/^A blocking lint finding has no approved waiver/);
    expect(checklist.textContent).toContain("Content lint");
    expect(checklist.textContent).toContain("1 blocking, 0 waived, 2 warnings");
    expect(checklist.textContent).not.toContain("lint_blocking");
  });

  it("lets a platform admin request a waiver of one finding with a reason and an expiry", async () => {
    serveLint([SECRET, SLEEP]);
    const request = capture("post", `${BASE}/lint/waivers`, 201, REQUESTED);
    const { user } = await openAs(NOTEBOOK_PATH, ["platform_admin"], "admin3");
    const found = await panel();
    const [requestForTheBlockingFindingOnly] = await within(found).findAllByRole("button", {
      name: "Request a waiver of this finding…",
    });
    expect(
      within(found).getAllByRole("button", { name: "Request a waiver of this finding…" }),
    ).toHaveLength(1);
    await user.click(requestForTheBlockingFindingOnly as HTMLElement);
    const dialog = await screen.findByRole("dialog", {
      name: /^Request a waiver of KL-16 at capabilities\/detection/,
    });
    const submit = within(dialog).getByRole("button", { name: "Request the waiver" });
    const submitWithoutAReason = submit;
    expect(submitWithoutAReason).toHaveProperty("disabled", true);
    await user.type(
      within(dialog).getByRole("textbox", { name: /^Reason/ }),
      "The vendor SDK raises a bare Exception for a retry hint; CHG-60117.",
    );
    const days = within(dialog).getByRole("spinbutton", { name: /^Expires after/ });
    await user.clear(days);
    await user.type(days, "91");
    const submitAfterMoreThan90Days = submit;
    expect(submitAfterMoreThan90Days).toHaveProperty("disabled", true);
    await user.clear(days);
    await user.type(days, "14");
    await user.click(submit);
    await waitFor(() => expect(request.count()).toBe(1));
    const body = request.bodies[0] as Record<string, unknown>;
    expect(body).toMatchObject({
      contentSha256: SHA,
      ruleId: "KL-16",
      location: "cell2:line5",
      reason: "The vendor SDK raises a bare Exception for a retry hint; CHG-60117.",
    });
    const expires = Date.parse(String(body["expiresAt"]));
    const inDays = (expires - Date.now()) / (24 * 60 * 60 * 1000);
    expect(inDays).toBeGreaterThan(13.9);
    expect(inDays).toBeLessThan(14.1);
  });

  it("offers no request for a rule that cannot be waived and says so", async () => {
    serveLint([IMPORT]);
    await openAs(NOTEBOOK_PATH, ["platform_admin"], "admin3");
    const found = await panel();
    await within(found).findByText("This rule cannot be waived.");
    expect(within(found).queryByRole("button", { name: /^Request a waiver/ })).toBeNull();
  });

  it.each([
    ["admin3", "Who requested the waiver neither decides it nor promotes on it."],
    ["admin1", "The author does not promote their own version."],
  ])("gives %s no decision on an open waiver and says who can", async (user, reason) => {
    serveLint([SECRET], [REQUESTED]);
    await openAs(NOTEBOOK_PATH, ["platform_admin"], user);
    const found = await panel();
    await within(found).findByText(/KL-16 at cell2:line5: requested by admin3/);
    expect(within(found).queryByRole("button", { name: /^Approve the waiver/ })).toBeNull();
    expect(found.textContent).toContain(reason);
    expect(found.textContent).toContain("Another platform admin with the promotion right decides");
  });

  it("lets a second platform admin approve with a note", async () => {
    serveLint([SECRET], [REQUESTED]);
    const decide = capture("post", `${BASE}/lint/waivers/${WAIVER_ID}/decision`, 200, APPROVED);
    const { user } = await openAs(NOTEBOOK_PATH, ["platform_admin"], "admin2");
    const found = await panel();
    await user.click(
      await within(found).findByRole("button", { name: "Approve the waiver of KL-16…" }),
    );
    const dialog = await screen.findByRole("dialog", {
      name: /^Approve the waiver of KL-16 at cell2:line5/,
    });
    await user.type(
      within(dialog).getByRole("textbox", { name: /^Note/ }),
      "Reviewed the vendor's retry contract.",
    );
    await user.click(within(dialog).getByRole("button", { name: "Approve the waiver" }));
    await waitFor(() => expect(decide.count()).toBe(1));
    expect(decide.bodies[0]).toEqual({
      decision: "approve",
      note: "Reviewed the vendor's retry contract.",
    });
  });

  it("lists every request and decision in the version's history, sanitised", async () => {
    serveLint([{ ...SECRET, waiverId: WAIVER_ID }], [APPROVED]);
    await openAs(NOTEBOOK_PATH, ["auditor"], "auditor1");
    const found = await panel();
    const history = await within(found).findByRole("region", {
      name: "Lint waiver requests and decisions",
    });
    expect(history.textContent).toContain("Finding waived");
    expect(history.textContent).toContain("KL-16 at cell2:line5: requested by admin3");
    expect(history.textContent).toContain("Approved by admin2");
    expect(history.textContent).toContain("Reviewed the vendor's retry contract.");
    expect(within(history).getByText("bare").tagName).toBe("STRONG");
    expect(history.querySelector("img[onerror]")).toBeNull();
    expect(found.querySelector('[data-rule="KL-16"]')?.textContent).toContain(
      "lifted by an approved waiver",
    );
  });

  it("says when the lint or the bank's rules cannot be read", async () => {
    serveLint([], [], {
      available: false,
      note: "bank_rules_unavailable",
      rulesSha256: null,
      canWaive: false,
    });
    await openAs(NOTEBOOK_PATH, ["platform_admin"], "admin2");
    const found = await panel();
    await within(found).findByText(/^The lint could not be read for this version/);
    expect(found.textContent).toContain("The bank's own lint rules could not be read");
  });
});
