import { screen, waitFor, within } from "@testing-library/react";
import { describe, expect, it } from "vitest";

import { capture, serveMe } from "../findings/test/helpers";
import { renderApp } from "../shell/test/render";
import {
  content,
  defenderFlow,
  FAILED_REPORT,
  FLOW_ID,
  NOTEBOOK,
  PARTIAL_REPORT,
  serveFlows,
  SHA,
  SHADOW_ID,
  TEST,
  version,
  type ServeOptions,
} from "./test/fixtures";

const main = () => screen.getByRole("main");

/** The default same-origin step-up path; a foreign step-up URL is never followed. */
const SAME_ORIGIN_STEP_UP = /^\/api\/v1\/auth\/step-up\?returnTo=/;

/** The notebook has loaded once its first cell label is there. */
async function notebookLoaded() {
  await within(main()).findByText(/Markdown cell 0/);
}

async function openVersion(n: number, id: string, options: ServeOptions = {}) {
  serveMe(["platform_admin"], [], id);
  serveFlows(options);
  const rendered = await renderApp(`/admin/flows/${FLOW_ID}/versions/${String(n)}`, {
    entityDrawer: false,
  });
  await within(main()).findByRole("heading", {
    level: 1,
    name: new RegExp(`version ${String(n)}`),
  });
  await notebookLoaded();
  return rendered;
}

function promoteButton(): HTMLButtonElement {
  return within(main()).getByRole("button", { name: "Promote to PROD" }) as HTMLButtonElement;
}

function explanation(button: HTMLElement): string {
  const id = button.getAttribute("aria-describedby");
  return id === null ? "" : (document.getElementById(id)?.textContent ?? "");
}

describe("promote to PROD", { timeout: 20_000 }, () => {
  it("the commit's author cannot promote their own version", async () => {
    const promote = capture("post", `/flows/${FLOW_ID}/versions/2/promote-prod`, 200, version(2));
    const { user } = await openVersion(2, "admin1");
    const button = promoteButton();
    expect(button.disabled).toBe(true);
    expect(explanation(button)).toMatch(/You wrote this commit\. Another platform admin/);
    await user.click(button);
    expect(screen.queryByRole("dialog")).toBeNull();
    expect(promote.count()).toBe(0);
  });

  it("is disabled without a full-coverage report", async () => {
    await openVersion(2, "admin2", {
      flow: defenderFlow({
        versions: [version(1), version(2, { testReport: PARTIAL_REPORT }), version(3)],
      }),
      report: () => PARTIAL_REPORT,
    });
    const button = promoteButton();
    expect(button.disabled).toBe(true);
    expect(explanation(button)).toContain(
      "Coverage is 87.5%; promotion needs a passing test at 100%.",
    );
    expect(within(main()).getByText(/cannot be promoted/)).toBeTruthy();
    expect(within(main()).getByText("cell 4: line 7")).toBeTruthy();
  });

  it("is disabled with a failing report even at 100% coverage", async () => {
    await openVersion(2, "admin2", {
      flow: defenderFlow({
        versions: [version(1), version(2, { testReport: FAILED_REPORT }), version(3)],
      }),
      report: () => FAILED_REPORT,
    });
    expect(promoteButton().disabled).toBe(true);
    expect(explanation(promoteButton())).toContain("The flow test did not pass.");
    expect(within(main()).getByText("Failed")).toBeTruthy();
  });

  it("is disabled without any report", async () => {
    await openVersion(2, "admin2", {
      flow: defenderFlow({
        versions: [version(1), version(2, { testReport: null }), version(3)],
      }),
    });
    expect(promoteButton().disabled).toBe(true);
    expect(explanation(promoteButton())).toContain("has not run for this version yet");
  });

  it("trusts the report endpoint over a stale version record", async () => {
    await openVersion(2, "admin2", { report: () => PARTIAL_REPORT });
    expect(promoteButton().disabled).toBe(true);
  });

  it("is disabled for a version not in TEST", async () => {
    await openVersion(1, "admin2", {
      content: () =>
        content({
          version: 1,
          commitSha: SHA.v1,
          notebookSha256: NOTEBOOK.v1,
          testSha256: TEST.v1,
        }),
    });
    expect(promoteButton().disabled).toBe(true);
    expect(explanation(promoteButton())).toContain("Only the version in TEST can be promoted.");
  });

  it("is disabled when the shown content does not match the registered hashes", async () => {
    await openVersion(2, "admin2", { content: () => content({ notebookSha256: NOTEBOOK.v3 }) });
    expect(promoteButton().disabled).toBe(true);
    expect(explanation(promoteButton())).toMatch(/does not match the hashes/);
  });

  it("another admin confirms the commit and both hashes, which are sent back", async () => {
    const promote = capture("post", `/flows/${FLOW_ID}/versions/2/promote-prod`, 200, {
      ...version(2),
      environment: "PROD",
      status: "in_prod",
      promotedBy: "admin2",
      promotedAt: "2026-10-30T05:00:00Z",
    });
    const { user } = await openVersion(2, "admin2");
    const button = promoteButton();
    expect(button.disabled).toBe(false);
    expect(button.getAttribute("aria-describedby")).toBeNull();
    await user.click(button);
    const dialog = screen.getByRole("dialog", { name: /Promote Defender XDR.*version 2/ });
    expect(within(dialog).getByText(SHA.v2)).toBeTruthy();
    expect(within(dialog).getByText(NOTEBOOK.v2)).toBeTruthy();
    expect(within(dialog).getByText(TEST.v2)).toBeTruthy();
    const submit = within(dialog).getByRole("button", {
      name: "Promote to PROD",
    }) as HTMLButtonElement;
    expect(submit.disabled).toBe(true);
    await user.type(
      within(dialog).getByLabelText("Review note (required)"),
      "Reviewed diff and TEST runs.",
    );
    expect(submit.disabled).toBe(true);
    await user.click(within(dialog).getByRole("checkbox", { name: /I reviewed the diff/ }));
    expect(submit.disabled).toBe(false);
    await user.click(submit);
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    expect(promote.bodies).toEqual([
      {
        commitSha: SHA.v2,
        notebookSha256: NOTEBOOK.v2,
        testSha256: TEST.v2,
        note: "Reviewed diff and TEST runs.",
        reviewedShadowRunIds: [SHADOW_ID.a],
      },
    ]);
    expect(screen.queryByRole("dialog")).toBeNull();
  });

  it("explains the server's four-eyes refusal", async () => {
    capture("post", `/flows/${FLOW_ID}/versions/2/promote-prod`, 403, {
      code: "own_commit",
      message: "internal detail",
    });
    const { user } = await openVersion(2, "admin2");
    await user.click(promoteButton());
    const dialog = screen.getByRole("dialog");
    await user.type(within(dialog).getByRole("textbox"), "ok");
    await user.click(within(dialog).getByRole("checkbox"));
    await user.click(within(dialog).getByRole("button", { name: "Promote to PROD" }));
    const alert = await within(dialog).findByRole("alert");
    expect(alert.textContent).toBe(
      "You wrote this commit. Another platform admin must promote it (four-eyes).",
    );
    expect(alert.textContent).not.toContain("internal detail");
  });

  it.each([
    [
      403,
      "forbidden",
      "own_deployment",
      "You deployed this version to TEST. Another platform admin must promote it (four-eyes).",
    ],
    [
      409,
      "conflict",
      "test_run_missing",
      "This version has no clean TEST run yet. Let it run in TEST successfully, then promote it.",
    ],
    [
      403,
      "forbidden",
      "own_commit",
      "You wrote this commit. Another platform admin must promote it (four-eyes).",
    ],
  ])(
    "explains the reason in details (%s %s %s), never the message",
    async (status, code, reason, text) => {
      capture("post", `/flows/${FLOW_ID}/versions/2/promote-prod`, status, {
        code,
        message: "internal detail",
        details: { reason },
      });
      const { user } = await openVersion(2, "admin2");
      await user.click(promoteButton());
      const dialog = screen.getByRole("dialog");
      await user.type(within(dialog).getByRole("textbox"), "ok");
      await user.click(within(dialog).getByRole("checkbox"));
      await user.click(within(dialog).getByRole("button", { name: "Promote to PROD" }));
      const alert = await within(dialog).findByRole("alert");
      expect(alert.textContent).toBe(text);
      expect(alert.textContent).not.toContain("internal detail");
    },
  );

  it("offers the step-up link when the API asks for MFA", async () => {
    capture("post", `/flows/${FLOW_ID}/versions/2/promote-prod`, 401, {
      code: "step_up_required",
      message: "x",
      details: { stepUpUrl: "https://evil.example/login" },
    });
    const { user } = await openVersion(2, "admin2");
    await user.click(promoteButton());
    const dialog = screen.getByRole("dialog");
    await user.type(within(dialog).getByRole("textbox"), "ok");
    await user.click(within(dialog).getByRole("checkbox"));
    await user.click(within(dialog).getByRole("button", { name: "Promote to PROD" }));
    const link = await within(dialog).findByRole("link", { name: "Verify with MFA" });
    expect(link.getAttribute("href")).toMatch(SAME_ORIGIN_STEP_UP);
  });
});

describe("deploy to TEST", { timeout: 20_000 }, () => {
  it("sends the commit of a tested version", async () => {
    const tested = version(3, {
      testReport: { ...PARTIAL_REPORT, coveragePercent: 100, uncoveredLines: [] },
      status: "tested",
    });
    const deploy = capture("post", `/flows/${FLOW_ID}/versions/3/deploy-test`, 200, {
      ...tested,
      environment: "TEST",
      status: "in_test",
    });
    const { user } = await openVersion(3, "admin1", {
      flow: defenderFlow({ versions: [version(1), version(2), tested] }),
      report: (n) => (n === 3 ? (tested.testReport as Record<string, unknown>) : undefined),
      content: () =>
        content({
          version: 3,
          commitSha: SHA.v3,
          notebookSha256: NOTEBOOK.v3,
          testSha256: TEST.v3,
        }),
    });
    const button = within(main()).getByRole("button", { name: "Deploy to TEST" });
    expect((button as HTMLButtonElement).disabled).toBe(false);
    await user.click(button);
    const dialog = screen.getByRole("dialog", { name: /Deploy .* to TEST/ });
    expect(within(dialog).getByText(SHA.v3)).toBeTruthy();
    await user.click(within(dialog).getByRole("button", { name: "Deploy to TEST" }));
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    expect(deploy.bodies).toEqual([{ commitSha: SHA.v3 }]);
  });

  it("is disabled for a draft below full coverage", async () => {
    await openVersion(3, "admin1", {
      content: () =>
        content({
          version: 3,
          commitSha: SHA.v3,
          notebookSha256: NOTEBOOK.v3,
          testSha256: TEST.v3,
        }),
    });
    const button = within(main()).getByRole("button", { name: "Deploy to TEST" });
    expect((button as HTMLButtonElement).disabled).toBe(true);
    expect(explanation(button)).toContain("Coverage is 87.5%");
  });
});
