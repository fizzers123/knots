import { screen, waitFor, within } from "@testing-library/react";
import { operations } from "@vibesoar/contracts-ts";
import { http, type JsonBodyType } from "msw";
import { describe, expect, it } from "vitest";

import { capture } from "../findings/test/helpers";
import { apiUrl, requestedUrls, server } from "../shell/test/server";
import {
  capabilityPage,
  capabilityRequests,
  gate,
  json,
  notebook,
  NOTEBOOK_PATH,
  openAs,
  versionDetail,
} from "./test/fixtures";

/**
 * Platform › Capabilities against MSW (NB-070): the list, one capability and one notebook
 * for every reader role; the auditor sees no mutating control, the SOC lead degrade and
 * stop only, the platform admin the life cycle; four-eyes and every gate refusal are
 * shown with their translated reason, never the raw code alone.
 */
const main = () => screen.getByRole("main");

const MUTATING = [
  "Sync from repository",
  "Deploy to TEST…",
  "Approve as owner…",
  "Promote to PROD…",
  "Mark degraded…",
  /^Roll back/,
  "Stop at once…",
  "Resume…",
];

/**
 * getNotebook lists a Bronze, requests or Act version without its test, requests and
 * code hashes (they are read from git at the commit); the version page has them.
 */
function versionsAsGetNotebookListsThem(): Record<string, unknown>[] {
  return (notebook()["versions"] as Record<string, unknown>[]).map((v) =>
    Object.fromEntries(
      Object.entries(v).filter(
        ([key]) => !["testSha256", "requestsSha256", "codeSha256"].includes(key),
      ),
    ),
  );
}

function mutatingButtons(): string[] {
  return within(main())
    .queryAllByRole("button")
    .map((button) => button.textContent ?? "")
    .filter((text) =>
      MUTATING.some((name) => (typeof name === "string" ? text === name : name.test(text))),
    );
}

describe("who sees the capabilities", { timeout: 20_000 }, () => {
  it.each([["analyst_l1"], ["analyst_l2"], ["incident_responder"], ["employee"]])(
    "%s gets the reason and nothing is requested",
    async (role) => {
      for (const path of ["/admin/capabilities", "/admin/capabilities/detection", NOTEBOOK_PATH]) {
        const since = requestedUrls.length;
        const { unmount } = await openAs(path, [role]);
        expect((await within(main()).findByRole("alert")).textContent).toMatch(
          /Platform admins, SOC leads and internal audit/,
        );
        expect(capabilityRequests(since)).toEqual([]);
        unmount();
      }
    },
  );
});

describe("the list", { timeout: 20_000 }, () => {
  it("shows each capability with datasets, products, health, freshness and notebooks", async () => {
    await openAs("/admin/capabilities", ["platform_admin"]);
    await within(main()).findByRole("heading", { level: 1, name: "Capabilities" });
    const table = await within(main()).findByRole("table", { name: /Capabilities with/ });
    const row = within(table).getByRole("link", { name: "Detection" }).closest("tr") as HTMLElement;
    expect(within(row).getByRole("link", { name: "Detection" }).getAttribute("href")).toBe(
      "/admin/capabilities/detection",
    );
    expect(row.textContent).toContain("detection_events");
    expect(row.textContent).toContain("Degraded");
    expect(row.textContent).toContain("Sources: fortianalyzer");
    expect(row.textContent).toMatch(/6 min 40 s.*target 5 min/);
    expect(row.textContent).toContain("Late");
    expect(row.textContent).toContain("30 in PROD");
    expect(row.textContent).toContain("3 newer in TEST");
  });

  it("syncs flows, connectors and notebooks, and translates what the sync refused", async () => {
    const flows = capture("post", "/flows/sync", 200, {
      syncedAt: "2026-11-06T14:32:00Z",
      headCommitSha: "c03a5f2e4d6c8b0a2f4e6d8c0b2a4f6e8d0c2b4a",
      registered: [
        {
          flowId: "defender-xdr",
          version: 3,
          commitSha: "c03a5f2e4d6c8b0a2f4e6d8c0b2a4f6e8d0c2b4a",
        },
      ],
    });
    const notebooks = capture("post", "/notebooks/sync", 200, {
      syncedAt: "2026-11-06T14:32:00Z",
      headCommitSha: "c03a5f2e4d6c8b0a2f4e6d8c0b2a4f6e8d0c2b4a",
      registered: [],
      refused: [
        {
          path: "capabilities/detection/bronze/bronze-sentinel-requests.ipynb",
          reason: "request_conflict",
        },
      ],
    });
    const { user } = await openAs("/admin/capabilities", ["platform_admin"]);
    await user.click(await within(main()).findByRole("button", { name: "Sync from repository" }));
    expect(await within(main()).findByText(/1 new flow version registered/)).toBeTruthy();
    const refused = within(main()).getByRole("list", { name: "Files the sync refused" });
    expect(refused.textContent).toContain(
      "Another notebook of this source declares one of its request names differently.",
    );
    expect(refused.textContent).not.toContain("request_conflict");
    expect(flows.count()).toBe(1);
    expect(notebooks.count()).toBe(1);
  });

  it("is read only for internal audit and the SOC lead", async () => {
    for (const [roles, id] of [
      [["auditor"], "auditor1"],
      [["soc_lead"], "pfrei"],
    ] as const) {
      const { unmount } = await openAs("/admin/capabilities", [...roles], id);
      await within(main()).findByRole("table", { name: /Capabilities with/ });
      expect(within(main()).getByText(/^Read only/)).toBeTruthy();
      expect(mutatingButtons()).toEqual([]);
      unmount();
    }
  });
});

describe("the list's PROD canaries", { timeout: 20_000 }, () => {
  it("are one short row each, the steps of the last run behind a disclosure", async () => {
    await openAs("/admin/capabilities", ["platform_admin"]);
    const canaries = await within(main()).findByRole("region", { name: "PROD canaries" });
    const rows = await within(canaries).findAllByRole("listitem");
    expect(rows.length).toBeGreaterThan(0);
    const first = rows[0] as HTMLElement;
    const steps = await waitFor(() => {
      const found = first.querySelector("details");
      if (found === null) throw new Error("no disclosure yet");
      return found;
    });
    expect(steps.open).toBe(false);
    expect(steps.querySelector("summary")?.textContent).toMatch(/steps? of the last run/);
  });
});

describe("one capability", { timeout: 20_000 }, () => {
  it("shows the contract, the pipeline in Bronze, Silver and Gold, Decide and Act", async () => {
    await openAs("/admin/capabilities/detection", ["platform_admin"]);
    await within(main()).findByRole("heading", { level: 1, name: "Detection" });
    const contract = within(main()).getByRole("region", { name: "Data contract" });
    const alerts = within(contract).getByRole("table", { name: "Fields of alerts" });
    expect(within(alerts).getAllByRole("row").length).toBeGreaterThan(2);
    const pipeline = within(main()).getByRole("region", { name: "Pipeline" });
    expect(
      within(pipeline)
        .getAllByRole("heading", { level: 3 })
        .map((h) => h.textContent),
    ).toEqual(["Bronze", "Silver", "Gold"]);
    const intake = within(pipeline).getByRole("link", { name: "bronze-defender-endpoint.ipynb" });
    expect(intake.getAttribute("href")).toBe(NOTEBOOK_PATH);
    expect(within(pipeline).getByRole("link", { name: "gold.ipynb" })).toBeTruthy();
    expect(within(main()).getByRole("region", { name: "Decide" }).textContent).toContain(
      "KNOTS Simple Detection",
    );
    const act = within(main()).getByRole("region", { name: "Act" });
    const isolate = within(act).getByRole("link", {
      name: "act-defender-endpoint-endpoint-isolate.ipynb",
    });
    expect(isolate.getAttribute("href")).toBe(
      "/admin/capabilities/detection/notebooks/act-defender-endpoint-endpoint-isolate?connector=defender-endpoint&action=endpoint.isolate",
    );
    expect(act.textContent).toContain("5 targets per run");
  });

  it("shows the Connection to platform admins only, and never asks for it otherwise", async () => {
    const admin = await openAs("/admin/capabilities/detection", ["platform_admin"]);
    const connection = await within(main()).findByRole("region", { name: "Connection" });
    expect(
      await within(connection).findByText("https://mde.privatbank.example/mde/api"),
    ).toBeTruthy();
    expect(connection.textContent).toContain("api-token");
    expect(connection.textContent).toContain("Slot names, never a secret value.");
    admin.unmount();

    for (const [roles, id] of [
      [["soc_lead"], "pfrei"],
      [["auditor"], "auditor1"],
    ] as const) {
      const since = requestedUrls.length;
      const { unmount } = await openAs("/admin/capabilities/detection", [...roles], id);
      await within(main()).findByRole("region", { name: "Pipeline" });
      expect(within(main()).queryByRole("region", { name: "Connection" })).toBeNull();
      expect(requestedUrls.slice(since).filter((url) => url.includes("/connection"))).toEqual([]);
      unmount();
    }
  });

  it("leaves out a part the API does not give the caller", async () => {
    server.use(
      http.get(apiUrl("/capabilities/detection"), () =>
        json(capabilityPage({ pipeline: null, decide: null, act: null })),
      ),
    );
    await openAs("/admin/capabilities/detection", ["auditor"], "auditor1");
    await within(main()).findByRole("region", { name: "Data contract" });
    for (const name of ["Pipeline", "Decide", "Act", "Connection"]) {
      expect(within(main()).queryByRole("region", { name })).toBeNull();
    }
  });

  it("focuses the Bronze card a link names (the home page's 'needs attention')", async () => {
    await openAs("/admin/capabilities/detection#source-fortianalyzer", ["soc_lead"], "pfrei");
    const card = await within(main()).findByRole("article", { name: /FortiAnalyzer/ });
    await waitFor(() => expect(document.activeElement).toBe(card));
  });

  it("refuses a capability outside the contract without asking", async () => {
    const since = requestedUrls.length;
    await openAs("/admin/capabilities/payments", ["platform_admin"]);
    expect((await within(main()).findByRole("alert")).textContent).toBe("Not found.");
    expect(capabilityRequests(since).filter((url) => url.includes("payments"))).toEqual([]);
  });
});

describe("one notebook", { timeout: 20_000 }, () => {
  it("shows its layer, declared requests, cells, versions, kernel and the seal", async () => {
    await openAs(NOTEBOOK_PATH, ["platform_admin"]);
    await within(main()).findByRole("heading", {
      level: 1,
      name: "bronze-defender-endpoint.ipynb",
    });
    expect(within(main()).getByText("Bronze · scheduled intake")).toBeTruthy();
    expect(
      within(main()).getByText(
        "Every item the broker receives is sealed in Bronze before the notebook sees it.",
      ),
    ).toBeTruthy();
    const requests = await within(main()).findByRole("table", {
      name: "The requests this notebook may send",
    });
    expect(requests.textContent).toContain("/alerts?since={{ cursor.since | iso8601 }}");
    expect(requests.textContent).toContain("next_link");
    const cells = within(main()).getByRole("region", { name: "Notebook" });
    expect(cells.textContent).toContain("knots.batch()");
    const versions = within(main()).getByRole("region", { name: "Versions" });
    expect(within(versions).getByRole("article", { name: "PROD v3" })).toBeTruthy();
    expect(within(versions).getByRole("article", { name: "TEST v4" })).toBeTruthy();
    expect(within(versions).getByRole("article", { name: "v5" })).toBeTruthy();
    const kernel = within(main()).getByRole("region", { name: "Kernel" });
    expect(await within(kernel).findByText(/9,024/)).toBeTruthy();
    expect(kernel.textContent).toContain("kept by the intake, not in the kernel");
    expect(kernel.textContent).toContain("no network");
    expect(
      within(main()).getByRole("link", { name: "Diff PROD → TEST" }).getAttribute("href"),
    ).toBe(`${NOTEBOOK_PATH}?view=diff&from=3&to=4`);
  });

  it("shows each version once, a baseline as the release's, and unreported kernel counts as such", async () => {
    await openAs(NOTEBOOK_PATH, ["platform_admin"], "admin2", () =>
      server.use(
        http.get(apiUrl("/capabilities/detection/notebooks/bronze-defender-endpoint"), () =>
          json(
            notebook({
              testVersion: null,
              versions: [
                {
                  ...((notebook()["versions"] as Record<string, unknown>[])[0] ?? {}),
                  version: 1,
                  origin: "baseline",
                  author: "knots",
                  commitSha: "0".repeat(40),
                  deployedBy: null,
                  deployedAt: null,
                  promotedBy: null,
                  promotedAt: null,
                  justification: null,
                },
              ],
              prodVersion: 1,
            }),
          ),
        ),
        http.get(apiUrl("/capabilities/detection/notebooks/bronze-defender-endpoint/kernel"), () =>
          json({
            kernelId: "intake:defender-endpoint",
            notebookId: "detection/bronze-defender-endpoint",
            kind: "bronze_intake",
            version: 1,
            state: "running",
            runningSince: "2026-11-07T22:51:00Z",
            intervalSeconds: 5,
            tickTimeoutSeconds: 30,
            memoryLimitBytes: 536870912,
            confinement: ["landlock", "seccomp", "no_network", "empty_environment", "memory_limit"],
          }),
        ),
      ),
    );
    const versions = await within(main()).findByRole("region", { name: "Versions" });
    const prod = within(versions).getByRole("article", { name: "PROD v1" });
    expect(prod.textContent).toContain("shipped baseline (release)");
    expect(versions.textContent).not.toContain("0000000");
    const tableRepeatingTheCard = within(versions).queryByRole("table");
    expect(tableRepeatingTheCard).toBeNull();
    const kernel = within(main()).getByRole("region", { name: "Kernel" });
    await within(kernel).findByText("Running");
    expect(within(kernel).getAllByText(/not reported by the kernel host yet/).length).toBe(3);
  });

  it.each([
    ["platform_admin", "admin2", ["claude"], true],
    ["auditor", "aweber", ["claude"], true],
    ["platform_admin", "admin2", [], false],
  ])(
    "shows %s %s a version Claude assisted (NB-075): %j",
    async (role, person, assistedBy, shown) => {
      await openAs(NOTEBOOK_PATH, [role], person, () =>
        server.use(
          http.get(apiUrl("/capabilities/detection/notebooks/bronze-defender-endpoint"), () =>
            json(
              notebook({
                versions: (notebook()["versions"] as Record<string, unknown>[]).map((v) => ({
                  ...v,
                  assistedBy,
                })),
              }),
            ),
          ),
        ),
      );
      const versions = await within(main()).findByRole("region", { name: "Versions" });
      const assisted = within(versions).queryAllByText("Claude assisted");
      expect(assisted.length > 0).toBe(shown);
      if (shown) {
        expect(assisted[0]?.getAttribute("title")).toMatch(/four-eyes is unchanged/);
      }
    },
  );

  it("four-eyes: the author cannot promote, and the page says who can", async () => {
    await openAs(NOTEBOOK_PATH, ["platform_admin"], "admin1");
    const test = await within(main()).findByRole("article", { name: "TEST v4" });
    await within(test).findByRole("region", { name: "Promotion checklist" });
    const promote = within(test).getByRole("button", { name: "Promote to PROD…" });
    expect(promote).toHaveProperty("disabled", true);
    const why = document.getElementById(promote.getAttribute("aria-describedby") ?? "");
    expect(why?.textContent).toContain("The author does not promote their own version.");
    expect(why?.textContent).toContain("Another platform admin promotes it.");
  });

  it("shows every refusal of the gate translated, never the raw code alone", async () => {
    server.use(
      http.get(apiUrl("/capabilities/:capability/notebooks/:stem/versions/4/promotion-gate"), () =>
        json(
          gate({
            allowed: false,
            checks: (gate()["checks"] as Record<string, unknown>[]).map((check) =>
              check["name"] === "four_eyes"
                ? { name: "four_eyes", passed: false, refusal: "author_not_admin" }
                : check["name"] === "scenarios"
                  ? {
                      name: "scenarios",
                      passed: false,
                      refusal: "scenarios_failed",
                      scenarioIdsFailed: ["credential-stealer"],
                    }
                  : check,
            ),
          }),
        ),
      ),
    );
    await openAs(NOTEBOOK_PATH, ["platform_admin"]);
    const checklist = await within(main()).findByRole("region", { name: "Promotion checklist" });
    await within(checklist).findByText(/Not yet: promotion is refused/);
    expect(checklist.textContent).toContain("Scenario tests failed on TEST for this commit.");
    expect(checklist.textContent).toContain("Failed scenarios: credential-stealer");
    expect(checklist.textContent).toContain(
      "The author is not a platform admin, so a KNOTS release needs a platform admin to deploy it first.",
    );
    expect(checklist.textContent).not.toMatch(/author_not_admin|scenarios_failed/);
  });

  it("says a KNOTS release is deployed by one platform admin and promoted by another", async () => {
    server.use(
      http.get(apiUrl("/capabilities/detection/notebooks/bronze-defender-endpoint"), () =>
        json(
          notebook({
            versions: (notebook()["versions"] as Record<string, unknown>[]).map((v) =>
              v["version"] === 4 ? { ...v, author: "knots", origin: "upgrade" } : v,
            ),
          }),
        ),
      ),
    );
    const deployerOfTheRelease = "admin1";
    await openAs(NOTEBOOK_PATH, ["platform_admin"], deployerOfTheRelease);
    const test = await within(main()).findByRole("article", { name: "TEST v4" });
    expect(test.textContent).toContain("A KNOTS release");
    await within(test).findByRole("region", { name: "Promotion checklist" });
    const promote = within(test).getByRole("button", { name: "Promote to PROD…" });
    expect(promote).toHaveProperty("disabled", true);
    expect(
      document.getElementById(promote.getAttribute("aria-describedby") ?? "")?.textContent,
    ).toContain("Who deployed this version to TEST does not promote it.");
  });

  it("promotes with the commit, the hashes, the reviewed shadow runs and a justification", async () => {
    const promote = capture(
      "post",
      "/capabilities/detection/notebooks/bronze-defender-endpoint/versions/4/promote-prod",
      200,
      (notebook()["versions"] as JsonBodyType[])[1] ?? null,
    );
    const { user } = await openAs(NOTEBOOK_PATH, ["platform_admin"], "admin2");
    const test = await within(main()).findByRole("article", { name: "TEST v4" });
    await within(test).findByText(/Every check passed/);
    await user.click(within(test).getByRole("button", { name: "Promote to PROD…" }));
    const dialog = await screen.findByRole("dialog", {
      name: /^Promote bronze-defender-endpoint\.ipynb version 4 to PROD/,
    });
    await user.type(
      within(dialog).getByRole("textbox", { name: /^Justification/ }),
      "Defender for Endpoint intake v4, bank change CHG-48411, reviewed.",
    );
    await user.type(within(dialog).getByRole("textbox", { name: /^Review note/ }), "Reviewed.");
    await user.click(within(dialog).getByRole("checkbox", { name: /^I reviewed the changes/ }));
    await user.click(within(dialog).getByRole("button", { name: "Promote to PROD" }));
    await waitFor(() => expect(promote.count()).toBe(1));
    expect(promote.bodies[0]).toMatchObject({
      commitSha: "9e1d7b0c2a4f6e8d0c2b4a6f8e0d2c4b6a8f0e2d",
      reviewedShadowRunIds: ["4b6d8f0a-2c4e-4a6b-8d0f-2a4c6e8b0d02"],
      restorePrevious: "allowed",
      note: "Reviewed.",
    });
  });

  it("promotes a request notebook with the hashes of its version page, not of the list", async () => {
    const detail = versionDetail()["version"] as Record<string, unknown>;
    const listed = versionsAsGetNotebookListsThem();
    const promote = capture(
      "post",
      "/capabilities/detection/notebooks/bronze-defender-endpoint/versions/4/promote-prod",
      200,
      (notebook()["versions"] as JsonBodyType[])[1] ?? null,
    );
    const { user } = await openAs(NOTEBOOK_PATH, ["platform_admin"], "admin2", () => {
      server.use(
        http.get(apiUrl("/capabilities/:capability/notebooks/:stem"), () =>
          json(notebook({ versions: listed })),
        ),
      );
    });
    const test = await within(main()).findByRole("article", { name: "TEST v4" });
    await within(test).findByText(/Every check passed/);
    await user.click(within(test).getByRole("button", { name: "Promote to PROD…" }));
    const dialog = await screen.findByRole("dialog", {
      name: /^Promote bronze-defender-endpoint\.ipynb version 4 to PROD/,
    });
    await user.type(
      within(dialog).getByRole("textbox", { name: /^Justification/ }),
      "Defender for Endpoint intake v4, bank change CHG-48411, reviewed.",
    );
    await user.type(within(dialog).getByRole("textbox", { name: /^Review note/ }), "Reviewed.");
    await user.click(within(dialog).getByRole("checkbox", { name: /^I reviewed the changes/ }));
    await user.click(within(dialog).getByRole("button", { name: "Promote to PROD" }));
    await waitFor(() => expect(promote.count()).toBe(1));
    expect(promote.bodies[0]).toMatchObject({
      testSha256: detail["testSha256"],
      requestsSha256: detail["requestsSha256"],
    });
  });

  it("opens the notebook's own version on the notebook page from an old connector URL (after the cut-over the connector pages could neither show nor promote it)", async () => {
    await openAs(`${NOTEBOOK_PATH}?view=version&version=4&connector=defender-endpoint`, [
      "platform_admin",
    ]);
    const test = await within(main()).findByRole("article", { name: "TEST v4" });
    expect(within(test).getByRole("button", { name: "Promote to PROD…" })).toBeTruthy();
    expect(within(main()).getByRole("heading", { level: 1 }).textContent).toBe(
      "bronze-defender-endpoint.ipynb version 4",
    );
  });

  it("lets a second admin, who neither wrote nor deployed it, start the flow shadow run of a Silver notebook's version in TEST", async () => {
    const silver = "/admin/capabilities/detection/notebooks/silver-defender-xdr";
    const versions: Record<string, unknown>[] = (
      notebook()["versions"] as Record<string, unknown>[]
    ).map((v) => ({
      ...v,
      notebookId: "detection/silver-defender-xdr",
      path: "capabilities/detection/silver/silver-defender-xdr.ipynb",
    }));
    const shadow = capture(
      "post",
      "/flows/defender-xdr/versions/4/shadow-runs",
      201,
      operations["startFlowShadowRun"]?.response as JsonBodyType,
    );
    const { user } = await openAs(silver, ["platform_admin"], "admin2", () => {
      server.use(
        http.get(apiUrl("/capabilities/:capability/notebooks/:stem"), () =>
          json(
            notebook({
              id: "detection/silver-defender-xdr",
              stem: "silver-defender-xdr",
              kind: "silver",
              layer: "silver",
              path: "capabilities/detection/silver/silver-defender-xdr.ipynb",
              sourceId: "defender-xdr",
              versions,
            }),
          ),
        ),
        http.get(
          apiUrl("/capabilities/:capability/notebooks/:stem/versions/:version/promotion-gate"),
          () =>
            json(
              gate({
                notebookId: "detection/silver-defender-xdr",
                kind: "silver",
                allowed: false,
                checks: (gate()["checks"] as Record<string, unknown>[]).map((check) =>
                  check["name"] === "shadow"
                    ? { ...check, passed: false, refusal: "shadow_insufficient", shadowRunIds: [] }
                    : check,
                ),
              }),
            ),
        ),
        http.get(apiUrl("/flows"), () =>
          json([
            {
              ...(operations["getFlow"]?.response as Record<string, unknown>),
              id: "defender-xdr",
              notebookId: "detection/silver-defender-xdr",
              capabilityId: "detection",
              repositoryPath: "capabilities/detection/silver/silver-defender-xdr.ipynb",
            },
          ]),
        ),
      );
    });
    const test = await within(main()).findByRole("article", { name: "TEST v4" });
    const start = await within(test).findByRole("button", {
      name: "Start a shadow run against PROD",
    });
    await user.click(start);
    await waitFor(() => expect(shadow.count()).toBe(1));
    expect(shadow.bodies[0]).toMatchObject({ commitSha: versions[1]?.["commitSha"] });
    expect(await within(test).findByRole("status")).toBeTruthy();
  });

  it("offers no shadow run to the author of the version", async () => {
    await openAs(
      "/admin/capabilities/detection/notebooks/silver-defender-xdr",
      ["platform_admin"],
      "admin1",
    );
    const test = await within(main()).findByRole("article", { name: "TEST v4" });
    expect(
      within(test).queryByRole("button", { name: "Start a shadow run against PROD" }),
    ).toBeNull();
  });

  it("shows a refused promotion's gate with its translated reason", async () => {
    capture(
      "post",
      "/capabilities/detection/notebooks/bronze-defender-endpoint/versions/4/promote-prod",
      409,
      {
        code: "conflict",
        message: "secret detail from the server",
        details: {
          reason: "shadow_insufficient",
          gate: gate({
            allowed: false,
            checks: (gate()["checks"] as Record<string, unknown>[]).map((check) =>
              check["name"] === "shadow"
                ? {
                    name: "shadow",
                    passed: false,
                    refusal: "shadow_insufficient",
                    shadowReviewed: 1,
                    shadowRequired: 3,
                  }
                : check,
            ),
          }),
        },
      },
    );
    const { user } = await openAs(NOTEBOOK_PATH, ["platform_admin"], "admin2");
    const test = await within(main()).findByRole("article", { name: "TEST v4" });
    await within(test).findByText(/Every check passed/);
    await user.click(within(test).getByRole("button", { name: "Promote to PROD…" }));
    const dialog = await screen.findByRole("dialog");
    await user.type(
      within(dialog).getByRole("textbox", { name: /^Justification/ }),
      "Defender for Endpoint intake v4, bank change CHG-48411, reviewed.",
    );
    await user.type(within(dialog).getByRole("textbox", { name: /^Review note/ }), "Reviewed.");
    await user.click(within(dialog).getByRole("checkbox", { name: /^I reviewed the changes/ }));
    await user.click(within(dialog).getByRole("button", { name: "Promote to PROD" }));
    const checklist = await within(test).findByText(/Not yet: promotion is refused/);
    const region = checklist.closest("section") as HTMLElement;
    expect(region.textContent).toContain(
      "The shadow has not reviewed enough ticks, calls or batches yet.",
    );
    expect(region.textContent).toContain("1 of 3 ticks reviewed");
    expect(main().textContent).not.toContain("secret detail");
  });

  it("gives internal audit the evidence and no mutating control", async () => {
    await openAs(NOTEBOOK_PATH, ["auditor"], "auditor1");
    const versions = await within(main()).findByRole("region", { name: "Versions" });
    await within(versions).findByRole("region", { name: "Promotion checklist" });
    expect(mutatingButtons()).toEqual([]);
    const prod = within(versions).getByRole("article", { name: "PROD v3" });
    expect(within(prod).getByRole("link", { name: "Evidence" }).getAttribute("href")).toBe(
      `${NOTEBOOK_PATH}?view=evidence&version=3`,
    );
  });

  it("gives the SOC lead degrade and stop only", async () => {
    await openAs(NOTEBOOK_PATH, ["analyst_l2", "soc_lead"], "pfrei");
    const versions = await within(main()).findByRole("region", { name: "Versions" });
    await within(versions).findByRole("region", { name: "Promotion checklist" });
    await within(main()).findByRole("button", { name: "Stop at once…" });
    expect(mutatingButtons().sort()).toEqual(["Mark degraded…", "Stop at once…"]);
    expect(within(main()).queryByRole("link", { name: "Evidence" })).toBeNull();
  });

  it("gives the platform admin the life cycle", async () => {
    await openAs(NOTEBOOK_PATH, ["platform_admin"], "admin2");
    const versions = await within(main()).findByRole("region", { name: "Versions" });
    await within(versions).findByText(/Every check passed/);
    await within(main()).findByRole("button", { name: "Stop at once…" });
    expect(mutatingButtons().sort()).toEqual([
      "Mark degraded…",
      "Promote to PROD…",
      "Stop at once…",
    ]);
  });

  it("marks PROD degraded with a reason", async () => {
    const degrade = capture(
      "post",
      "/capabilities/detection/notebooks/bronze-defender-endpoint/versions/3/mark-degraded",
      200,
      (notebook()["versions"] as JsonBodyType[])[0] ?? null,
    );
    const { user } = await openAs(NOTEBOOK_PATH, ["soc_lead"], "pfrei");
    await user.click(await within(main()).findByRole("button", { name: "Mark degraded…" }));
    const dialog = await screen.findByRole("dialog");
    await user.type(within(dialog).getByRole("textbox", { name: /^Reason/ }), "Canary failing.");
    await user.click(within(dialog).getByRole("button", { name: "Mark degraded" }));
    await waitFor(() => expect(degrade.bodies).toEqual([{ reason: "Canary failing." }]));
  });

  it("stops the source at once with a justification", async () => {
    const stop = capture("post", "/capabilities/detection/sources/defender-endpoint/stop", 200, {
      sourceId: "defender-endpoint",
      capability: "detection",
      stopped: true,
      stop: {
        stoppedBy: "pfrei",
        stoppedAt: "2026-11-06T14:32:00Z",
        activationId: "4b6d8f0a-2c4e-4a6b-8d0f-2a4c6e8b0d06",
      },
    });
    const { user } = await openAs(NOTEBOOK_PATH, ["soc_lead"], "pfrei");
    await user.click(await within(main()).findByRole("button", { name: "Stop at once…" }));
    const dialog = await screen.findByRole("dialog", { name: /^Stop defender-endpoint at once/ });
    await user.type(
      within(dialog).getByRole("textbox", { name: /^Justification/ }),
      "The product answers with other tenants' alerts (INC-4).",
    );
    await user.click(within(dialog).getByRole("button", { name: "Stop at once" }));
    await waitFor(() =>
      expect(stop.bodies).toEqual([
        { justification: "The product answers with other tenants' alerts (INC-4)." },
      ]),
    );
  });

  it("reads the evidence bundle for internal audit, recorded in the audit trail", async () => {
    await openAs(`${NOTEBOOK_PATH}?view=evidence&version=3`, ["auditor"], "auditor1");
    await within(main()).findByRole("heading", {
      level: 1,
      name: "Evidence of bronze-defender-endpoint.ipynb version 3",
    });
    const bundle = within(main()).getByRole("region", { name: "Evidence of version 3" });
    expect(await within(bundle).findByText(/recorded in the audit trail/)).toBeTruthy();
    await within(bundle).findByRole("button", { name: "Download as JSON" });
    expect(bundle.querySelector('[data-fact="justification"]')?.textContent).toContain("CHG-48410");
  });

  it("does not give the SOC lead the evidence, and never asks for it", async () => {
    const since = requestedUrls.length;
    await openAs(`${NOTEBOOK_PATH}?view=evidence&version=3`, ["soc_lead"], "pfrei");
    expect((await within(main()).findByRole("alert")).textContent).toContain(
      "internal audit and platform admins",
    );
    expect(requestedUrls.slice(since).filter((url) => url.includes("/evidence"))).toEqual([]);
  });

  it("diffs two versions: the declared requests by structure and the cells line by line", async () => {
    await openAs(`${NOTEBOOK_PATH}?view=diff&from=3&to=4`, ["platform_admin"], "admin2", () =>
      server.use(
        http.get(
          apiUrl("/capabilities/detection/notebooks/bronze-defender-endpoint/versions/4"),
          () => json(changedVersion(4)),
        ),
      ),
    );
    const requests = await within(main()).findByRole("region", {
      name: "Declared requests: structural diff",
    });
    expect(await within(requests).findByText("query changed")).toBeTruthy();
    const code = within(main()).getByRole("region", { name: "Code diff" });
    expect(code.textContent).toContain("+ knots.advance(page.until)");
  });
});

/** A version of the demo notebook with one query value and one code line changed. */
function changedVersion(version: number): Record<string, unknown> {
  const base = versionDetail();
  const meta = base["meta"] as Record<string, Record<string, Record<string, unknown>>>;
  const alerts = meta["requests"]?.["alerts"];
  if (alerts !== undefined) alerts["query"] = { since: "{{ cursor.since }}", $top: "500" };
  const cells = (base["notebook"] as { cells: { source: string }[] }).cells;
  const last = cells[cells.length - 1];
  if (last !== undefined) last.source = `${last.source}\nknots.advance(page.until)`;
  (base["version"] as Record<string, unknown>)["version"] = version;
  return base;
}
