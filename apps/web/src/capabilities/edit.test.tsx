import { screen, waitFor, within } from "@testing-library/react";
import { http } from "msw";
import { describe, expect, it } from "vitest";

import { apiError, capture } from "../findings/test/helpers";
import { apiUrl, requestedUrls, server } from "../shell/test/server";
import { editorUrl, type NotebookDraft } from "./drafts";
import { json, notebook, NOTEBOOK_PATH, openAs } from "./test/fixtures";

/**
 * The edit page against MSW (NB-076, ADR 0022 E2, mockup screen 8): its states (no draft,
 * a draft in the editor, submitted with tests running, the assistant switch off or on),
 * the two submit calls, discard, the frame URL built only from a draft folder that matches
 * its draft, the editor on or off on the installation (FT-001), and who sees what. Every
 * person and branch is fictional.
 */
const EDIT_PATH = `${NOTEBOOK_PATH}/edit`;
const DRAFTS = "/capabilities/detection/notebooks/bronze-defender-endpoint/drafts";
const DRAFT = "/capabilities/detection/notebooks/bronze-defender-endpoint/draft";
const HEAD = "9e1d7b0c2a4f6e8d0c2b4a6f8e0d2c4b6a8f0e2d";
const CONTENT = "4b227777d4dd1fc61c6f884f48641d02b4d121d3fd328cb08b5531fcacdabf8a";
const NEWER = "5d41402abc4b2a76b9719d911017c592ae0f5f2c1f8e6d4b2a0c9e8d7f6a5b4c";
const JUSTIFICATION = "Paging of the machine actions, bank change CHG-48410.";

type Json = Record<string, unknown>;

const main = () => screen.getByRole("main");

function draft(change: Json = {}): Json {
  return {
    branch: "draft/admin1/detection-2026-11-07",
    userId: "admin1",
    capability: "detection",
    openedOn: "2026-11-07",
    state: "open",
    headCommitSha: HEAD,
    contentSha256: CONTENT,
    changedPaths: [
      "capabilities/detection/bronze/bronze-defender-endpoint.ipynb",
      "capabilities/detection/tests/test_bronze_defender_endpoint.py",
    ],
    workspace: "admin1/detection-2026-11-07/capabilities/detection",
    versions: [],
    assistedBy: [],
    assistant: { enabled: false, offReason: "switched_off", organisationRestricted: false },
    ...change,
  };
}

const SUBMITTED = draft({
  state: "submitted",
  headCommitSha: "c03a5f2e4d6c8b0a2f4e6d8c0b2a4f6e8d0c2b4a",
  workspace: null,
  versions: [
    {
      notebookId: "detection/bronze-defender-endpoint",
      version: 6,
      commitSha: "c03a5f2e4d6c8b0a2f4e6d8c0b2a4f6e8d0c2b4a",
    },
    {
      notebookId: "detection/silver-defender-endpoint",
      version: 2,
      commitSha: "c03a5f2e4d6c8b0a2f4e6d8c0b2a4f6e8d0c2b4a",
    },
  ],
  assistedBy: ["claude"],
});

function serveDrafts(...drafts: Json[]): void {
  server.use(http.get(apiUrl(DRAFTS), () => json(drafts)));
}

/** The notebook with version 6 (the submit's) in `status`. */
function serveNotebookWithV6(status: string): void {
  const base = notebook();
  const first = (base["versions"] as Json[])[0] ?? {};
  server.use(
    http.get(apiUrl("/capabilities/detection/notebooks/bronze-defender-endpoint"), () =>
      json({
        ...base,
        versions: [
          ...(base["versions"] as Json[]),
          {
            ...first,
            version: 6,
            commitSha: "c03a5f2e4d6c8b0a2f4e6d8c0b2a4f6e8d0c2b4a",
            status,
            environment: "none",
            deployedBy: null,
            deployedAt: null,
            promotedBy: null,
            promotedAt: null,
            testReport: null,
          },
        ],
      }),
    ),
  );
}

const EDITOR_ACCESS = "/editor/access";
const OFF_TITLE = "The editor is off on this installation.";
const HOW_TO =
  "To turn it on: KNOTS_EDITOR=on in infra/homelab/.env.homelab, then make homelab-build homelab-up (docs/homelab.md section 7).";

/** What the API says about the editor (`getEditorAccess`, FT-001). */
function serveEditor(enabled: boolean): void {
  server.use(http.get(apiUrl(EDITOR_ACCESS), () => json({ allowed: true, enabled })));
}

const editorProbes = (since: number) =>
  requestedUrls.slice(since).filter((url) => new URL(url).pathname.startsWith("/editor/"));

async function openEdit(drafts: Json[], id = "admin1", roles = ["platform_admin"]) {
  return openAs(EDIT_PATH, roles, id, () => serveDrafts(...drafts));
}

describe("the notebook page's Edit in the editor", { timeout: 20_000 }, () => {
  it("is for platform admins, who may author notebooks", async () => {
    await openAs(NOTEBOOK_PATH, ["platform_admin"], "admin2");
    const edit = await within(main()).findByRole("link", { name: "Edit in the editor" });
    expect(edit.getAttribute("href")).toBe(EDIT_PATH);
  });

  it.each([
    [["auditor"], "auditor1"],
    [["soc_lead"], "pfrei"],
  ])("is not shown to %j", async (roles, id) => {
    await openAs(NOTEBOOK_PATH, roles, id);
    await within(main()).findByRole("region", { name: "Versions" });
    expect(within(main()).queryByRole("link", { name: "Edit in the editor" })).toBeNull();
  });
});

describe("the edit page: no draft", { timeout: 20_000 }, () => {
  it("offers to open one, and opening shows the editor", async () => {
    serveDrafts();
    const opened = capture("post", DRAFT, 200, draft());
    const { user } = await openEdit([]);
    await within(main()).findByRole("heading", {
      level: 1,
      name: "Edit bronze-defender-endpoint.ipynb",
    });
    const stateOnceTheDraftsLoaded = await within(main()).findByText(
      "You have no draft of Detection.",
    );
    expect(stateOnceTheDraftsLoaded).toBeTruthy();
    expect(within(main()).queryByRole("button", { name: "Submit to TEST…" })).toBeNull();
    expect(within(main()).queryByTitle(/Editor of the draft/)).toBeNull();
    serveDrafts(draft());
    await user.click(within(main()).getByRole("button", { name: "Open a draft" }));
    const frame = await within(main()).findByTitle(
      "Editor of the draft draft/admin1/detection-2026-11-07",
    );
    expect(opened.count()).toBe(1);
    expect(opened.bodies[0]).toBeUndefined();
    expect(frame.getAttribute("src")).toBe(
      "/editor/?folder=%2Fhome%2Fknots%2Fdrafts%2Fadmin1%2Fdetection-2026-11-07%2Fcapabilities%2Fdetection",
    );
  });

  it("explains, translated, when drafts are not set up", async () => {
    capture("post", DRAFT, 503, apiError("internal", "x", { reason: "drafts_unavailable" }));
    const { user } = await openEdit([]);
    await user.click(await within(main()).findByRole("button", { name: "Open a draft" }));
    const alert = await within(main()).findByRole("alert");
    expect(alert.textContent).toContain("Drafts are not set up on this installation");
    expect(alert.textContent).not.toContain("drafts_unavailable");
  });

  it("lists other people's drafts read only", async () => {
    await openEdit([draft()], "admin2");
    const others = await within(main()).findByRole("region", {
      name: "Other drafts of Detection",
    });
    expect(others.textContent).toContain("draft/admin1/detection-2026-11-07 · admin1 · draft");
    expect(within(main()).getByRole("button", { name: "Open a draft" })).toBeTruthy();
    expect(within(main()).queryByTitle(/Editor of the draft/)).toBeNull();
  });
});

describe("the edit page: a draft", { timeout: 20_000 }, () => {
  it("shows the editor window, the draft line and the actions of screen 8", async () => {
    await openEdit([draft()]);
    const editor = await within(main()).findByRole("region", { name: "Editor" });
    const frame = within(editor).getByTitle(/Editor of the draft/);
    expect(frame.tagName).toBe("IFRAME");
    const header = within(main()).getByRole("heading", { level: 1 }).closest("header") ?? main();
    expect(header.textContent).toContain("draft/admin1/detection-2026-11-07");
    expect(header.textContent).toContain("based on commit 9e1d7b0 · 2 files changed");
    const tab = within(main()).getByRole("link", { name: "Open in its own tab ↗" });
    expect(tab.getAttribute("href")).toBe(frame.getAttribute("src"));
    expect(tab.getAttribute("target")).toBe("_blank");
    expect(tab.getAttribute("rel")).toBe("noopener noreferrer");
    expect(within(main()).getByRole("button", { name: "Discard draft…" })).toBeTruthy();
    expect(within(main()).getByRole("button", { name: "Submit to TEST…" })).toBeTruthy();
    const notes = within(main())
      .getAllByRole("note")
      .map((note) => note.textContent ?? "");
    expect(notes.some((text) => text.startsWith("⊡Saving changes only your draft"))).toBe(true);
    const overThePageLikeEveryWindow = within(editor).getByRole("button", {
      name: "Open Editor over the page",
    });
    expect(overThePageLikeEveryWindow.getAttribute("aria-pressed")).toBe("false");
  });

  it("submits the files it shows, then the tests run (first call)", async () => {
    const submitted = capture("post", `${DRAFT}/submit`, 200, SUBMITTED);
    serveNotebookWithV6("draft");
    const { user } = await openEdit([draft()]);
    await user.click(await within(main()).findByRole("button", { name: "Submit to TEST…" }));
    const dialog = await screen.findByRole("dialog", {
      name: "Submit your draft of Detection to TEST",
    });
    const files = within(dialog).getByRole("list", { name: "Files changed in the draft" });
    expect(within(files).getAllByRole("listitem")).toHaveLength(2);
    const assistedWithTheSwitchOff = within(dialog).getByRole("checkbox", {
      name: /Assisted-by: Claude/,
    });
    expect(assistedWithTheSwitchOff).toHaveProperty("checked", false);
    await user.type(within(dialog).getByRole("textbox", { name: /Justification/ }), JUSTIFICATION);
    await user.click(assistedWithTheSwitchOff);
    serveDrafts(SUBMITTED);
    await user.click(within(dialog).getByRole("button", { name: "Submit" }));
    await waitFor(() => expect(submitted.count()).toBe(1));
    expect(submitted.bodies[0]).toEqual({
      headCommitSha: HEAD,
      contentSha256: CONTENT,
      justification: JUSTIFICATION,
      assistedBy: ["claude"],
      note: "",
    });
    const window = await within(main()).findByRole("region", {
      name: "Submitted, tests running",
    });
    expect((await within(window).findByRole("status")).textContent).toContain(
      "This notebook: version 6 · Tests running",
    );
    expect(window.textContent).toContain("detection/silver-defender-endpoint v2");
    expect(within(main()).queryByTitle(/Editor of the draft/)).toBeNull();
    const deploy = within(main()).getByRole("button", { name: "Deploy to TEST…" });
    expect(deploy).toHaveProperty("disabled", true);
    expect(
      document.getElementById(deploy.getAttribute("aria-describedby") ?? "")?.textContent,
    ).toBe("Deploy to TEST is possible once this notebook's version has passed its tests.");
  });

  it("asks for the current files again when the person saved meanwhile (stale_draft)", async () => {
    let savedInTheEditor = false;
    server.use(
      http.get(apiUrl(DRAFTS), () =>
        json([savedInTheEditor ? draft({ contentSha256: NEWER }) : draft()]),
      ),
    );
    const bodies: unknown[] = [];
    server.use(
      http.post(apiUrl(`${DRAFT}/submit`), async ({ request }) => {
        const body = (await request.json()) as Json;
        bodies.push(body);
        return body["contentSha256"] === NEWER
          ? json(SUBMITTED)
          : json(apiError("conflict", "x", { reason: "stale_draft" }), 409);
      }),
    );
    const { user } = await openAs(EDIT_PATH, ["platform_admin"], "admin1");
    await user.click(await within(main()).findByRole("button", { name: "Submit to TEST…" }));
    const dialog = await screen.findByRole("dialog");
    await user.type(within(dialog).getByRole("textbox", { name: /Justification/ }), JUSTIFICATION);
    const saveInTheEditorWhileTheDialogIsOpen = () => {
      savedInTheEditor = true;
    };
    saveInTheEditorWhileTheDialogIsOpen();
    await user.click(within(dialog).getByRole("button", { name: "Submit" }));
    expect((await within(dialog).findByRole("alert")).textContent).toContain(
      "You saved in the editor since this page read the draft",
    );
    await waitFor(() => expect(bodies).toHaveLength(1));
    const letTheRefusalReadTheDraftAgain = () => new Promise((resolve) => setTimeout(resolve, 100));
    await letTheRefusalReadTheDraftAgain();
    await user.click(within(dialog).getByRole("button", { name: "Submit" }));
    await waitFor(() => expect(bodies).toHaveLength(2));
    expect(bodies[0]).toMatchObject({ contentSha256: CONTENT });
    expect(bodies[1]).toMatchObject({ contentSha256: NEWER });
  });

  it("discards after a confirmation that names the branch", async () => {
    const discarded = capture("post", `${DRAFT}/discard`, 200, draft({ state: "discarded" }));
    const { user } = await openEdit([draft()]);
    await user.click(await within(main()).findByRole("button", { name: "Discard draft…" }));
    const dialog = await screen.findByRole("dialog", {
      name: "Discard your draft draft/admin1/detection-2026-11-07",
    });
    serveDrafts();
    await user.click(within(dialog).getByRole("button", { name: "Discard draft" }));
    await waitFor(() => expect(discarded.count()).toBe(1));
    expect(discarded.bodies[0]).toEqual({ headCommitSha: HEAD, contentSha256: CONTENT });
    expect(
      (
        await within(main()).findByText(
          /Your draft draft\/admin1\/detection-2026-11-07 was discarded/,
        )
      ).textContent,
    ).toContain("nothing ran");
    expect(await within(main()).findByRole("button", { name: "Open a draft" })).toBeTruthy();
  });

  it("reopens a draft whose editor folder is gone", async () => {
    const opened = capture("post", DRAFT, 200, draft());
    const { user } = await openEdit([draft({ workspace: null })]);
    expect(await within(main()).findByText(/The editor folder of your draft is gone/)).toBeTruthy();
    expect(within(main()).queryByRole("link", { name: "Open in its own tab ↗" })).toBeNull();
    await user.click(within(main()).getByRole("button", { name: "Reopen the draft" }));
    await waitFor(() => expect(opened.count()).toBe(1));
  });
});

describe("the edit page: submitted", { timeout: 20_000 }, () => {
  it("deploys this notebook's version to TEST once its tests passed (second call)", async () => {
    serveNotebookWithV6("validated");
    const deployed = capture(
      "post",
      `${DRAFT}/submit`,
      200,
      draft({ ...SUBMITTED, state: "in_test", versions: [(SUBMITTED["versions"] as Json[])[0]] }),
    );
    const { user } = await openEdit([SUBMITTED]);
    await within(main()).findByRole("region", { name: "Submitted, tests running" });
    const header = within(main()).getByRole("heading", { level: 1 });
    const line = header.closest("header") ?? main();
    expect(line.textContent).toContain("submitted");
    const chip = within(line).getByText("Claude assisted");
    expect(chip.getAttribute("title")).toMatch(/four-eyes is unchanged/);
    const status = await within(main()).findByText(/Tests passed: deploy it to TEST/);
    expect(status).toBeTruthy();
    const deploy = within(main()).getByRole("button", { name: "Deploy to TEST…" });
    await waitFor(() => expect(deploy).toHaveProperty("disabled", false));
    await user.click(deploy);
    const dialog = await screen.findByRole("dialog", {
      name: "Deploy bronze-defender-endpoint.ipynb version 6 to TEST",
    });
    await user.type(within(dialog).getByRole("textbox", { name: /Justification/ }), JUSTIFICATION);
    serveDrafts();
    await user.click(within(dialog).getByRole("button", { name: "Deploy to TEST" }));
    await waitFor(() => expect(deployed.count()).toBe(1));
    expect(deployed.bodies[0]).toEqual({
      headCommitSha: SUBMITTED["headCommitSha"],
      contentSha256: CONTENT,
      justification: JUSTIFICATION,
      note: "",
    });
    expect((await within(main()).findByText(/version 6 is in TEST/)).textContent).toContain(
      "Another platform admin promotes it",
    );
  });

  it("says when the draft did not change this notebook", async () => {
    await openEdit([draft({ ...SUBMITTED, versions: [(SUBMITTED["versions"] as Json[])[1]] })]);
    expect(await within(main()).findByText(/The draft did not change this notebook/)).toBeTruthy();
    expect(within(main()).queryByRole("button", { name: "Deploy to TEST…" })).toBeNull();
  });
});

describe("the edit page: the assistant switch", { timeout: 20_000 }, () => {
  it.each([
    ["switched_off", "no platform admin has switched on the connector ai-assistant"],
    ["no_egress", "no route to Anthropic's endpoints (air-gapped)"],
  ])("off (%s): the window says why", async (offReason, why) => {
    await openEdit([draft({ assistant: { enabled: false, offReason } })]);
    const editor = await within(main()).findByRole("region", { name: "Editor" });
    const off = editor.querySelector('[data-assistant="off"]');
    expect(off?.textContent).toContain(why);
    expect(within(main()).getByText("Claude off")).toBeTruthy();
  });

  it("on: sign in with your own account, the bank's organisation only", async () => {
    const { user } = await openEdit([
      draft({ assistant: { enabled: true, offReason: null, organisationRestricted: true } }),
    ]);
    const editor = await within(main()).findByRole("region", { name: "Editor" });
    const on = editor.querySelector('[data-assistant="on"]');
    expect(on?.textContent).toContain("Sign in with your own Claude account");
    expect(on?.textContent).toContain("Only accounts of the bank's Claude organisation");
    expect(within(main()).getByText("Claude on")).toBeTruthy();
    await user.click(within(main()).getByRole("button", { name: "Submit to TEST…" }));
    const dialog = await screen.findByRole("dialog");
    expect(within(dialog).getByRole("checkbox", { name: /Assisted-by: Claude/ })).toHaveProperty(
      "checked",
      true,
    );
  });
});

describe("the edit page: the editor on or off (FT-001)", { timeout: 20_000 }, () => {
  it("on: the editor's frame, as before, and no note about it; the API says it, /editor/ is never probed", async () => {
    serveEditor(true);
    const since = requestedUrls.length;
    await openEdit([draft()]);
    const editor = await within(main()).findByRole("region", { name: "Editor" });
    const frame = await within(editor).findByTitle(/Editor of the draft/);
    expect(frame.tagName).toBe("IFRAME");
    expect(within(main()).getByRole("link", { name: "Open in its own tab ↗" })).toBeTruthy();
    expect(within(main()).queryByText(OFF_TITLE)).toBeNull();
    expect(main().querySelector('[data-editor="off"]')).toBeNull();
    expect(requestedUrls.slice(since).some((url) => url.endsWith(`/api/v1${EDITOR_ACCESS}`))).toBe(
      true,
    );
    expect(editorProbes(since)).toEqual([]);
  });

  it("off: says so with the how-to instead of the frame; the draft's actions stay", async () => {
    serveEditor(false);
    const since = requestedUrls.length;
    await openEdit([draft()]);
    const editor = await within(main()).findByRole("region", { name: "Editor" });
    const off = await within(editor).findByText(OFF_TITLE);
    const note = off.closest('[role="note"]');
    expect(note?.getAttribute("data-editor")).toBe("off");
    expect(note?.textContent).toContain(HOW_TO);
    expect(within(main()).queryByTitle(/Editor of the draft/)).toBeNull();
    expect(main().querySelector("iframe")).toBeNull();
    expect(within(main()).queryByRole("link", { name: "Open in its own tab ↗" })).toBeNull();
    expect(within(main()).getByRole("button", { name: "Submit to TEST…" })).toBeTruthy();
    expect(within(main()).getByRole("button", { name: "Discard draft…" })).toBeTruthy();
    expect(editorProbes(since)).toEqual([]);
  });

  it("off, no draft yet: the note above Open a draft, which still opens one", async () => {
    serveEditor(false);
    serveDrafts();
    const opened = capture("post", DRAFT, 200, draft());
    const { user } = await openEdit([]);
    await within(main()).findByText(OFF_TITLE);
    expect(within(main()).getByText(HOW_TO)).toBeTruthy();
    serveDrafts(draft());
    await user.click(within(main()).getByRole("button", { name: "Open a draft" }));
    await waitFor(() => expect(opened.count()).toBe(1));
    expect(await within(main()).findByRole("button", { name: "Discard draft…" })).toBeTruthy();
    expect(within(main()).getByText(OFF_TITLE)).toBeTruthy();
    expect(within(main()).queryByTitle(/Editor of the draft/)).toBeNull();
  });

  it("unknown (the API failed): an error, never the frame", async () => {
    server.use(http.get(apiUrl(EDITOR_ACCESS), () => json(apiError("internal", "x"), 500)));
    await openEdit([draft()]);
    const editor = await within(main()).findByRole("region", { name: "Editor" });
    expect(await within(editor).findByRole("alert")).toBeTruthy();
    expect(within(main()).queryByTitle(/Editor of the draft/)).toBeNull();
    expect(within(main()).queryByText(OFF_TITLE)).toBeNull();
  });

  it.each([
    [["auditor"], "auditor1"],
    [["soc_lead"], "pfrei"],
  ])("%j never asks whether the editor runs", async (roles, id) => {
    const since = requestedUrls.length;
    await openEdit([draft()], id, roles);
    await within(main()).findByRole("alert");
    expect(requestedUrls.slice(since).some((url) => url.includes(EDITOR_ACCESS))).toBe(false);
  });
});

describe("the edit page: who sees what", { timeout: 20_000 }, () => {
  it.each([
    [["auditor"], "auditor1"],
    [["soc_lead"], "pfrei"],
  ])("%j sees the drafts read only, never the editor", async (roles, id) => {
    await openEdit([draft()], id, roles);
    const alert = await within(main()).findByRole("alert");
    expect(alert.textContent).toContain("Only platform admins edit notebooks");
    const list = within(main()).getByRole("region", { name: "Drafts of Detection" });
    expect(list.textContent).toContain("draft/admin1/detection-2026-11-07");
    expect(within(main()).queryByTitle(/Editor of the draft/)).toBeNull();
    expect(
      within(main())
        .queryAllByRole("button")
        .map((b) => b.textContent),
    ).not.toContain("Open a draft");
  });
});

describe("the editor URL", () => {
  const base = draft() as unknown as NotebookDraft;

  it("is the draft's own folder under the editor's drafts volume", () => {
    expect(editorUrl(base)).toBe(
      "/editor/?folder=%2Fhome%2Fknots%2Fdrafts%2Fadmin1%2Fdetection-2026-11-07%2Fcapabilities%2Fdetection",
    );
  });

  it.each([
    ["another person's folder", "admin2/detection-2026-11-07/capabilities/detection"],
    ["another capability", "admin1/identity-2026-11-07/capabilities/identity"],
    ["a parent folder", "admin1/../../etc"],
    ["more parts", "admin1/detection-2026-11-07/capabilities/detection/tests"],
    ["no day", "admin1/detection-x/capabilities/detection"],
    ["an absolute path", "/etc/passwd"],
  ])("is refused for %s", (_name, workspace) => {
    expect(editorUrl({ ...base, workspace })).toBeUndefined();
  });

  it("is only for an open draft", () => {
    expect(editorUrl({ ...base, state: "submitted" })).toBeUndefined();
    expect(editorUrl({ ...base, workspace: null })).toBeUndefined();
  });
});
