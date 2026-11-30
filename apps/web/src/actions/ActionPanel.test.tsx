import { screen, waitFor, within } from "@testing-library/react";
import { http, HttpResponse } from "msw";
import { describe, expect, it } from "vitest";

import { appCatalogs, type Catalogs } from "../i18n";
import { apiUrl, server } from "../shell/test/server";
import type { ActionDefinition, ActionRun } from "./queries";
import type { SuggestedAction } from "./ActionPanel";
import { CONNECTORS, DISABLE_NO_DRY_RUN, ISOLATE, PURGE, run, SCAN } from "./test/fixtures";
import { description, isDisabled } from "./test/dom";
import { renderPanel } from "./test/renderPanel";

interface SentRun {
  actionId: string;
  params: Record<string, unknown>;
  dryRun: boolean;
  idempotencyKey: string;
}

function serveCatalog(actions: ActionDefinition[]) {
  server.use(
    http.get(apiUrl("/actions"), () => HttpResponse.json(actions)),
    http.get(apiUrl("/connectors"), () => HttpResponse.json(CONNECTORS)),
  );
}

const MAIL_A = "mail:7f3c2a91-4b6e-4d1a-9c55-2e8f0b6d4a13";
const MAIL_B = "mail:c2e95b17-8d3a-4f60-b1e4-7a9d2c5f8e30";

const SUGGEST_ISOLATE: SuggestedAction = {
  actionId: "endpoint.isolate",
  reason: "A device with alerts is not isolated.",
  targetCount: 1,
  preset: { deviceIds: ["device:laptop-zh-0412"] },
};

type User = ReturnType<typeof renderPanel>["user"];

/** Opens an action through "All actions…" and returns once its runner is shown. */
async function openAction(user: User, title: string) {
  await user.click(await screen.findByRole("button", { name: "All actions…" }));
  const catalog = screen.getByRole("dialog", { name: "All actions" });
  await user.click(within(catalog).getByRole("button", { name: new RegExp(`^${title}`) }));
  await screen.findByRole("region", { name: `Run: ${title}` });
}

/** Records every POST and answers like the API: dry runs list targets, runs get `status`. */
function recordRuns(status: ActionRun["status"] = "waiting_for_approval", failFirst = false) {
  const sent: SentRun[] = [];
  let failures = failFirst ? 1 : 0;
  server.use(
    http.post(apiUrl("/tickets/:ticketId/action-runs"), async ({ request }) => {
      const body = (await request.json()) as SentRun;
      sent.push(body);
      if (!body.dryRun && failures > 0) {
        failures -= 1;
        return HttpResponse.json({ code: "unavailable", message: "down" }, { status: 503 });
      }
      const ids = Object.values(body.params).flatMap((v) => (Array.isArray(v) ? v : []));
      const targets = ids.map(String);
      return HttpResponse.json(
        run({
          actionId: body.actionId,
          params: body.params,
          dryRun: body.dryRun,
          targets,
          targetDetails: targets.map((entityId) =>
            entityId === MAIL_A
              ? { entityId, kind: "mail", label: "Invoice 2026-10 (ZIP)", ownerName: "Jana Meier" }
              : { entityId, kind: "mail" as const },
          ),
          status: body.dryRun ? "succeeded" : status,
          idempotencyKey: body.idempotencyKey,
        }),
        { status: 202 },
      );
    }),
  );
  return sent;
}

/** The runner polls a queued dry run once a second. */
const POLLING = { timeout: 15_000 };

const PRESET = { "endpoint.isolate": { deviceIds: ["device:laptop-zh-0412"] } };

describe("suggested actions and the catalog", () => {
  it("shows suggestions as buttons with reason, risk and four-eyes", async () => {
    serveCatalog([ISOLATE, SCAN]);
    renderPanel({ suggestions: [SUGGEST_ISOLATE], showRuns: false });
    const list = await screen.findByRole("list", { name: "Suggested actions" });
    const isolate = within(list).getByRole("button", { name: /^Isolate device/ });
    expect(isolate.textContent).toContain("Isolate deviceHigh riskFour-eyes");
    expect(isolate.textContent).toContain("A device with alerts is not isolated. · 1 target");
    expect(description(isolate)).toBe(
      "Opens the action with its parameters to review. Nothing runs yet.",
    );
    expect(within(list).queryByRole("button", { name: /Run antivirus scan/ })).toBeNull();
  });

  it("says so when nothing is suggested, and keeps the catalog", async () => {
    serveCatalog([ISOLATE]);
    renderPanel({ suggestions: [], showRuns: false });
    expect(await screen.findByText("No suggested actions from the current context.")).toBeTruthy();
    expect(screen.getByRole("button", { name: "All actions…" })).toBeTruthy();
  });

  it("never runs from a suggestion: it opens the runner prefilled", async () => {
    serveCatalog([ISOLATE]);
    const sent = recordRuns();
    const { user } = renderPanel({ suggestions: [SUGGEST_ISOLATE], showRuns: false });
    await user.click(await screen.findByRole("button", { name: /^Isolate device/ }));
    const dialog = screen.getByRole("dialog", { name: "Run: Isolate device" });
    const runner = within(dialog).getByRole("region", { name: "Run: Isolate device" });
    expect(within(runner).getByText(/Suggested because: A device with alerts/)).toBeTruthy();
    expect(
      (within(runner).getByRole("textbox", { name: "Devices" }) as HTMLTextAreaElement).value,
    ).toBe("device:laptop-zh-0412");
    expect(sent).toEqual([]);
  });

  it("lists every action by capability, searchable, and opens the chosen one", async () => {
    serveCatalog([ISOLATE, SCAN, DISABLE_NO_DRY_RUN]);
    const { user } = renderPanel({ showRuns: false });
    const all = await screen.findByRole("button", { name: "All actions…" });
    await user.click(all);
    const dialog = screen.getByRole("dialog", { name: "All actions" });
    expect(
      within(dialog)
        .getAllByRole("heading", { level: 3 })
        .map((h) => h.textContent),
    ).toEqual(["Orchestration", "Identity"]);
    const search = within(dialog).getByRole("searchbox", { name: "Search actions" });
    expect(document.activeElement).toBe(search);
    await user.type(search, "defender");
    expect(within(dialog).getByRole("status").textContent).toBe("2 actions");
    expect(within(dialog).queryByRole("button", { name: /Disable account/ })).toBeNull();
    await user.clear(search);
    await user.type(search, "antivirus{Enter}");
    expect(screen.queryByRole("dialog", { name: "All actions" })).toBeNull();
    const runner = screen.getByRole("dialog", { name: "Run: Run antivirus scan" });
    expect(
      within(runner).getByText("Runs through Microsoft Defender for Endpoint.", { exact: false }),
    ).toBeTruthy();
    await user.keyboard("{Escape}");
    expect(screen.queryByRole("dialog")).toBeNull();
    expect(document.activeElement).toBe(all);
  });

  it("moves through the catalog with the arrow keys", async () => {
    serveCatalog([ISOLATE, SCAN]);
    const { user } = renderPanel({ showRuns: false });
    await user.click(await screen.findByRole("button", { name: "All actions…" }));
    const dialog = screen.getByRole("dialog", { name: "All actions" });
    await user.keyboard("{ArrowDown}");
    expect(document.activeElement?.textContent).toMatch(/^Isolate device/);
    await user.keyboard("{ArrowDown}");
    expect(document.activeElement?.textContent).toMatch(/^Run antivirus scan/);
    await user.keyboard("{ArrowUp}{Enter}");
    expect(within(document.body).getByRole("dialog", { name: "Run: Isolate device" })).toBeTruthy();
    expect(dialog.isConnected).toBe(false);
  });

  it("filters by capability", async () => {
    serveCatalog([ISOLATE, DISABLE_NO_DRY_RUN]);
    const { user } = renderPanel({ capabilities: ["identity"] });
    await user.click(await screen.findByRole("button", { name: "All actions…" }));
    const dialog = screen.getByRole("dialog", { name: "All actions" });
    within(dialog).getByRole("button", { name: /Disable account/ });
    expect(within(dialog).queryByRole("button", { name: /Isolate device/ })).toBeNull();
  });

  it("shows an error with retry when the catalog fails", async () => {
    server.use(http.get(apiUrl("/actions"), () => HttpResponse.json({}, { status: 500 })));
    renderPanel();
    expect((await screen.findByRole("alert")).textContent).toContain(
      "The action catalog could not be loaded.",
    );
  });

  it("says that actions are not for this role on 403", async () => {
    server.use(
      http.get(apiUrl("/actions"), () =>
        HttpResponse.json({ code: "forbidden", message: "x" }, { status: 403 }),
      ),
    );
    renderPanel({ showRuns: false });
    expect(await screen.findByText("Not available for your role.")).toBeTruthy();
    expect(screen.queryByRole("button", { name: "All actions…" })).toBeNull();
  });

  it("shows the ticket's runs with status", async () => {
    renderPanel();
    const runs = await screen.findByRole("region", { name: "Recent runs" });
    expect(await within(runs).findByText("Isolate device")).toBeDefined();
    expect(within(runs).getByText("Succeeded")).toBeDefined();
    expect(within(runs).getByText(/Requested by rkeller/)).toBeDefined();
  });
});

describe("runner clarity", () => {
  it("shows enum params as selects with their default, catalog labels and help", async () => {
    serveCatalog([PURGE]);
    const { user } = renderPanel({ showRuns: false });
    await openAction(user, "Purge mail from mailboxes");
    const runner = screen.getByRole("region", { name: "Run: Purge mail from mailboxes" });
    expect(runner.textContent).toContain("Runs through Microsoft Defender for Office 365.");
    const mails = within(runner).getByRole("textbox", { name: "Mails" });
    expect(description(mails)).toMatch(/whose mailbox each mail is in/);
    const purgeType = within(runner).getByRole("combobox", {
      name: "Purge type",
    }) as HTMLSelectElement;
    expect(purgeType.value).toBe("softDelete");
    expect([...purgeType.options].map((o) => o.textContent)).toEqual([
      "Not set",
      "Soft delete (recoverable)",
      "Hard delete (permanent)",
    ]);
  });

  it("lists dry-run targets with their names and mailbox owners; a changed select invalidates them", async () => {
    serveCatalog([PURGE]);
    const sent = recordRuns();
    const { user } = renderPanel({
      showRuns: false,
      presetParams: { "mail.purge": { messageIds: [MAIL_A, MAIL_B] } },
    });
    await openAction(user, "Purge mail from mailboxes");
    const runner = screen.getByRole("region", { name: "Run: Purge mail from mailboxes" });
    await user.click(within(runner).getByRole("button", { name: "Preview targets (dry run)" }));
    const preview = await within(runner).findByRole("region", { name: "Dry-run preview" });
    const items = within(preview).getAllByRole("listitem");
    expect(items.map((item) => item.textContent)).toEqual([
      `Invoice 2026-10 (ZIP)Mailbox of Jana Meier${MAIL_A}`,
      MAIL_B,
    ]);
    await user.click(
      await within(runner).findByRole("checkbox", { name: /I reviewed the 2 targets/ }),
    );
    await user.selectOptions(
      within(runner).getByRole("combobox", { name: "Purge type" }),
      "hardDelete",
    );
    expect(within(runner).queryByRole("checkbox")).toBeNull();
    expect(isDisabled(within(runner).getByRole("button", { name: "Request approval" }))).toBe(true);
    expect(sent.filter((body) => !body.dryRun)).toEqual([]);
  });

  it("asks to choose a required enum without a default", async () => {
    serveCatalog([
      {
        ...SCAN,
        id: "endpoint.block_ioc",
        title: "Block indicator",
        paramsSchema: {
          type: "object",
          properties: {
            indicatorType: { type: "string", enum: ["IpAddress", "DomainName"] },
          },
          required: ["indicatorType"],
        },
      },
    ]);
    const sent = recordRuns("queued");
    const { user } = renderPanel({ showRuns: false });
    await openAction(user, "Block indicator");
    const runner = screen.getByRole("region", { name: "Run: Block indicator" });
    const select = within(runner).getByRole("combobox", {
      name: "Indicator type",
    }) as HTMLSelectElement;
    expect(select.value).toBe("");
    expect(select.options[0]?.textContent).toBe("Choose…");
    await user.click(within(runner).getByRole("button", { name: "Run action" }));
    expect(select.getAttribute("aria-invalid")).toBe("true");
    expect(sent).toEqual([]);
    await user.selectOptions(select, "IpAddress");
    await user.click(within(runner).getByRole("button", { name: "Run action" }));
    await within(runner).findByText("The run is queued.");
    expect(sent[0]?.params).toEqual({ indicatorType: "IpAddress" });
  });
});

describe("high risk actions", () => {
  it("cannot run with one click: needs a dry-run review and explicit confirmation", async () => {
    serveCatalog([ISOLATE]);
    const sent = recordRuns();
    const { user } = renderPanel({ presetParams: PRESET });

    await openAction(user, "Isolate device");
    const runner = screen.getByRole("region", { name: "Run: Isolate device" });
    expect(document.activeElement).toBe(
      within(runner).getByRole("heading", { name: "Run: Isolate device" }),
    );
    const submit = within(runner).getByRole("button", { name: "Request approval" });
    expect(isDisabled(submit)).toBe(true);
    expect(description(submit)).toMatch("Run a dry-run preview first.");
    await user.click(submit);
    expect(sent).toEqual([]);

    const dryRunThatExecutesNothing = within(runner).getByRole("button", {
      name: "Preview targets (dry run)",
    });
    await user.click(dryRunThatExecutesNothing);
    const preview = await within(runner).findByRole("region", { name: "Dry-run preview" });
    expect(preview.textContent).toContain("The run would affect 1 target:");
    expect(within(preview).getByText("device:laptop-zh-0412")).toBeDefined();
    expect(sent).toHaveLength(1);
    expect(sent[0]).toMatchObject({ dryRun: true, params: PRESET["endpoint.isolate"] });
    expect(isDisabled(submit)).toBe(true);
    expect(description(submit)).toMatch("Confirm that you reviewed the targets.");

    const explicitConfirmation = within(runner).getByRole("checkbox", {
      name: "I reviewed the 1 target above and want to run this action.",
    });
    await user.click(explicitConfirmation);
    expect(isDisabled(submit)).toBe(false);
    await user.click(submit);
    expect((await within(runner).findByRole("status")).textContent).toContain(
      "Approval requested. The action runs after another person approves it.",
    );
    expect(sent).toHaveLength(2);
    expect(sent[1]).toMatchObject({ dryRun: false, params: PRESET["endpoint.isolate"] });
    expect(sent[1]?.idempotencyKey).not.toBe(sent[0]?.idempotencyKey);
  });

  it("invalidates the preview and the confirmation when params change", async () => {
    serveCatalog([ISOLATE]);
    const sent = recordRuns();
    const { user } = renderPanel({ presetParams: PRESET });
    await openAction(user, "Isolate device");
    const runner = screen.getByRole("region", { name: "Run: Isolate device" });
    await user.click(within(runner).getByRole("button", { name: "Preview targets (dry run)" }));
    await user.click(await within(runner).findByRole("checkbox"));

    await user.type(
      within(runner).getByRole("textbox", { name: "Devices" }),
      "\ndevice:srv-fin-01",
    );
    const submit = within(runner).getByRole("button", { name: "Request approval" });
    expect(isDisabled(submit)).toBe(true);
    expect(within(runner).queryByRole("checkbox")).toBeNull();
    expect(
      within(runner).getAllByText(/The parameters changed after the preview/),
    ).not.toHaveLength(0);
    await user.click(submit);
    expect(sent.filter((body) => !body.dryRun)).toEqual([]);
  });

  it("cannot be started at all without dry-run support", async () => {
    serveCatalog([DISABLE_NO_DRY_RUN]);
    const sent = recordRuns();
    const { user } = renderPanel();
    await openAction(user, "Disable account");
    const runner = screen.getByRole("region", { name: "Run: Disable account" });
    await user.type(within(runner).getByRole("textbox", { name: "User" }), "user:jdoe");
    const submit = within(runner).getByRole("button", { name: "Request approval" });
    expect(isDisabled(submit)).toBe(true);
    expect(description(submit)).toMatch(/has no dry-run preview/);
    expect(within(runner).queryByRole("button", { name: /Preview/ })).toBeNull();
    await user.keyboard("{Enter}");
    expect(sent).toEqual([]);
  });

  it("refuses to run when the dry run finds no targets", async () => {
    serveCatalog([ISOLATE]);
    server.use(
      http.post(apiUrl("/tickets/:ticketId/action-runs"), () =>
        HttpResponse.json(run({ dryRun: true, targets: [] }), { status: 202 }),
      ),
    );
    const { user } = renderPanel({ presetParams: PRESET });
    await openAction(user, "Isolate device");
    const runner = screen.getByRole("region", { name: "Run: Isolate device" });
    await user.click(within(runner).getByRole("button", { name: "Preview targets (dry run)" }));
    expect(await within(runner).findAllByText(/found no targets/)).not.toHaveLength(0);
    expect(within(runner).queryByRole("checkbox")).toBeNull();
    expect(isDisabled(within(runner).getByRole("button", { name: "Request approval" }))).toBe(true);
  });

  it("reports a failed dry run and executes nothing", async () => {
    serveCatalog([ISOLATE]);
    server.use(
      http.post(apiUrl("/tickets/:ticketId/action-runs"), () =>
        HttpResponse.json({ code: "connector_down", message: "x" }, { status: 503 }),
      ),
    );
    const { user } = renderPanel({ presetParams: PRESET });
    await openAction(user, "Isolate device");
    const runner = screen.getByRole("region", { name: "Run: Isolate device" });
    await user.click(within(runner).getByRole("button", { name: "Preview targets (dry run)" }));
    expect(
      await within(runner).findByText("The dry run failed. Nothing was executed."),
    ).toBeDefined();
    expect(isDisabled(within(runner).getByRole("button", { name: "Request approval" }))).toBe(true);
  });

  it(
    "keeps the run locked while the dry run is queued, and after it failed at the connector",
    POLLING,
    async () => {
      serveCatalog([ISOLATE]);
      const acceptedForTheWorker = run({
        id: "00000000-0000-4000-8000-0000000000d1",
        dryRun: true,
        targets: ["device:laptop-zh-0412"],
        status: "queued",
      });
      let polls = 0;
      const sent: SentRun[] = [];
      server.use(
        http.post(apiUrl("/tickets/:ticketId/action-runs"), async ({ request }) => {
          sent.push((await request.json()) as SentRun);
          return HttpResponse.json(acceptedForTheWorker, { status: 202 });
        }),
        http.get(apiUrl("/action-runs/:runId"), () => {
          polls += 1;
          return HttpResponse.json(
            polls < 2
              ? acceptedForTheWorker
              : { ...acceptedForTheWorker, status: "failed", result: { error: "HTTP 404" } },
          );
        }),
      );
      const { user } = renderPanel({ presetParams: PRESET });
      await openAction(user, "Isolate device");
      const runner = screen.getByRole("region", { name: "Run: Isolate device" });
      await user.click(within(runner).getByRole("button", { name: "Preview targets (dry run)" }));
      await within(runner).findByRole("region", { name: "Dry-run preview" });
      const submit = within(runner).getByRole("button", { name: "Request approval" });
      expect(isDisabled(submit)).toBe(true);
      expect(description(submit)).toMatch(/Waiting for the connector/);
      expect(within(runner).queryByRole("checkbox")).toBeNull();

      expect(
        await within(runner).findAllByText(
          /The dry run failed at the connector/,
          {},
          { timeout: 5000 },
        ),
      ).not.toHaveLength(0);
      expect(isDisabled(within(runner).getByRole("button", { name: "Request approval" }))).toBe(
        true,
      );
      expect(within(runner).queryByRole("checkbox")).toBeNull();
      await user.keyboard("{Enter}");
      expect(sent.filter((body) => !body.dryRun)).toEqual([]);
    },
  );

  it("unlocks the confirmation once the queued dry run succeeded", POLLING, async () => {
    serveCatalog([ISOLATE]);
    const queued = run({
      id: "00000000-0000-4000-8000-0000000000d2",
      dryRun: true,
      targets: ["device:laptop-zh-0412"],
      status: "queued",
    });
    server.use(
      http.post(apiUrl("/tickets/:ticketId/action-runs"), () =>
        HttpResponse.json(queued, { status: 202 }),
      ),
      http.get(apiUrl("/action-runs/:runId"), () =>
        HttpResponse.json({ ...queued, status: "succeeded" }),
      ),
    );
    const { user } = renderPanel({ presetParams: PRESET });
    await openAction(user, "Isolate device");
    const runner = screen.getByRole("region", { name: "Run: Isolate device" });
    await user.click(within(runner).getByRole("button", { name: "Preview targets (dry run)" }));
    await user.click(
      await within(runner).findByRole("checkbox", { name: /I reviewed/ }, { timeout: 5000 }),
    );
    expect(isDisabled(within(runner).getByRole("button", { name: "Request approval" }))).toBe(
      false,
    );
  });

  it("validates required params before the dry run", async () => {
    serveCatalog([ISOLATE]);
    const sent = recordRuns();
    const { user } = renderPanel();
    await openAction(user, "Isolate device");
    const runner = screen.getByRole("region", { name: "Run: Isolate device" });
    await user.click(within(runner).getByRole("button", { name: "Preview targets (dry run)" }));
    const field = within(runner).getByRole("textbox", { name: "Devices" });
    expect(field.getAttribute("aria-invalid")).toBe("true");
    expect(description(field)).toMatch(
      "Device entity IDs such as device:laptop-zh-0412, one per line. This field is required.",
    );
    expect(sent).toEqual([]);
  });
});

describe("low risk actions", () => {
  it("run directly without approval inside the blast-radius limit", async () => {
    serveCatalog([SCAN]);
    const sent = recordRuns("queued");
    const { user } = renderPanel({
      presetParams: { "endpoint.scan": { deviceIds: ["device:a"] } },
    });
    await openAction(user, "Run antivirus scan");
    const runner = screen.getByRole("region", { name: "Run: Run antivirus scan" });
    expect(within(runner).queryByText(/Four-eyes/)).toBeNull();
    await user.click(within(runner).getByRole("checkbox", { name: "Full scan" }));
    await user.click(within(runner).getByRole("button", { name: "Run action" }));
    expect((await within(runner).findByRole("status")).textContent).toContain("The run is queued.");
    expect(sent).toEqual([
      expect.objectContaining({
        actionId: "endpoint.scan",
        dryRun: false,
        params: { deviceIds: ["device:a"], full: true },
      }),
    ]);
  });

  it("become an approval request above the blast-radius limit", async () => {
    serveCatalog([SCAN]);
    recordRuns();
    const { user } = renderPanel({
      presetParams: { "endpoint.scan": { deviceIds: ["device:a", "device:b", "device:c"] } },
    });
    await openAction(user, "Run antivirus scan");
    const runner = screen.getByRole("region", { name: "Run: Run antivirus scan" });
    await user.click(within(runner).getByRole("button", { name: "Preview targets (dry run)" }));
    expect(
      await within(runner).findByText(/3 targets exceed the limit of 2 per run/),
    ).toBeDefined();
    expect(isDisabled(within(runner).getByRole("button", { name: "Request approval" }))).toBe(
      false,
    );
  });

  it("reuses the idempotency key when the same run is retried", async () => {
    serveCatalog([SCAN]);
    const sent = recordRuns("queued", true);
    const { user } = renderPanel({
      presetParams: { "endpoint.scan": { deviceIds: ["device:a"] } },
    });
    await openAction(user, "Run antivirus scan");
    const runner = screen.getByRole("region", { name: "Run: Run antivirus scan" });
    await user.click(within(runner).getByRole("button", { name: "Run action" }));
    expect((await within(runner).findByRole("alert")).textContent).toContain(
      "The action could not be sent. Try again; it will not run twice.",
    );
    await user.click(within(runner).getByRole("button", { name: "Run action" }));
    await within(runner).findByText("The run is queued.");
    expect(sent).toHaveLength(2);
    expect(sent[1]?.idempotencyKey).toBe(sent[0]?.idempotencyKey);
  });
});

describe("keyboard", () => {
  it("opens with Enter, keeps focus inside, closes with Escape and returns focus", async () => {
    serveCatalog([ISOLATE]);
    const { user } = renderPanel({ suggestions: [SUGGEST_ISOLATE], showRuns: false });
    const button = await screen.findByRole("button", { name: /^Isolate device/ });
    button.focus();
    await user.keyboard("{Enter}");
    expect(button.getAttribute("aria-expanded")).toBe("true");
    const runner = screen.getByRole("region", { name: "Run: Isolate device" });
    expect(button.getAttribute("aria-controls")).toBe(runner.id);
    expect(document.activeElement).toBe(
      within(runner).getByRole("heading", { name: "Run: Isolate device" }),
    );
    await user.tab();
    expect(document.activeElement).toBe(within(runner).getByRole("textbox", { name: "Devices" }));
    const dialog = screen.getByRole("dialog", { name: "Run: Isolate device" });
    for (let i = 0; i < 8; i += 1) {
      await user.tab();
      expect(dialog.contains(document.activeElement)).toBe(true);
    }
    await user.keyboard("{Escape}");
    expect(screen.queryByRole("region", { name: "Run: Isolate device" })).toBeNull();
    expect(document.activeElement).toBe(button);
  });
});

describe("i18n", () => {
  it("renders only catalog text (marked) or API data", async () => {
    serveCatalog([ISOLATE]);
    recordRuns();
    const base = appCatalogs();
    const marked: Catalogs = {
      ...base,
      en: Object.fromEntries(Object.entries(base.en).map(([key, text]) => [key, `⟦${text}⟧`])),
    };
    const { user, container } = renderPanel(
      { presetParams: PRESET, suggestions: [{ ...SUGGEST_ISOLATE, reason: "⟦reason⟧" }] },
      { catalogs: marked },
    );
    await user.click(await screen.findByRole("button", { name: /^Isolate device/ }));
    await user.click(screen.getByRole("button", { name: /Preview targets/ }));
    await screen.findByRole("checkbox");
    await waitFor(() => expect(screen.getAllByText("Isolate device").length).toBeGreaterThan(1));

    const apiData = new Set([
      "SEC-INC-48213",
      "Isolate device",
      "device:laptop-zh-0412",
      "Microsoft Defender for Endpoint",
      "·",
      ",",
    ]);
    const walker = document.createTreeWalker(container, NodeFilter.SHOW_TEXT);
    const offenders: string[] = [];
    for (let node = walker.nextNode(); node !== null; node = walker.nextNode()) {
      const text = node.textContent?.trim() ?? "";
      if (text !== "" && !text.includes("⟦") && !apiData.has(text) && !/^\w{3} \d/.test(text)) {
        offenders.push(text);
      }
    }
    expect(offenders).toEqual([]);
  });
});
