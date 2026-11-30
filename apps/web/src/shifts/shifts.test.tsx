import { screen, within } from "@testing-library/react";
import { http, HttpResponse } from "msw";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import {
  apiError,
  capture,
  FORM_TYPING_TIMEOUT_MS,
  serveMe,
  useFixedClock,
} from "../findings/test/helpers";
import { apiUrl, server } from "../shell/test/server";
import { renderApp } from "../shell/test/render";

/**
 * The shift handover page: list per team, server-sanitized notes rendered through the
 * client sanitizer, open items, acknowledge (hidden for the author), writing a handover
 * with a server preview, and error states, against MSW with a fixed clock.
 */
const HANDOVER = {
  id: "c1e3a5f7-9b1d-4f3a-8c5e-7a9b1d3f5e7a",
  team: "soc-l2",
  shiftStart: "2026-10-29T22:00:00Z",
  shiftEnd: "2026-10-30T06:00:00Z",
  author: "avogel",
  notesMd: "Quiet night. **Watch** the VPN password spray.",
  html: '<p>Quiet night. <strong>Watch</strong> the VPN password spray.</p><script>document.documentElement.dataset.pwned="1"</script><img src=x onerror="document.documentElement.dataset.pwned=1">',
  openItems: [
    { ticketId: "SEC-INC-48213", kind: "open_case", note: "Contained. FINMA assessment due." },
    { ticketId: "SEC-INC-48240", kind: "watch_item", note: "" },
    { ticketId: "SEC-INC-48241", kind: "decision", note: "Keep VPN geo-block." },
  ],
  acknowledgedBy: null,
  acknowledgedAt: null,
  createdAt: "2026-10-30T05:55:00Z",
};

function serveHandovers(items: Record<string, unknown>[] = [HANDOVER]) {
  const teams: (string | null)[] = [];
  server.use(
    http.get(apiUrl("/shift-handovers"), ({ request }) => {
      teams.push(new URL(request.url).searchParams.get("team"));
      return HttpResponse.json({ items, nextCursor: null });
    }),
  );
  return teams;
}

async function openPage(roles = ["analyst_l1"], id = "rkeller") {
  serveMe(roles, ["soc-l2"], id);
  const rendered = await renderApp("/shift-handovers");
  await screen.findByRole("heading", { level: 1, name: "Shift handovers" });
  return rendered;
}

beforeEach(useFixedClock);
afterEach(() => {
  vi.useRealTimers();
  delete document.documentElement.dataset.pwned;
});

describe("shift handover page", { timeout: FORM_TYPING_TIMEOUT_MS }, () => {
  it("lists the team's handovers with sanitized notes and open items", async () => {
    const teams = serveHandovers();
    await openPage();
    const card = await screen.findByRole("article");
    expect(teams).toContain("soc-l2");
    expect(within(card).getByText("Watch", { selector: "strong" })).toBeTruthy();
    expect(card.querySelector("script, img")).toBeNull();
    expect(document.documentElement.dataset.pwned).toBeUndefined();
    expect(within(card).getByRole("heading", { level: 4, name: "Open cases" })).toBeTruthy();
    expect(within(card).getByRole("link", { name: "SEC-INC-48213" })).toBeTruthy();
    expect(within(card).getByRole("heading", { level: 4, name: "Watch items" })).toBeTruthy();
    expect(within(card).getByRole("heading", { level: 4, name: "Decisions" })).toBeTruthy();
    expect(within(card).getByText("Keep VPN geo-block.")).toBeTruthy();
    expect(within(card).getByText("Not acknowledged yet")).toBeTruthy();
  });

  it("opens a SOC lead on their own team, not the first team by name", async () => {
    const teams = serveHandovers();
    server.use(
      http.get(apiUrl("/assignment-groups"), () =>
        HttpResponse.json([
          { id: "iam", name: "IAM", capability: "identity", topic: "identity", members: [] },
          {
            id: "soc-l2",
            name: "SOC L2",
            capability: "detection",
            topic: "detection_response",
            members: ["pfrei"],
          },
        ]),
      ),
    );
    await openPage(["soc_lead", "analyst_l2"], "pfrei");
    const picker = await screen.findByRole("combobox", { name: "Team" });
    expect((picker as HTMLSelectElement).value).toBe("soc-l2");
    await screen.findByRole("article");
    expect(teams).toEqual(["soc-l2"]);
  });

  it("acknowledges a handover of the team", async () => {
    serveHandovers();
    const ack = capture("post", `/shift-handovers/${HANDOVER.id}/acknowledgement`, 200, {
      ...HANDOVER,
      acknowledgedBy: "rkeller",
      acknowledgedAt: "2026-10-30T05:10:00Z",
    });
    const { user } = await openPage();
    const card = await screen.findByRole("article");
    await user.click(await within(card).findByRole("button", { name: "Acknowledge handover" }));
    expect((await within(card).findByRole("status")).textContent).toBe("Handover acknowledged.");
    expect(ack.count()).toBe(1);
  });

  it("hides acknowledge for the author", async () => {
    serveHandovers();
    await openPage(["analyst_l1"], "avogel");
    const card = await screen.findByRole("article");
    expect(
      await within(card).findByText(
        "You wrote this handover; someone from the next shift acknowledges it.",
      ),
    ).toBeTruthy();
    expect(within(card).queryByRole("button", { name: "Acknowledge handover" })).toBeNull();
  });

  it("hides acknowledge for an auditor and once acknowledged", async () => {
    serveHandovers([
      HANDOVER,
      {
        ...HANDOVER,
        id: "d2f4b6a8-0c2e-4a4b-9d6f-8b0c2e4a6f8b",
        acknowledgedBy: "msteiner",
        acknowledgedAt: "2026-10-29T06:10:00Z",
      },
    ]);
    await openPage(["auditor"]);
    const cards = await screen.findAllByRole("article");
    expect(cards).toHaveLength(2);
    expect(screen.queryByRole("button", { name: "Acknowledge handover" })).toBeNull();
    expect(screen.queryByRole("button", { name: "Write handover" })).toBeNull();
    expect(within(cards[1] as HTMLElement).getByRole("link", { name: "msteiner" })).toBeTruthy();
  });

  it("explains 409 already_acknowledged", async () => {
    serveHandovers();
    capture(
      "post",
      `/shift-handovers/${HANDOVER.id}/acknowledgement`,
      409,
      apiError("already_acknowledged", "x"),
    );
    const { user } = await openPage();
    const card = await screen.findByRole("article");
    await user.click(await within(card).findByRole("button", { name: "Acknowledge handover" }));
    expect((await within(card).findByRole("alert")).textContent).toBe(
      "Someone has already acknowledged this handover. The list was reloaded.",
    );
  });

  it("writes a handover with a server preview and shows the open cases picked", async () => {
    serveHandovers([]);
    server.use(
      http.post(apiUrl("/markdown/preview"), () =>
        HttpResponse.json({ html: "<p><strong>Watch</strong> the spray</p><script>x()</script>" }),
      ),
    );
    const create = capture("post", "/shift-handovers", 201, {
      ...HANDOVER,
      author: "rkeller",
      openItems: [
        { ticketId: "SEC-INC-48213", kind: "open_case", note: "Contained. FINMA assessment due." },
        { ticketId: "SEC-INC-48240", kind: "watch_item", note: "VPN spray" },
      ],
    });
    const { user } = await openPage();
    expect(await screen.findByText("No shift handovers for this team yet.")).toBeTruthy();
    await user.click(screen.getByRole("button", { name: "Write handover" }));
    const form = screen.getByRole("region", { name: "New handover" });
    expect(within(form).getByText(/KNOTS adds the team's open cases automatically/)).toBeTruthy();

    await user.click(within(form).getByRole("button", { name: "Publish handover" }));
    expect(within(form).getByText("Write the handover notes.")).toBeTruthy();
    expect(create.count()).toBe(0);

    await user.type(
      within(form).getByRole("textbox", { name: "Handover notes" }),
      "**Watch** the spray",
    );
    await user.click(within(form).getByRole("tab", { name: "Preview" }));
    const preview = within(form).getByRole("tabpanel", { name: "Preview" });
    expect(await within(preview).findByText("Watch", { selector: "strong" })).toBeTruthy();
    expect(preview.querySelector("script")).toBeNull();
    await user.click(within(form).getByRole("tab", { name: "Write" }));

    await user.click(within(form).getByRole("button", { name: "Add watch item or decision" }));
    const item = within(form).getByRole("group", { name: "Item 1" });
    await user.type(within(item).getByLabelText("Work item ID"), "sec-inc-48240");
    await user.type(within(item).getByLabelText("Note (optional)"), "VPN spray");
    await user.click(within(form).getByRole("button", { name: "Publish handover" }));

    const status = await within(form).findByRole("status");
    expect(status.textContent).toContain("KNOTS added 1 open case automatically.");
    expect(within(status).getByRole("link", { name: "SEC-INC-48213" })).toBeTruthy();
    expect(create.bodies).toEqual([
      {
        team: "soc-l2",
        shiftStart: "2026-10-29T21:00:00.000Z",
        shiftEnd: "2026-10-30T05:00:00.000Z",
        notesMd: "**Watch** the spray",
        openItems: [{ ticketId: "SEC-INC-48240", kind: "watch_item", note: "VPN spray" }],
      },
    ]);
  });

  it("refuses a shift longer than 24 hours before sending", async () => {
    serveHandovers([]);
    const create = capture("post", "/shift-handovers", 201, HANDOVER);
    const { user } = await openPage();
    await user.click(await screen.findByRole("button", { name: "Write handover" }));
    const form = screen.getByRole("region", { name: "New handover" });
    const start = within(form).getByLabelText("Shift start");
    await user.clear(start);
    await user.type(start, "2026-10-28T06:00");
    await user.type(within(form).getByRole("textbox", { name: "Handover notes" }), "Notes");
    await user.click(within(form).getByRole("button", { name: "Publish handover" }));
    expect(within(form).getByText(/last at most 24 hours/)).toBeTruthy();
    expect(create.count()).toBe(0);
  });

  it("explains a 422 from the server", async () => {
    serveHandovers([]);
    capture("post", "/shift-handovers", 422, apiError("validation_failed", "x"));
    const { user } = await openPage();
    await user.click(await screen.findByRole("button", { name: "Write handover" }));
    const form = screen.getByRole("region", { name: "New handover" });
    await user.type(within(form).getByRole("textbox", { name: "Handover notes" }), "Notes");
    await user.click(within(form).getByRole("button", { name: "Publish handover" }));
    expect((await within(form).findByRole("alert")).textContent).toBe(
      "KNOTS rejected the handover. Check the shift times and that you can read every work item.",
    );
  });

  it("tells employees and platform admins they have no access", async () => {
    await openPage(["employee"]);
    expect((await screen.findByRole("alert")).textContent).toBe(
      "Your role has no access to shift handovers.",
    );
  });
});
