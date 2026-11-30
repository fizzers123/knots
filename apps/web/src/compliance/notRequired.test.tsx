import { screen, within } from "@testing-library/react";
import { http, HttpResponse } from "msw";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { createTranslator } from "../i18n";
import { appCatalogs } from "../i18n/registry";
import { apiUrl, server } from "../shell/test/server";
import { renderApp } from "../shell/test/render";
import type { Obligation } from "./queries";
import { reportingSummary } from "./summary";

/**
 * AN-059: a data-subject clock that needs no notice shows as "Not required", with the
 * decision or its ground, the DPO who signed it off and when; never as a countdown, never as
 * overdue, never hidden. The ticket header's summary skips it.
 */
const NOW = "2026-11-05T08:00:00Z";
const t = createTranslator(appCatalogs(), "en", { strict: true });

const DISPENSED = {
  subjectInformation: "dispensed",
  ground: "public_announcement",
  revision: 2,
  decidedBy: "dpo-ch-2",
  decidedAt: "2026-10-27T10:00:00Z",
};
const NOT_NEEDED = { ...DISPENSED, subjectInformation: "no", ground: undefined };

const DEADLINES = [
  {
    ticketId: "SEC-PDB-48301",
    regimeId: "fadp-art24",
    ruleId: "subjects",
    dueAt: "2026-10-30T12:00:00Z",
    kind: "target",
    notRequired: DISPENSED,
  },
  {
    ticketId: "SEC-PDB-48302",
    regimeId: "gdpr-art34",
    ruleId: "communication",
    dueAt: "2026-10-29T12:00:00Z",
    kind: "target",
    notRequired: NOT_NEEDED,
  },
  {
    ticketId: "SEC-INC-48213",
    regimeId: "finma",
    ruleId: "full",
    dueAt: "2026-11-06T07:42:00Z",
  },
];

beforeEach(() => {
  vi.useFakeTimers({ toFake: ["Date", "setInterval", "clearInterval"] });
  vi.setSystemTime(new Date(NOW));
  server.use(http.get(apiUrl("/reporting/deadlines"), () => HttpResponse.json(DEADLINES)));
});

afterEach(() => {
  vi.useRealTimers();
});

describe("a clock that needs no notice", () => {
  it("is not required on the Reporting deadlines page, after the open clocks", async () => {
    await renderApp("/compliance/reporting");
    const table = await screen.findByRole("table", {
      name: "Reporting deadlines across work items",
    });
    const ids = within(table)
      .getAllByRole("row")
      .slice(1)
      .map((row) => within(row).getByRole("rowheader").textContent);
    expect(ids).toEqual(["SEC-INC-48213", "SEC-PDB-48302", "SEC-PDB-48301"]);
    const dispensed = within(table).getByRole("row", { name: /SEC-PDB-48301/ });
    expect(dispensed.querySelector("[data-clock]")?.getAttribute("data-clock")).toBe(
      "not_required",
    );
    expect(dispensed.textContent).toContain("Not required");
    expect(dispensed.textContent).toContain(
      "Notice dispensed with: a public announcement informs equally well",
    );
    expect(dispensed.textContent).toContain("signed off by");
    expect(dispensed.textContent).toContain("(revision 2)");
    expect(dispensed.textContent).not.toMatch(/Overdue/);
    const notNeeded = within(table).getByRole("row", { name: /SEC-PDB-48302/ });
    expect(notNeeded.textContent).toContain("No notice to the persons concerned is needed");
    expect(notNeeded.textContent).not.toMatch(/Overdue/);
  });

  it("is not required in Home's Reporting clocks, never overdue", async () => {
    await renderApp("/");
    const region = await screen.findByRole("region", { name: "Reporting clocks" });
    const list = await within(region).findByRole("list", {
      name: "Reporting deadlines, the next first",
    });
    const items = within(list).getAllByRole("listitem");
    expect(items[0]?.textContent).toContain("SEC-INC-48213");
    const dispensed = items.find((i) => i.textContent?.includes("SEC-PDB-48301"));
    expect(dispensed?.textContent).toContain("Not required");
    expect(dispensed?.textContent).not.toMatch(/Overdue|Breached/i);
  });

  it("is skipped by the ticket's reporting summary", () => {
    const obligation = {
      ticketId: "SEC-PDB-48301",
      regimeId: "fadp-art24",
      assessment: { status: "applies" },
      deadlines: [
        { ruleId: "report", dueAt: "2026-10-30T07:42:00Z", metAt: "2026-10-28T09:00:00Z" },
        { ruleId: "subjects", dueAt: "2026-10-30T12:00:00Z", notRequired: DISPENSED },
      ],
      submissions: [],
    } as unknown as Obligation;
    const summary = reportingSummary([obligation], [], Date.parse(NOW), t);
    expect(summary).toMatchObject({ kind: "none", urgent: false });
  });
});
