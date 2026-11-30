import { createHash } from "node:crypto";

import { fireEvent, screen, waitFor, within } from "@testing-library/react";
import { http, HttpResponse } from "msw";
import { describe, expect, it } from "vitest";

import { apiError, serveMe } from "../findings/test/helpers";
import { apiUrl, server } from "../shell/test/server";
import { renderApp } from "../shell/test/render";
import { MASK, REGIMES, SECRET, VOCABULARIES } from "./test/fixtures";

function entry(ticketId: string, overrides: Record<string, unknown> = {}) {
  return {
    ticketId,
    controllerId: "example-privatbank-ag",
    state: "closed",
    classification: "confidential",
    discoveredAt: "2026-10-27T07:42:00Z",
    createdAt: "2026-10-27T08:00:00Z",
    closedAt: null,
    breachTypes: ["confidentiality"],
    dataCategories: ["contact"],
    subjectCategories: ["clients"],
    subjectsApprox: { min: 1, max: 1, estimate: false },
    recordsApprox: { min: 1, max: 1, estimate: false },
    dataProtected: "none",
    riskRating: "high",
    rationaleMd: "Documented.",
    signedOffBy: "dpo-ch-2",
    signedOffAt: "2026-10-27T10:00:00Z",
    obligations: [],
    notices: [],
    documentationComplete: true,
    title: `Breach ${ticketId}`,
    parentId: null,
    missingParts: [],
    ...overrides,
  };
}

const REPORTED = entry("SEC-PDB-48301", {
  obligations: [
    {
      regimeId: "fadp-art24",
      status: "applies",
      deadlines: [
        {
          ruleId: "report",
          kind: "target",
          dueAt: "2026-10-30T07:42:00Z",
          metAt: "2026-10-28T09:00:00Z",
          late: false,
        },
      ],
      submissions: [
        {
          ruleId: "report",
          submittedAt: "2026-10-28T09:00:00Z",
          authorityReference: "FDPIC-DEMO-1",
        },
      ],
    },
  ],
});
const UNREPORTED = entry("SEC-PDB-48302", {
  riskRating: "unlikely",
  discoveredAt: "2025-03-02T10:00:00Z",
});
const LATE = entry("SEC-PDB-48303", {
  controllerId: "eu-subsidiary",
  classification: "cid",
  title: MASK,
  maskedFields: ["title", "obligations.deadlines.delayReason"],
  riskRating: null,
  documentationComplete: false,
  missingParts: ["measures"],
  obligations: [
    {
      regimeId: "gdpr-art33",
      status: "applies",
      deadlines: [
        {
          ruleId: "notification",
          dueAt: "2026-10-30T07:42:00Z",
          metAt: "2026-10-30T09:00:00Z",
          kind: "statutory",
          late: true,
          delayReason: MASK,
        },
      ],
      submissions: [
        {
          ruleId: "notification",
          submittedAt: "2026-10-30T09:00:00Z",
          authorityReference: "CNPD-DEMO-1",
        },
      ],
    },
  ],
});

function serveRegister(items: unknown[], status = 200) {
  const seen: string[] = [];
  server.use(
    http.get(apiUrl("/breaches/vocabularies"), () => HttpResponse.json(VOCABULARIES)),
    http.get(apiUrl("/reporting/regimes"), () => HttpResponse.json(REGIMES)),
    http.get(apiUrl("/breaches/register"), ({ request }) => {
      seen.push(new URL(request.url).search);
      if (status !== 200) return HttpResponse.json(apiError("not_found", SECRET), { status });
      return HttpResponse.json({ items, nextCursor: null });
    }),
  );
  return seen;
}

async function openRegister() {
  const rendered = await renderApp("/breaches/register");
  await screen.findByRole("heading", { level: 1, name: "Breach register" });
  return rendered;
}

function rows(): string[] {
  return [...document.querySelectorAll("tr[data-breach]")].map(
    (r) => r.getAttribute("data-breach") ?? "",
  );
}

describe("the breach register", () => {
  it("lists every breach, reported or not, and asks the API for every filter", async () => {
    serveMe(["approver"], ["dpo-ch", "dpo-eu"], "dpo-ch-2");
    const seen = serveRegister([REPORTED, UNREPORTED, LATE]);
    const { user } = await openRegister();
    await waitFor(() =>
      expect(rows()).toEqual(["SEC-PDB-48301", "SEC-PDB-48302", "SEC-PDB-48303"]),
    );
    expect(seen[0]).toBe("?limit=50");
    const last = () => new URLSearchParams(seen[seen.length - 1]);
    await user.selectOptions(screen.getByLabelText("Reported"), "no");
    await waitFor(() => expect(last().get("reported")).toBe("false"));
    await user.selectOptions(screen.getByLabelText("Risk rating"), "none");
    await waitFor(() => expect(last().get("riskRating")).toBe("none"));
    await user.selectOptions(screen.getByLabelText("State"), "notifying");
    await waitFor(() => expect(last().get("state")).toBe("notifying"));
    await user.selectOptions(screen.getByLabelText("Regime that applies"), "gdpr-art33");
    await waitFor(() => expect(last().get("regimeId")).toBe("gdpr-art33"));
    await user.selectOptions(screen.getByLabelText("Deadlines"), "overdue");
    await waitFor(() => expect(last().get("deadline")).toBe("overdue"));
    await user.selectOptions(screen.getByLabelText("Deadlines"), "late");
    await waitFor(() => expect(last().get("deadline")).toBe("late"));
    fireEvent.change(screen.getByLabelText("Aware from (UTC day)"), {
      target: { value: "2026-10-01" },
    });
    fireEvent.change(screen.getByLabelText("Aware until (UTC day)"), {
      target: { value: "2026-10-31" },
    });
    await waitFor(() => expect(last().get("discoveredTo")).toBe("2026-11-01T00:00:00.000Z"));
    expect(last().get("discoveredFrom")).toBe("2026-10-01T00:00:00.000Z");
    const everyRowTheApiGave = ["SEC-PDB-48301", "SEC-PDB-48302", "SEC-PDB-48303"];
    expect(rows()).toEqual(everyRowTheApiGave);
  });

  it("asks nothing for a period that runs backwards", async () => {
    serveMe(["approver"], ["dpo-ch"], "dpo-ch-2");
    const seen = serveRegister([REPORTED]);
    await openRegister();
    await waitFor(() => expect(rows()).toEqual(["SEC-PDB-48301"]));
    const before = seen.length;
    fireEvent.change(screen.getByLabelText("Aware from (UTC day)"), {
      target: { value: "2026-10-31" },
    });
    fireEvent.change(screen.getByLabelText("Aware until (UTC day)"), {
      target: { value: "2026-10-01" },
    });
    expect(await screen.findByText(/last day of awareness is before the first/)).toBeTruthy();
    expect(seen.slice(before).some((q) => q.includes("discoveredTo=2026-10-02"))).toBe(false);
  });

  it("reads one page at a time and shows more from the cursor", async () => {
    serveMe(["auditor"], [], "aweber");
    const seen: string[] = [];
    server.use(
      http.get(apiUrl("/breaches/vocabularies"), () => HttpResponse.json(VOCABULARIES)),
      http.get(apiUrl("/reporting/regimes"), () => HttpResponse.json(REGIMES)),
      http.get(apiUrl("/breaches/register"), ({ request }) => {
        const query = new URL(request.url).searchParams;
        seen.push(query.toString());
        return query.get("cursor") === "next-page"
          ? HttpResponse.json({ items: [UNREPORTED], nextCursor: null })
          : HttpResponse.json({ items: [REPORTED], nextCursor: "next-page" });
      }),
    );
    const { user } = await openRegister();
    await waitFor(() => expect(rows()).toEqual(["SEC-PDB-48301"]));
    await user.click(screen.getByRole("button", { name: "Show more" }));
    await waitFor(() => expect(rows()).toEqual(["SEC-PDB-48301", "SEC-PDB-48302"]));
    expect(seen).toEqual(["limit=50", "limit=50&cursor=next-page"]);
    expect(screen.queryByRole("button", { name: "Show more" })).toBeNull();
  });

  it("filters by controller through the API", async () => {
    serveMe(["approver"], ["dpo-eu"], "dpo-eu-1");
    const seen = serveRegister([LATE]);
    const { user } = await openRegister();
    await waitFor(() => expect(rows()).toEqual(["SEC-PDB-48303"]));
    await user.selectOptions(screen.getByLabelText("Controller"), "eu-subsidiary");
    await waitFor(() =>
      expect(seen.some((q) => q.includes("controllerId=eu-subsidiary"))).toBe(true),
    );
  });

  it("shows a missed legal deadline with its kind, and the CID mask as returned", async () => {
    serveMe(["auditor"], [], "aweber");
    serveRegister([LATE]);
    await openRegister();
    const row = await waitFor(() => {
      const found = document.querySelector('tr[data-breach="SEC-PDB-48303"]');
      expect(found).not.toBeNull();
      return found as HTMLElement;
    });
    expect(within(row).getByText(/notification \(Legal deadline\)/)).toBeTruthy();
    expect(row.querySelectorAll("[data-cid-masked]").length).toBe(2);
    expect(within(row).getByText("Incomplete")).toBeTruthy();
    expect(within(row).getByText(/Measures/)).toBeTruthy();
  });

  it("shows a title that only reads like the marker as text (AN-079)", async () => {
    serveMe(["auditor"], [], "aweber");
    serveRegister([{ ...LATE, maskedFields: [] }]);
    await openRegister();
    const row = await waitFor(() => {
      const found = document.querySelector('tr[data-breach="SEC-PDB-48303"]');
      expect(found).not.toBeNull();
      return found as HTMLElement;
    });
    expect(row.querySelector("[data-cid-masked]")).toBeNull();
    expect((row.textContent ?? "").split(MASK)).toHaveLength(3);
  });

  it("exports the API's file and shows its SHA-256", async () => {
    serveMe(["auditor"], [], "aweber");
    serveRegister([REPORTED]);
    const file = `${JSON.stringify({ ticketId: "SEC-PDB-48301" })}\n`;
    const asked: string[] = [];
    server.use(
      http.get(apiUrl("/breaches/register/export"), ({ request }) => {
        asked.push(new URL(request.url).search);
        return new HttpResponse(file, { headers: { "Content-Type": "application/x-ndjson" } });
      }),
    );
    const { user } = await openRegister();
    await user.click(screen.getByRole("button", { name: "Export" }));
    const done = await screen.findByTestId("export-hash");
    expect(done.textContent).toContain(createHash("sha256").update(file, "utf8").digest("hex"));
    expect(asked).toEqual(["?format=jsonl"]);
  });

  it("deny by default: a reader without a register right gets the explanation only", async () => {
    serveMe(["platform_admin"], [], "tadmin");
    serveRegister([], 404);
    await openRegister();
    expect(await screen.findByText(/Only the DPO teams and internal audit/)).toBeTruthy();
    expect(screen.queryByRole("button", { name: "Export" })).toBeNull();
    expect(document.body.textContent).not.toContain(SECRET);
  });
});

describe("a clock that needs no notice (AN-059)", () => {
  it("shows in the register row as not required, never as missed", async () => {
    const dispensed = entry("SEC-PDB-48304", {
      obligations: [
        {
          regimeId: "fadp-art24",
          status: "applies",
          deadlines: [
            {
              ruleId: "subjects",
              kind: "target",
              dueAt: "2026-10-29T07:42:00Z",
              late: false,
              notRequired: {
                subjectInformation: "no",
                revision: 1,
                decidedBy: "dpo-ch-2",
                decidedAt: "2026-10-27T10:00:00Z",
              },
            },
          ],
          submissions: [],
        },
      ],
    });
    serveRegister([dispensed]);
    await openRegister();
    const shown = await screen.findByTestId("register-not-required");
    expect(shown.closest("tr")?.getAttribute("data-breach")).toBe("SEC-PDB-48304");
    expect(shown.textContent).toContain("fadp-art24: subjects");
    expect(shown.textContent).toContain("Not required");
    expect(shown.textContent).toContain("No notice to the persons concerned is needed");
  });
});

describe("a submission late after a correction of awareness (AN-081)", () => {
  it("shows the legal deadline with its reason missing until the reasons are given", async () => {
    const missing = entry("SEC-PDB-48305", {
      state: "notifying",
      obligations: [
        {
          regimeId: "gdpr-art33",
          status: "applies",
          deadlines: [
            {
              ruleId: "notification",
              kind: "statutory",
              dueAt: "2026-10-30T07:42:00Z",
              metAt: "2026-10-30T08:00:00Z",
              late: true,
              delayReasonMissing: true,
            },
          ],
          submissions: [],
        },
      ],
    });
    serveMe(["auditor"], [], "aweber");
    serveRegister([missing, REPORTED]);
    await openRegister();
    const shown = await screen.findByTestId("register-reason-missing");
    expect(shown.closest("tr")?.getAttribute("data-breach")).toBe("SEC-PDB-48305");
    expect(shown.textContent).toBe("reason missing");
    expect(screen.getAllByTestId("register-reason-missing")).toHaveLength(1);
  });
});
