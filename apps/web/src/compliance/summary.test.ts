import { describe, expect, it } from "vitest";

import { createTranslator } from "../i18n";
import { appCatalogs } from "../i18n/registry";
import type { Obligation } from "./queries";
import { reportingSummary } from "./summary";

const NOW = Date.parse("2026-10-31T08:00:00Z");
const t = createTranslator(appCatalogs(), "en", { strict: true });

function obligation(status: string, dueAt?: string, metAt?: string): Obligation {
  return {
    ticketId: "SEC-INC-1",
    regimeId: "finma",
    assessment: { status },
    deadlines: dueAt === undefined ? [] : [{ ruleId: "initial", dueAt, metAt: metAt ?? null }],
    submissions: [],
  } as unknown as Obligation;
}

describe("reportingSummary", () => {
  it("is urgent for a deadline within a day or overdue", () => {
    expect(
      reportingSummary([obligation("applies", "2026-10-31T12:00:00Z")], [], NOW, t).urgent,
    ).toBe(true);
    expect(
      reportingSummary([obligation("applies", "2026-10-30T12:00:00Z")], [], NOW, t).urgent,
    ).toBe(true);
  });

  it("is quiet for a deadline later than a day, an open assessment or nothing to report", () => {
    const later = reportingSummary([obligation("applies", "2026-11-03T08:00:00Z")], [], NOW, t);
    expect(later).toMatchObject({ kind: "due", urgent: false });
    expect(reportingSummary([obligation("pending")], [], NOW, t)).toMatchObject({
      kind: "pending",
      urgent: false,
      text: "Assessment open (1)",
    });
    expect(reportingSummary([obligation("not_applicable")], [], NOW, t).text).toBe(
      "Not reportable",
    );
    expect(
      reportingSummary(
        [obligation("applies", "2026-10-30T12:00:00Z", "2026-10-30T10:00:00Z")],
        [],
        NOW,
        t,
      ).text,
    ).toBe("Every report submitted");
  });
});
