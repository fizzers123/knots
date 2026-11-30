import { render, screen, within } from "@testing-library/react";
import { describe, expect, it } from "vitest";

import { I18nProvider } from "../i18n";
import { entityViews } from "./entityViews";
import { uebaSummary } from "./score";
import { UebaScoreView } from "./UebaScoreView";

const COMMIT = "a41bf1d4e0bc63dac8507a5be922a5917eefa111";

function jana(decision: Record<string, unknown> | undefined): Record<string, unknown> {
  return {
    department: "Finance ZH",
    ueba: {
      mode: "builtin",
      source: "ueba",
      score: 14,
      maxScore: 100,
      band: "low",
      verdict: "likely_victim",
      peerGroup: { id: "finance-zh-zurich", label: "Finance ZH, Zurich", size: 2 },
      factors: [
        { id: "off_hours_activity", status: "observed", points: 0, maxPoints: 18 },
        { id: "bulk_downloads", status: "unavailable", points: 0, maxPoints: 24 },
        { id: "unusual_sign_in_location", status: "observed", points: 0, maxPoints: 20 },
        { id: "hr_signals", status: "restricted", points: null, maxPoints: 24 },
        { id: "malware_on_own_device", status: "observed", points: 14, maxPoints: 14 },
      ],
      restrictedFactors: ["hr_signals"],
      complete: false,
      weightsVersion: "simple-ueba v1",
      decision,
      computedAt: "2026-10-27T08:01:00Z",
    },
  };
}

function show(attributes: Record<string, unknown>) {
  return render(
    <I18nProvider>
      <UebaScoreView entityId="user:jmeier" kind="user" attributes={attributes} headingLevel={3} />
    </I18nProvider>,
  );
}

describe("UEBA score view of a user (SM-010): the score with its factors and who scored it", () => {
  it("shows Jana's 14 and names the flow version that scored it", () => {
    show(
      jana({
        id: "00000000-0000-4000-8000-000000000001",
        status: "decided",
        flowId: "simple-ueba",
        version: 3,
        commitSha: COMMIT,
      }),
    );
    const view = screen.getByRole("region", { name: "UEBA score" });
    expect(within(view).getByText("14 of 100")).toBeTruthy();
    expect(within(view).getByText("Low")).toBeTruthy();
    expect(within(view).getByText("Likely victim")).toBeTruthy();
    expect(within(view).getByText("Finance ZH, Zurich")).toBeTruthy();
    expect(within(view).getByText("Scored by KNOTS Simple UEBA, flow simple-ueba v3")).toBeTruthy();
    const factors = within(view).getByRole("list", { name: "Factors" });
    const rows = within(factors)
      .getAllByRole("listitem")
      .map((row) => row.textContent);
    expect(rows).toEqual([
      "Off-hours activity0 of 18",
      "Bulk downloads or stagingNo data source",
      "Unusual sign-in location0 of 20",
      "HR signalsRestricted (HR need-to-know)",
      "Malware on own device14 of 14",
    ]);
    expect(within(view).getByText("Incomplete: a data source was not available.")).toBeTruthy();
  });

  it("says when the KNOTS default scored, and why", () => {
    show(
      jana({
        id: "00000000-0000-4000-8000-000000000002",
        status: "fallback",
        fallbackReason: "no_flow",
      }),
    );
    expect(
      screen.getByText("Scored by the KNOTS default (KNOTS Simple UEBA): no decision flow in PROD"),
    ).toBeTruthy();
  });

  it("falls back to plain wording for scores without a decision or an unknown reason", () => {
    const { unmount } = show(jana(undefined));
    expect(screen.getByText("Scored by the KNOTS default (KNOTS Simple UEBA)")).toBeTruthy();
    unmount();
    show(
      jana({
        id: "00000000-0000-4000-8000-000000000003",
        status: "fallback",
        fallbackReason: "new_reason",
      }),
    );
    expect(
      screen.getByText("Scored by the KNOTS default (KNOTS Simple UEBA): fallback"),
    ).toBeTruthy();
  });

  it("names the product in overlay mode", () => {
    const attributes = jana(undefined);
    const ueba = attributes.ueba as Record<string, unknown>;
    show({
      ueba: {
        ...ueba,
        mode: "overlay",
        source: "sentinel-ueba",
        verdict: null,
        factors: [
          { id: "identity_protection_risk", status: "observed", points: 20, maxPoints: 80 },
        ],
      },
    });
    expect(screen.getByText("Imported from sentinel-ueba")).toBeTruthy();
    expect(screen.getByText("Other factor")).toBeTruthy();
  });

  it("renders nothing without a score and ignores malformed attributes", () => {
    const { container } = show({ department: "Finance ZH" });
    expect(container.textContent).toBe("");
    expect(uebaSummary({ ueba: { score: "14", band: "low" } })).toBeUndefined();
    expect(uebaSummary({ ueba: { score: 14, band: "unknown" } })).toBeUndefined();
    expect(uebaSummary(undefined)).toBeUndefined();
    const odd = uebaSummary({
      ueba: { score: 3, band: "low", factors: [1, { id: "x" }], decision: { status: "decided" } },
    });
    expect(odd?.factors).toEqual([]);
    expect(odd?.scoredBy).toEqual({ kind: "default", reason: undefined });
    expect(odd?.maxScore).toBe(100);
  });

  it("is a view for users", () => {
    expect(entityViews.map((v) => [v.id, v.kinds])).toEqual([["ueba.score", ["user"]]]);
  });
});
