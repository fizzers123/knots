import { render, screen, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { I18nProvider } from "../i18n";
import { CtiEntityView } from "./CtiEntityView";
import { entityViews } from "./entityViews";
import { C2, ctiAttribute, indicator, NOW, OLD } from "./test/fixtures";

/**
 * The CTI attribute in the entity drawer (AN-036, ADR 0030 CT3, Q8): producer, confidence,
 * TLP, validity and whether each indicator is active; expired, revoked and un-revoked
 * indicators.
 */
function show(attributes: Record<string, unknown>) {
  return render(
    <I18nProvider>
      <CtiEntityView
        entityId="ip:203.0.113.47"
        kind="ip"
        attributes={attributes}
        headingLevel={3}
      />
    </I18nProvider>,
  );
}

function view() {
  return screen.getByRole("region", { name: "Threat intelligence" });
}

describe("the CTI view of an entity", () => {
  beforeEach(() => {
    vi.useFakeTimers({ toFake: ["Date", "setInterval", "clearInterval"] });
    vi.setSystemTime(new Date(NOW));
  });
  afterEach(() => {
    vi.useRealTimers();
  });

  it("is registered for ip, domain and file entities", () => {
    expect(entityViews.map((v) => [v.id, v.kinds])).toEqual([
      ["cti.indicators", ["ip", "domain", "file"]],
    ]);
  });

  it("shows an active indicator with producer, confidence, TLP and validity", () => {
    show({ "cti.cti-mock": ctiAttribute(indicator(C2)) });
    const region = view();
    expect(within(region).getByText("CTI source cti-mock")).toBeTruthy();
    expect(within(region).getByText("Matches an active indicator")).toBeTruthy();
    const list = within(region).getByRole("list", { name: "Indicators of cti-mock" });
    const [item] = within(list).getAllByRole("listitem");
    expect(item).toBeDefined();
    const row = within(item as HTMLElement);
    expect(row.getByText("Active")).toBeTruthy();
    expect(row.getByText("Example National CERT (fictional)")).toBeTruthy();
    expect(row.getByText("85 of 100")).toBeTruthy();
    expect(row.getByText("TLP:AMBER")).toBeTruthy();
    expect(row.getByText(/^Oct 1, 2026.* to Oct 1, 2027/)).toBeTruthy();
    expect(row.getByText(C2)).toBeTruthy();
  });

  it("shows an expired indicator as not active", () => {
    show({
      "cti.cti-mock": ctiAttribute(
        indicator(C2, {
          state: "expired",
          active: false,
          validUntil: "2026-10-29T00:00:00+00:00",
        }),
      ),
    });
    const region = view();
    expect(within(region).getByText("No active indicator")).toBeTruthy();
    expect(within(region).getByText("Expired")).toBeTruthy();
    expect(within(region).queryByText("Active")).toBeNull();
  });

  it("says when an indicator written as active is past its validity now", () => {
    show({
      "cti.cti-mock": ctiAttribute(indicator(C2, { validUntil: "2026-10-30T08:00:00+00:00" })),
    });
    const region = view();
    expect(within(region).getByText("Expired")).toBeTruthy();
    expect(within(region).getByText(/no longer matches/)).toBeTruthy();
  });

  it("shows a revoked indicator, and an un-revoked one as active again", () => {
    /** Un-revoked by its source (Q8): the newest version says active. */
    const unrevokedBySource = indicator(C2, { version: "2026-10-29T10:00:00+00:00" });
    show({
      "cti.cti-mock": ctiAttribute(
        unrevokedBySource,
        indicator(OLD, { state: "revoked", active: false }),
      ),
    });
    const region = view();
    const items = within(
      within(region).getByRole("list", { name: "Indicators of cti-mock" }),
    ).getAllByRole("listitem");
    expect(
      items.map((li) => within(li).getByText(/^(Active|Revoked by its source)$/).textContent),
    ).toEqual(["Active", "Revoked by its source"]);
    expect(within(region).getByText("Matches an active indicator")).toBeTruthy();
    expect(within(region).getByText(/restored is active again/)).toBeTruthy();
  });

  it("renders nothing for an entity without a CTI attribute", () => {
    show({ os: "Windows 11" });
    expect(screen.queryByRole("region", { name: "Threat intelligence" })).toBeNull();
  });

  it("renders a producer's text as text, never as HTML", () => {
    const { container } = show({
      "cti.cti-mock": ctiAttribute(indicator(C2, { producer: "<img src=x onerror=alert(1)>" })),
    });
    expect(container.querySelector("img")).toBeNull();
    expect(within(view()).getByText("<img src=x onerror=alert(1)>")).toBeTruthy();
  });
});
