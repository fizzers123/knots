import { render, screen, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { serveMe } from "../findings/test/helpers";
import { I18nProvider, type Locale } from "../i18n";
import { renderApp } from "../shell/test/render";
import { PlainText } from "./parts";
import { CASE_ID, insiderCase, reveal, serveCase } from "./test/fixtures";

const MARKER = "[CID masked] Readable with the case's clearance only.";
const NOW = "2026-11-05T10:00:00Z";

beforeEach(() => {
  vi.useFakeTimers({ toFake: ["Date"] });
  vi.setSystemTime(new Date(NOW));
});

afterEach(() => {
  vi.useRealTimers();
});

function shown(locale: Locale, masked: boolean, value = MARKER): HTMLElement {
  const { container } = render(
    <I18nProvider locale={locale}>
      <div data-testid="text">
        <PlainText value={value} masked={masked} block />
      </div>
    </I18nProvider>,
  );
  const element = container.querySelector<HTMLElement>("[data-testid='text']");
  if (element === null) throw new Error("not rendered");
  return element;
}

describe("a masked reason", () => {
  it.each([
    ["en", "Masked", "Readable with the case's clearance only."],
    ["de", "Maskiert", "Nur mit der Freigabestufe des Falls lesbar."],
  ] as const)("shows the catalog's message in %s, never the marker", (locale, label, reason) => {
    const text = shown(locale, true);
    expect(text.textContent).toContain(label);
    expect(text.textContent).toContain(reason);
    expect(text.textContent).not.toContain("[CID masked]");
    expect(text.querySelector("[data-cid-masked='true']")).not.toBeNull();
  });

  it("shows a text equal to the marker as text when the flag says it is not masked", () => {
    const text = shown("en", false);
    expect(text.textContent).toBe(MARKER);
    expect(text.querySelector("[data-cid-masked='true']")).toBeNull();
  });

  it("shows the message for any text the flag masks, whatever it says", () => {
    const text = shown("en", true, "A text the API did not mark.");
    expect(text.textContent).not.toContain("A text the API did not mark.");
    expect(text.textContent).toContain("Readable with the case's clearance only.");
  });
});

describe("the case page of a reader not cleared for the case", () => {
  it("shows the trigger's summary and a reveal's reason as the catalog's message", async () => {
    serveMe(["analyst_l2"], ["insider-risk"], "irtconf");
    serveCase({
      insiderCase: insiderCase({
        masked: true,
        descriptionMd: "[CID masked]",
        descriptionHtml: "<p>[CID masked]</p>",
        trigger: {
          kind: "dlp_incident",
          reference: "SEC-INC-48198",
          summary: MARKER,
          masked: true,
        },
        reveals: [{ ...reveal(), reason: MARKER, masked: true }],
      }),
    });
    await renderApp(`/insider-cases/${CASE_ID}`);
    const page = await screen.findByTestId("insider-case");
    expect(page.textContent).not.toContain("[CID masked]");
    expect(within(page).getAllByText("Readable with the case's clearance only.").length).toBe(3);
  });
});
