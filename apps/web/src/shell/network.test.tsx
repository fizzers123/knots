import { screen, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { renderApp } from "./test/render";
import { requestedUrls, TEST_ORIGIN } from "./test/server";

/**
 * Acceptance: no request to an external host when loading the app (NFR-01, NFR-02).
 * Runtime half: load and use the app in jsdom and record every network API call.
 * Build half: dist.test.ts scans the production bundle.
 */
const OWN_API_PATH = /^\/api\/v1\//;

describe("network use while loading the app", () => {
  const fetchSpy = vi.fn<(input: RequestInfo | URL) => void>();
  /** Captured per test: MSW installs its interceptor on globalThis.fetch in beforeAll. */
  let realFetch: typeof fetch = globalThis.fetch;
  const forbidden = {
    xhr: vi.spyOn(XMLHttpRequest.prototype, "open"),
    beacon: vi.fn(() => true),
    websocket: vi.fn(),
    eventSource: vi.fn(),
  };

  beforeEach(() => {
    requestedUrls.length = 0;
    fetchSpy.mockClear();
    realFetch = globalThis.fetch;
    globalThis.fetch = (input, init) => {
      fetchSpy(input);
      return realFetch(input, init);
    };
    Object.defineProperty(navigator, "sendBeacon", { value: forbidden.beacon, configurable: true });
    vi.stubGlobal("WebSocket", forbidden.websocket);
    vi.stubGlobal("EventSource", forbidden.eventSource);
  });

  afterEach(() => {
    globalThis.fetch = realFetch;
    vi.unstubAllGlobals();
  });

  it("only talks to its own origin, through fetch, under /api/v1", async () => {
    const { user } = await renderApp("/");
    await within(screen.getByRole("navigation", { name: "Main navigation" })).findByRole("link", {
      name: /SOC L2/,
    });
    await user.type(
      screen.getByRole("combobox", { name: "Search work items, devices, users and more" }),
      "laptop",
    );
    await screen.findByRole("listbox");
    await user.click(await screen.findByRole("link", { name: "NIS2 measures" }));
    await screen.findByRole("heading", { level: 1 });

    expect(fetchSpy).toHaveBeenCalled();
    expect(requestedUrls.length).toBeGreaterThanOrEqual(2);
    for (const url of requestedUrls) {
      const parsed = new URL(url);
      expect(parsed.origin, url).toBe(TEST_ORIGIN);
      expect(parsed.pathname, url).toMatch(/^\/api\/v1\//);
    }
    const relativeUrlsOfTheGeneratedClient = fetchSpy.mock.calls.map(([input]) => String(input));
    for (const relativeUrl of relativeUrlsOfTheGeneratedClient) {
      expect(relativeUrl).toMatch(OWN_API_PATH);
    }
    expect(forbidden.xhr).not.toHaveBeenCalled();
    expect(forbidden.beacon).not.toHaveBeenCalled();
    expect(forbidden.websocket).not.toHaveBeenCalled();
    expect(forbidden.eventSource).not.toHaveBeenCalled();
  });

  it("detects an external request (the check is not vacuous)", async () => {
    requestedUrls.length = 0;
    await fetch("https://cdn.example/font.woff2").catch(() => undefined);
    expect(requestedUrls.some((url) => new URL(url).origin !== TEST_ORIGIN)).toBe(true);
  });

  it("puts no external URL into the rendered DOM", async () => {
    await renderApp("/");
    await within(screen.getByRole("navigation", { name: "Main navigation" })).findByRole("link", {
      name: /SOC L2/,
    });
    for (const el of document.querySelectorAll("[href], [src], [action], [srcset]")) {
      for (const name of ["href", "src", "action", "srcset"]) {
        const value = el.getAttribute(name);
        if (value !== null) expect(value, el.outerHTML).toMatch(/^(\/(?!\/)|#)/);
      }
    }
  });
});
