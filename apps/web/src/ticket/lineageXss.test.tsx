import { operations } from "@vibesoar/contracts-ts";
import { screen, within } from "@testing-library/react";
import { http, HttpResponse, type JsonBodyType } from "msw";
import { describe, expect, it, vi } from "vitest";

import { serveMe } from "../findings/test/helpers";
import { renderApp } from "../shell/test/render";
import { apiUrl, requestedUrls, server } from "../shell/test/server";
import { serveTicketStory, ticket, TICKET_ID } from "./test/fixtures";

/**
 * LY-021 acceptance: a raw item whose payload, keys, ids and masked paths carry markup and
 * bidirectional characters renders as inert text in the raw view. No element, attribute,
 * handler or URL comes from the payload; direction overrides and invisible characters are
 * shown as visible escapes, so "gpj.exe" cannot pass for "exe.jpg" (Trojan Source).
 */
const RAW = operations["getSignalRaw"]?.response as Record<string, unknown>;
const SIGNAL = "3f8a1c5e-7b2d-5e4f-9a1c-3e5f7a9b1c2d";

const RLO = "‮";
const LRI = "⁦";
const PDI = "⁩";
const ZWSP = "​";

const PAYLOADS = [
  '<img src=x onerror="window.__pwned=1">',
  "<script>window.__pwned=1</script>",
  '<a href="javascript:window.__pwned=1">click</a>',
  "<svg/onload=window.__pwned=1>",
  '"><iframe src="https://evil.example/"></iframe>',
  "{{constructor.constructor('window.__pwned=1')()}}",
  `invoice${RLO}gpj.exe`,
  `${LRI}admin${PDI}${ZWSP}`,
];

function hostile(): JsonBodyType {
  const meta = RAW["meta"] as Record<string, unknown>;
  return {
    ...RAW,
    meta,
    transportId: `<b>da637f0c1e2b</b>${RLO}`,
    entityIds: ['device:<img src=x onerror="window.__pwned=1">', `ip:203.0.113.47${RLO}`],
    payload: {
      ...Object.fromEntries(PAYLOADS.map((value, index) => [`field${String(index)}`, value])),
      [`<img src=x onerror="window.__pwned=1">`]: "markup in a key",
      [`name${RLO}txt.exe`]: "bidi in a key",
      nested: { deeper: [PAYLOADS[0], { html: PAYLOADS[1] }] },
      user: { upn: "[masked]" },
    },
    maskedFields: ["user.upn"],
  } as JsonBodyType;
}

function expectNoElementFromThePayload(dialog: HTMLElement): void {
  for (const tag of ["img", "script", "a", "svg", "iframe", "b", "object", "embed", "style"]) {
    expect(dialog.querySelectorAll(tag), tag).toHaveLength(0);
  }
  for (const element of dialog.querySelectorAll("*")) {
    for (const attribute of element.getAttributeNames()) {
      expect(attribute.startsWith("on"), attribute).toBe(false);
      expect(element.getAttribute(attribute) ?? "", attribute).not.toMatch(/javascript:|evil/);
    }
  }
}

function expectMarkupShownAsTextCharacterForCharacter(text: string): void {
  expect(text).toContain('<img src=x onerror=\\"window.__pwned=1\\">');
  expect(text).toContain("<script>window.__pwned=1</script>");
  expect(text).toContain('"<img src=x onerror=\\"window.__pwned=1\\">": "markup in a key"');
  expect(text).toContain("{{constructor.constructor('window.__pwned=1')()}}");
}

function expectDirectionAndInvisibleCharactersAsEscapes(dialog: HTMLElement, text: string): void {
  expect(text).toContain("invoice\\u202Egpj.exe");
  expect(text).toContain("\\u2066admin\\u2069\\u200B");
  expect(text).toContain('"name\\u202Etxt.exe": "bidi in a key"');
  for (const hidden of [RLO, LRI, PDI, ZWSP]) {
    expect(dialog.textContent?.includes(hidden), hidden.codePointAt(0)?.toString(16)).toBe(false);
  }
  expect(dialog.textContent).toContain("<b>da637f0c1e2b</b>\\u202E");
  expect(dialog.textContent).toContain("ip:203.0.113.47\\u202E");
  expect(dialog.textContent).toContain("shown as \\u escapes");
}

function expectNothingReachedAnotherHost(since: number): void {
  expect(
    requestedUrls.slice(since).filter((url) => !url.startsWith("http://localhost:3000/")),
  ).toEqual([]);
}

describe("the raw view renders hostile payloads as inert text", { timeout: 20_000 }, () => {
  it("markup and bidirectional characters stay text", async () => {
    const alert = vi.spyOn(window, "alert").mockImplementation(() => undefined);
    const since = requestedUrls.length;
    serveMe(["incident_responder"], ["soc-l2"], "rkeller");
    serveTicketStory();
    server.use(http.get(apiUrl(`/signals/${SIGNAL}/raw`), () => HttpResponse.json(hostile())));
    const { user } = await renderApp(`/tickets/${TICKET_ID}`, { entityDrawer: false });
    await screen.findByRole("heading", { level: 1, name: ticket.title });
    const panel = await screen.findByRole("region", { name: "Lineage" });
    await user.click(within(panel).getByRole("button", { name: "Show lineage" }));
    await user.click(await within(panel).findByRole("button", { name: /Open the raw item/ }));
    const dialog = await screen.findByRole("dialog", { name: "Raw item" });
    const pre = await within(dialog).findByLabelText("Raw payload");

    expectNoElementFromThePayload(dialog);
    expect((window as unknown as { __pwned?: number }).__pwned).toBeUndefined();
    expect(alert).not.toHaveBeenCalled();

    const text = pre.textContent ?? "";
    expectMarkupShownAsTextCharacterForCharacter(text);
    expectDirectionAndInvisibleCharactersAsEscapes(dialog, text);
    const isolatedLeftToRight = pre.getAttribute("dir");
    expect(isolatedLeftToRight).toBe("ltr");
    const stillMarkedMasked = [...pre.querySelectorAll('[data-masked="true"]')].map(
      (l) => l.textContent,
    );
    expect(stillMarkedMasked).toEqual(['"upn": "[masked]" (masked)']);
    expectNothingReachedAnotherHost(since);
    alert.mockRestore();
  });
});
