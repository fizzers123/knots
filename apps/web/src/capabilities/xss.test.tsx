import { screen, within } from "@testing-library/react";
import { http } from "msw";
import { afterEach, beforeEach, describe, expect, it } from "vitest";

import { fireEverything, markdownProblems } from "../activity/test/inert";
import { HOSTILE_HTML, MARKDOWN_PAYLOADS, XSS_MARK, xssRan } from "../activity/test/payloads";
import { apiUrl, server } from "../shell/test/server";
import { capabilityPage, json, NOTEBOOK_PATH, openAs, versionDetail } from "./test/fixtures";

/**
 * XSS suite of the capability pages (NFR-11, NB-070 acceptance): a notebook cell, a field
 * name and a request path carrying markup render as inert text, or not at all when the
 * generated zod schema refuses them. jsdom runs inline handlers here, so a payload that
 * survived would mark the document when its event fires.
 */
const hit = `document.documentElement.dataset.${XSS_MARK}=1`;
const PATH_PAYLOAD = `/alerts/<img src=x onerror="${hit}">/<script>${hit}</script>`;
const CODE_PAYLOAD = `print("<script>${hit}</script>")  # <svg onload=${hit}>`;

function clearMark() {
  document.documentElement.removeAttribute(
    `data-${XSS_MARK.replace(/[A-Z]/g, (c) => `-${c.toLowerCase()}`)}`,
  );
}
beforeEach(clearMark);
afterEach(clearMark);

function noActiveMarkup(root: Element) {
  expect(
    root.querySelector(
      'script, svg:not([aria-hidden="true"]), math, img, iframe, object, embed, style, form',
    ),
  ).toBeNull();
  for (const element of root.querySelectorAll("*")) {
    for (const attribute of element.attributes) {
      expect(attribute.name.startsWith("on"), `${attribute.name} on ${element.tagName}`).toBe(
        false,
      );
    }
  }
  fireEverything(root);
  expect(xssRan()).toBe(false);
}

function hostileVersion() {
  const notARequestLeftOutAndCountedNeverShownInPart = {
    "<script>": { effect: "read", method: "GET", path: "/x" },
  };
  const base = versionDetail();
  const meta = base["meta"] as Record<string, unknown>;
  const cells = [
    ...HOSTILE_HTML.slice(0, 10).map((html, index) => ({
      index,
      cellType: "markdown",
      source: MARKDOWN_PAYLOADS[index % MARKDOWN_PAYLOADS.length] ?? "",
      html,
    })),
    { index: 10, cellType: "code", source: CODE_PAYLOAD },
  ];
  return {
    ...base,
    meta: {
      ...meta,
      requests: {
        health: { effect: "read", method: "GET", path: "/health" },
        alerts: {
          effect: "read",
          method: "GET",
          path: PATH_PAYLOAD,
          query: { since: `<b onmouseover="${hit}">x</b>` },
          paging: { strategy: `<img src=x onerror=${hit}>` },
        },
        ...notARequestLeftOutAndCountedNeverShownInPart,
      },
    },
    notebook: { ...(base["notebook"] as Record<string, unknown>), cells },
    testSource: `<img src=x onerror=${hit}>`,
  };
}

describe("the notebook page", { timeout: 60_000 }, () => {
  it("renders a hostile cell, request path and test as inert text", async () => {
    await openAs(NOTEBOOK_PATH, ["platform_admin"], "admin2", () =>
      server.use(
        http.get(apiUrl("/capabilities/:capability/notebooks/:stem/versions/:version"), () =>
          json(hostileVersion()),
        ),
      ),
    );
    const main = screen.getByRole("main");
    const requests = await within(main).findByRole("table", {
      name: "The requests this notebook may send",
    });
    expect(requests.textContent).toContain(PATH_PAYLOAD);
    expect(within(main).getByText(/1 declaration does not fit the contract/)).toBeTruthy();
    const cells = within(main).getByRole("region", { name: "Notebook" });
    expect(cells.textContent).toContain(CODE_PAYLOAD);
    expect(markdownProblems(cells)).toEqual([]);
    expect(main.textContent).toContain(`<img src=x onerror=${hit}>`);
    noActiveMarkup(main);
  });
});

describe("the capability page", { timeout: 60_000 }, () => {
  it("refuses a field name with markup (the schema), and shows a description as text", async () => {
    const page = capabilityPage();
    const contract = structuredClone(page["contract"]) as Record<string, unknown>[];
    const first = contract[0] as Record<string, unknown>;
    first["description"] = `<img src=x onerror="${hit}"> alerts`;
    await openAs("/admin/capabilities/detection", ["platform_admin"], "admin2", () =>
      server.use(http.get(apiUrl("/capabilities/detection"), () => json({ ...page, contract }))),
    );
    const main = screen.getByRole("main");
    const region = await within(main).findByRole("region", { name: "Data contract" });
    expect(region.textContent).toContain(`<img src=x onerror="${hit}"> alerts`);
    noActiveMarkup(main);
  });

  it("shows nothing of an answer whose field name carries markup", async () => {
    const page = capabilityPage();
    const contract = structuredClone(page["contract"]) as Record<string, unknown>[];
    const first = contract[0] as { fields: Record<string, unknown>[] };
    first.fields = [{ ...first.fields[0], name: `<img src=x onerror="${hit}">` }];
    await openAs("/admin/capabilities/detection", ["platform_admin"], "admin2", () =>
      server.use(http.get(apiUrl("/capabilities/detection"), () => json({ ...page, contract }))),
    );
    const main = screen.getByRole("main");
    expect((await within(main).findByRole("alert")).textContent).toBe(
      "The answer could not be read; nothing of it is shown.",
    );
    expect(main.textContent).not.toContain("onerror");
    noActiveMarkup(main);
  });
});
