import { screen, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it } from "vitest";

import { fireEverything } from "../activity/test/inert";
import { HOSTILE_HTML, XSS_MARK, xssRan } from "../activity/test/payloads";
import { serveMe } from "../findings/test/helpers";
import { renderApp } from "../shell/test/render";
import { detail, diff, evidence, gate, serveConfig, version } from "./test/fixtures";

/**
 * Hostile text stays text (NFR-11, BD-001: the justification is never rendered as HTML).
 * A justification, notes, documents, a text diff and approval notes that carry HTML and
 * script payloads render inert: no element from them, no handler runs.
 */
const hit = `document.documentElement.dataset.${XSS_MARK}=1`;
/** A justification is 20 to 2000 characters; padded so each payload is a valid one. */
const pad = (payload: string) => `Justification text: ${payload}`.slice(0, 2000);
const PAYLOADS = [
  `<img src=x onerror="${hit}">`,
  `<script>${hit}</script>`,
  `<a href="javascript:${hit}">click</a>`,
  ...HOSTILE_HTML.slice(0, 6),
];

/** Anything a payload could have injected: elements that run or load, handlers, links out. */
function injected(root: Element): string[] {
  const problems: string[] = [];
  for (const element of root.querySelectorAll("script, img, iframe, object, embed")) {
    problems.push(`<${element.tagName.toLowerCase()}>`);
  }
  for (const element of root.querySelectorAll("*")) {
    for (const attribute of element.attributes) {
      if (attribute.name.toLowerCase().startsWith("on")) problems.push(attribute.name);
    }
    const href = element.getAttribute("href");
    if (href !== null && !href.startsWith("/")) problems.push(`href ${href}`);
  }
  return problems;
}

function clearMark() {
  document.documentElement.removeAttribute(
    `data-${XSS_MARK.replace(/[A-Z]/g, (c) => `-${c.toLowerCase()}`)}`,
  );
}
beforeEach(clearMark);
afterEach(clearMark);

describe("hostile text", { timeout: 20_000 }, () => {
  it.each(PAYLOADS)("a justification and a document render as text: %s", async (payload) => {
    serveMe(["platform_admin"], [], "admin2");
    const justification = pad(payload);
    serveConfig({
      detail: () =>
        detail(
          2,
          { justification },
          {
            documents: [{ path: "config/rbac/roles.yaml", sha256: "9".repeat(64), text: payload }],
          },
        ),
      gate: () => {
        const g = gate();
        const checks = (g.checks as Record<string, unknown>[]).map((check) =>
          check.name === "justification" ? { ...check, justification } : check,
        );
        return { ...g, checks };
      },
      diff: diff({ text: [{ path: "config/rbac/roles.yaml", unifiedDiff: `+${payload}\n` }] }),
    });
    await renderApp("/admin/access-config/rbac/versions/2", { entityDrawer: false });
    const main = screen.getByRole("main");
    await within(main).findByRole("heading", { level: 1, name: /version 2/ });
    expect((await within(main).findAllByText(justification)).length).toBeGreaterThan(0);
    expect(within(main).getAllByText(payload).length).toBeGreaterThan(0);
    expect(injected(main)).toEqual([]);
    fireEverything(main);
    expect(xssRan()).toBe(false);
  });

  it("the evidence bundle shows hostile notes and justifications as text", async () => {
    const payload = `<img src=x onerror="${hit}">`;
    serveMe(["auditor"], [], "auditor1");
    const base = evidence();
    serveConfig({
      evidence: {
        ...base,
        version: { ...version(2), justification: pad(payload) },
        justification: pad(payload),
        approvals: (base.approvals as Record<string, unknown>[]).map((a) => ({
          ...a,
          note: payload,
        })),
      },
    });
    await renderApp("/admin/access-config/rbac/versions/2/evidence", { entityDrawer: false });
    const main = screen.getByRole("main");
    expect((await within(main).findAllByText(pad(payload))).length).toBeGreaterThan(0);
    expect(main.querySelector("img")).toBeNull();
    expect(injected(main)).toEqual([]);
    fireEverything(main);
    expect(xssRan()).toBe(false);
  });
});
