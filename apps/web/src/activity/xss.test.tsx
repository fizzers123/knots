import { fireEvent, screen, waitFor, within } from "@testing-library/react";
import { http, HttpResponse } from "msw";
import { afterEach, beforeEach, describe, expect, it } from "vitest";

import { apiUrl, server } from "../shell/test/server";
import { sanitizeHtml } from "./sanitize";
import { installFakeActivityApi, makeEntry } from "./test/fakeApi";
import { renderFeed } from "./test/harness";
import { fireEverything, inertProblems, markdownProblems } from "./test/inert";
import { HOSTILE_HTML, MARKDOWN_PAYLOADS, XSS_MARK, xssRan } from "./test/payloads";

const LABELS = { taskDone: "done", taskOpen: "open" };
/**
 * Clears the mark a surviving payload sets. This is the XSS suite in jsdom (NFR-11, VS-034
 * acceptance). The Vitest jsdom environment runs inline event handlers
 * (`runScripts: "dangerously"`), so a payload that survived would mark the document when
 * its event fires. VS-042 runs these payloads with Playwright.
 */
function clearMark() {
  document.documentElement.removeAttribute(
    `data-${XSS_MARK.replace(/[A-Z]/g, (c) => `-${c.toLowerCase()}`)}`,
  );
}
beforeEach(clearMark);
afterEach(clearMark);

function mount(html: string): HTMLElement {
  const container = document.createElement("div");
  container.innerHTML = html;
  document.body.append(container);
  return container;
}

describe("the harness detects execution (positive control)", () => {
  it("an unsanitized onerror handler marks the document", () => {
    const container = mount(`<p onerror="document.documentElement.dataset.${XSS_MARK}=1">x</p>`);
    fireEverything(container);
    expect(xssRan()).toBe(true);
    expect(inertProblems(container)).not.toEqual([]);
    container.remove();
  });
});

describe("sanitizeHtml", () => {
  it.each(HOSTILE_HTML)("renders inert: %s", (payload) => {
    const clean = sanitizeHtml(payload, LABELS);
    const container = mount(clean);
    expect(inertProblems(container), clean).toEqual([]);
    expect(clean.toLowerCase()).not.toMatch(/<(script|svg|math|img|iframe|style|form|object)/);
    expect(clean.toLowerCase()).not.toMatch(/javascript:|vbscript:|data:/);
    fireEverything(container);
    expect(xssRan()).toBe(false);
    container.remove();
  });

  it("keeps the content of harmless markup", () => {
    expect(sanitizeHtml("<p><strong>a</strong> <em>b</em> <code>c</code></p>", LABELS)).toBe(
      "<p><strong>a</strong> <em>b</em> <code>c</code></p>",
    );
  });

  it("keeps https links and in-app reference links, with rel", () => {
    const clean = sanitizeHtml(
      '<a href="https://docs.example/x">d</a> <a href="/tickets/FW-REQ-31402" class="ref ref-ticket evil">t</a>',
      LABELS,
    );
    expect(clean).toBe(
      '<a href="https://docs.example/x" rel="noopener noreferrer nofollow">d</a> ' +
        '<a href="/tickets/FW-REQ-31402" class="ref ref-ticket" rel="noopener noreferrer nofollow">t</a>',
    );
  });

  it("maps mentions to the user entity and keeps rule references", () => {
    const clean = sanitizeHtml(
      '<a href="/users/rkeller" class="ref ref-mention">@rkeller</a> <a href="/rules/88" class="ref ref-rule">#88</a>',
      LABELS,
    );
    expect(clean).toContain('href="/entities/user:rkeller"');
    expect(clean).toContain('href="/rules/88"');
  });

  it("drops the href of every other link but keeps its text", () => {
    for (const href of [
      "javascript:x()",
      "data:text/html,x",
      "/admin",
      "//evil.example",
      "http://a.example",
    ]) {
      expect(sanitizeHtml(`<a href="${href}">x</a>`, LABELS)).toBe(
        '<a rel="noopener noreferrer nofollow">x</a>',
      );
    }
  });

  it("makes task list checkboxes read-only and names them", () => {
    const clean = sanitizeHtml(
      '<ul class="contains-task-list"><li class="task-list-item"><input class="task-list-item-checkbox" type="checkbox" checked> a</li>' +
        '<li class="task-list-item"><input type="text" value="x"> b</li></ul>',
      LABELS,
    );
    const container = mount(clean);
    const boxes = container.querySelectorAll("input");
    expect([...boxes].map((box) => box.getAttribute("aria-label"))).toEqual(["done", "open"]);
    expect([...boxes].every((box) => box.disabled && box.type === "checkbox")).toBe(true);
    expect(container.querySelector("[value]")).toBeNull();
    container.remove();
  });

  it('keeps a done task checked as the server renders it (checked="checked")', () => {
    const vibesoarMarkdownForDoneAndOpenTasks =
      '<ul class="contains-task-list">\n' +
      '<li class="task-list-item"><input class="task-list-item-checkbox" checked="checked" disabled="disabled" type="checkbox"> done</li>\n' +
      '<li class="task-list-item"><input class="task-list-item-checkbox" disabled="disabled" type="checkbox"> open</li>\n' +
      "</ul>";
    const clean = sanitizeHtml(vibesoarMarkdownForDoneAndOpenTasks, LABELS);
    const container = mount(clean);
    const boxes = [...container.querySelectorAll("input")];
    expect(boxes.map((box) => box.checked)).toEqual([true, false]);
    expect(boxes.map((box) => box.getAttribute("aria-label"))).toEqual(["done", "open"]);
    expect(boxes.every((box) => box.disabled && box.type === "checkbox")).toBe(true);
    container.remove();
  });

  it("allows checked and disabled only on checkboxes, never with a hostile value", () => {
    const clean = sanitizeHtml(
      '<input type="text" checked="checked" value="x">' +
        '<input type="checkbox" checked="javascript:alert(1)" onfocus="alert(1)">' +
        '<p checked="checked" disabled="disabled">p</p>' +
        '<ol start="3"><li>three</li></ol><ol start="javascript:1"><li>x</li></ol>',
      LABELS,
    );
    const container = mount(clean);
    const [text, box] = [...container.querySelectorAll("input")];
    expect(text?.checked).toBe(false);
    expect(text?.getAttribute("aria-label")).toBe("open");
    expect(box?.checked).toBe(true);
    expect(box?.getAttribute("checked")).toBe("");
    expect(clean).not.toMatch(/javascript|onfocus|value=/);
    expect(container.querySelector("p")?.attributes.length).toBe(0);
    expect([...container.querySelectorAll("ol")].map((ol) => ol.getAttribute("start"))).toEqual([
      "3",
      null,
    ]);
    container.remove();
  });
});

/** The feed and preview tests render every payload; under a loaded CI box 5 s is too short. */
const HEAVY = { timeout: 30_000 };

describe("feed", () => {
  it("renders hostile server HTML inert in comments and system notes", HEAVY, async () => {
    installFakeActivityApi({
      entries: HOSTILE_HTML.map((html, index) =>
        makeEntry({ kind: index % 2 === 0 ? "comment" : "system", html, textMd: "x" }),
      ),
      pageSize: 200,
    });
    await renderFeed();
    const list = await screen.findByRole("list", { name: "Activity" });
    expect(list.children).toHaveLength(HOSTILE_HTML.length);
    expect(markdownProblems(list)).toEqual([]);
    fireEverything(list);
    expect(xssRan()).toBe(false);
    expect(
      document.querySelectorAll("main script, main svg:not([aria-hidden]), main img"),
    ).toHaveLength(0);
  });

  it("shows markdown payloads as text when no server HTML is present", HEAVY, async () => {
    installFakeActivityApi({
      entries: MARKDOWN_PAYLOADS.map((textMd) => makeEntry({ kind: "comment", textMd, html: "" })),
    });
    await renderFeed();
    const list = await screen.findByRole("list", { name: "Activity" });
    for (const payload of MARKDOWN_PAYLOADS) {
      expect(within(list).getByText(payload)).toBeInstanceOf(HTMLElement);
    }
    expect(list.querySelectorAll("a, img, svg, script")).toHaveLength(0);
    fireEverything(list);
    expect(xssRan()).toBe(false);
  });
});

describe("preview", () => {
  it("renders hostile preview HTML inert", HEAVY, async () => {
    installFakeActivityApi({ entries: [] });
    const { user } = await renderFeed();
    const textarea = await screen.findByRole("textbox", { name: "Add a comment" });
    const write = screen.getByRole("tab", { name: "Write" });
    const preview = screen.getByRole("tab", { name: "Preview" });
    for (const [index, payload] of HOSTILE_HTML.entries()) {
      server.use(
        http.post(apiUrl("/markdown/preview"), () => HttpResponse.json({ html: payload })),
      );
      await user.click(write);
      fireEvent.change(textarea, { target: { value: `payload ${index}` } });
      await user.click(preview);
      const panel = screen.getByRole("tabpanel", { name: "Preview" });
      await waitFor(() => expect(panel.querySelector('[class~="markdown"]')).not.toBeNull());
      expect(markdownProblems(panel), payload).toEqual([]);
      fireEverything(panel);
      expect(xssRan(), payload).toBe(false);
    }
  });
});

describe("attachment images", () => {
  /**
   * ADR 0023 A8, the attachment cases of AT-003: an image loads only from this ticket's
   * attachment URL, with `src` and `alt` only; every other image source stays out.
   */
  const TICKET = "SEC-INC-48213";
  const ID = "3c5e7a9b-1d2f-4a6c-8e0b-2d4f6a8c0e1b";
  const OWN = `/api/v1/tickets/${TICKET}/attachments/${ID}`;
  const WITH_TICKET = { ...LABELS, ticketId: TICKET };
  const hit = `document.documentElement.dataset.${XSS_MARK}=1`;

  it("keeps this ticket's attachment with src and alt, opening full size", () => {
    const clean = sanitizeHtml(`<p><img src="${OWN}" alt="Screenshot 08:05"></p>`, WITH_TICKET);
    expect(clean).toBe(
      `<p><a href="${OWN}" target="_blank" rel="noopener noreferrer nofollow">` +
        `<img src="${OWN}" alt="Screenshot 08:05"></a></p>`,
    );
    const container = mount(clean);
    expect(inertProblems(container, { ticketId: TICKET })).toEqual([]);
    const strictCheckWithoutTheTicket = inertProblems(container);
    expect(strictCheckWithoutTheTicket).not.toEqual([]);
    container.remove();
  });

  it("drops every image without the ticket, as before", () => {
    expect(sanitizeHtml(`<p><img src="${OWN}" alt="x"></p>`, LABELS)).toBe("<p></p>");
  });

  it("strips handlers and every other attribute from an allowed image", () => {
    const clean = sanitizeHtml(
      `<img src="${OWN}" alt="x" onerror="${hit}" onload="${hit}" srcset="//evil.example/a.png 2x" ` +
        `style="width:1px" id="clobber" name="x" class="ref" title="t" loading="eager" ` +
        `crossorigin="use-credentials" usemap="#m" ismap>`,
      WITH_TICKET,
    );
    const container = mount(clean);
    const image = container.querySelector("img");
    expect(image?.getAttributeNames().sort()).toEqual(["alt", "src"]);
    expect(inertProblems(container, { ticketId: TICKET })).toEqual([]);
    fireEverything(container);
    expect(xssRan()).toBe(false);
    container.remove();
  });

  it("encodes a hostile alt text", () => {
    const clean = sanitizeHtml(
      `<img src="${OWN}" alt="&quot;&gt;&lt;img src=x onerror=${hit}&gt;">`,
      WITH_TICKET,
    );
    const container = mount(clean);
    expect(container.querySelectorAll("img")).toHaveLength(1);
    expect(inertProblems(container, { ticketId: TICKET })).toEqual([]);
    fireEverything(container);
    expect(xssRan()).toBe(false);
    container.remove();
  });

  it.each([
    ["an <img onerror> without a valid source", `<img src=x onerror="${hit}">`],
    ["a javascript: URL", `<img src="javascript:${hit}" alt="x">`],
    ["an obfuscated javascript: URL", `<img src="jav&#x09;ascript:${hit}" alt="x">`],
    ["another ticket's attachment", `<img src="/api/v1/tickets/SEC-INC-48214/attachments/${ID}">`],
    ["a protocol-relative URL", `<img src="//evil.example${OWN}" alt="x">`],
    ["an absolute URL to the same path", `<img src="https://knots.example${OWN}" alt="x">`],
    ["a data: URL", `<img src="data:image/png;base64,iVBORw0KGgo=" alt="x">`],
    ["a blob: URL", `<img src="blob:https://knots.example/1" alt="x">`],
    ["a path traversal", `<img src="/api/v1/tickets/${TICKET}/attachments/../../admin" alt="x">`],
    ["a query suffix", `<img src="${OWN}?download=1" alt="x">`],
    ["a fragment", `<img src="${OWN}#x" alt="x">`],
    ["an upper-case id", `<img src="/api/v1/tickets/${TICKET}/attachments/${ID.toUpperCase()}">`],
    ["a ticket prefix match", `<img src="/api/v1/tickets/${TICKET}0/attachments/${ID}">`],
    ["a non-UUID id", `<img src="/api/v1/tickets/${TICKET}/attachments/1">`],
    ["an image in SVG", `<svg><image href="${OWN}" onload="${hit}"/></svg>`],
    ["a picture source", `<picture><source srcset="//evil.example/x.png"><img src="x"></picture>`],
  ])("drops %s", (_name, payload) => {
    const clean = sanitizeHtml(`<p>${payload}</p>`, WITH_TICKET);
    const container = mount(clean);
    expect(container.querySelector("img, svg, image, picture, source"), clean).toBeNull();
    expect(inertProblems(container, { ticketId: TICKET }), clean).toEqual([]);
    fireEverything(container);
    expect(xssRan()).toBe(false);
    container.remove();
  });

  it("keeps an attachment link only around its own image", () => {
    const serverLinkToAnAttachmentUrlIsNoReferenceLink = `<a href="${OWN}" target="_blank">report</a>`;
    const clean = sanitizeHtml(serverLinkToAnAttachmentUrlIsNoReferenceLink, WITH_TICKET);
    expect(clean).toBe('<a rel="noopener noreferrer nofollow">report</a>');
  });

  it("renders hostile attachment HTML inert in the feed", HEAVY, async () => {
    installFakeActivityApi({
      entries: [
        makeEntry({
          kind: "comment",
          textMd: "x",
          html:
            `<p><img src="${OWN}" alt="ok" onerror="${hit}"></p>` +
            `<p><img src="/api/v1/tickets/SEC-INC-48214/attachments/${ID}"></p>` +
            `<p><img src="//evil.example${OWN}"><img src="javascript:${hit}"></p>`,
        }),
        makeEntry({ kind: "system", textMd: "x", html: `<p><img src="${OWN}" alt="x"></p>` }),
      ],
    });
    await renderFeed();
    const list = await screen.findByRole("list", { name: "Activity" });
    expect(markdownProblems(list, { ticketId: TICKET })).toEqual([]);
    fireEverything(list);
    expect(xssRan()).toBe(false);
    const images = [...list.querySelectorAll('[class~="markdown"] img')];
    expect(images.map((image) => image.getAttribute("src"))).toEqual([OWN]);
  });
});
