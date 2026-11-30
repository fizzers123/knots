import { fireEvent, screen, waitFor, within } from "@testing-library/react";
import { http, HttpResponse } from "msw";
import { describe, expect, it } from "vitest";

import { apiUrl, server } from "../shell/test/server";
import { MARKDOWN_MAX_LENGTH } from "./api";
import { sanitizeHtml } from "./sanitize";
import { fakeRender, installFakeActivityApi } from "./test/fakeApi";
import { renderFeed } from "./test/harness";

async function setup() {
  const api = installFakeActivityApi({ entries: [] });
  const rendered = await renderFeed();
  const field = await screen.findByRole("textbox", { name: "Add a comment" });
  return { ...rendered, api, field };
}

function markdownIn(element: HTMLElement): HTMLElement {
  const block = element.querySelector<HTMLElement>('[class~="markdown"]');
  if (block === null) throw new Error("no rendered markdown");
  return block;
}

describe("tabs", () => {
  it("follow the WAI-ARIA tabs pattern", async () => {
    const { user } = await setup();
    const write = screen.getByRole("tab", { name: "Write" });
    const preview = screen.getByRole("tab", { name: "Preview" });
    expect(screen.getByRole("tablist", { name: "Comment editor" })).toBeInstanceOf(HTMLElement);
    expect(write.getAttribute("aria-selected")).toBe("true");
    expect([write.tabIndex, preview.tabIndex]).toEqual([0, -1]);

    write.focus();
    await user.keyboard("{ArrowRight}");
    expect(document.activeElement).toBe(preview);
    expect(preview.getAttribute("aria-selected")).toBe("true");
    const panel = screen.getByRole("tabpanel", { name: "Preview" });
    expect(preview.getAttribute("aria-controls")).toBe(panel.id);
    expect(screen.queryByRole("toolbar")).toBeNull();

    await user.keyboard("{Home}");
    expect(document.activeElement).toBe(write);
    await user.keyboard("{End}");
    expect(document.activeElement).toBe(preview);
    await user.keyboard("{ArrowRight}");
    expect(document.activeElement).toBe(write);
  });
});

describe("toolbar", () => {
  it("has one tab stop and moves with the arrow keys", async () => {
    const { user } = await setup();
    const toolbar = screen.getByRole("toolbar", { name: "Formatting" });
    const tools = within(toolbar).getAllByRole("button");
    expect(tools.map((tool) => tool.getAttribute("aria-label"))).toEqual([
      "Bold (Ctrl+B)",
      "Italic (Ctrl+I)",
      "Code",
      "Link",
      "Bulleted list",
      "Task list",
      "Quote",
    ]);
    expect(tools.filter((tool) => tool.tabIndex === 0)).toHaveLength(1);
    tools[0]?.focus();
    await user.keyboard("{ArrowRight}{ArrowRight}");
    expect(document.activeElement).toBe(tools[2]);
    await user.keyboard("{ArrowLeft}{ArrowLeft}{ArrowLeft}");
    expect(document.activeElement).toBe(tools[6]);
    await user.keyboard("{Home}");
    expect(document.activeElement).toBe(tools[0]);
  });

  it("formats the selection and keeps it selected", async () => {
    const { user, field } = await setup();
    await user.type(field, "please check");
    const textarea = field as HTMLTextAreaElement;
    textarea.setSelectionRange(7, 12);
    await user.click(screen.getByRole("button", { name: "Bold (Ctrl+B)" }));
    expect(textarea.value).toBe("please **check**");
    expect([textarea.selectionStart, textarea.selectionEnd]).toEqual([9, 14]);
    expect(document.activeElement).toBe(textarea);

    await user.click(screen.getByRole("button", { name: "Task list" }));
    expect(textarea.value).toBe("- [ ] please **check**");
    await user.click(screen.getByRole("button", { name: "Quote" }));
    expect(textarea.value).toBe("> - [ ] please **check**");
  });

  it("applies Ctrl+B and Ctrl+I in the text field", async () => {
    const { user, field } = await setup();
    await user.type(field, "x");
    (field as HTMLTextAreaElement).setSelectionRange(0, 1);
    await user.keyboard("{Control>}b{/Control}");
    expect(field).toHaveProperty("value", "**x**");
    await user.keyboard("{Control>}i{/Control}");
    expect(field).toHaveProperty("value", "**_x_**");
  });
});

describe("preview", () => {
  it("says there is nothing to preview without calling the API", async () => {
    const { user, api } = await setup();
    await user.click(screen.getByRole("tab", { name: "Preview" }));
    expect(screen.getByText("Nothing to preview.")).toBeInstanceOf(HTMLElement);
    expect(api.previews).toEqual([]);
  });

  it("asks the server with the ticket id and shows its HTML; back to Write keeps the text", async () => {
    const { user, api, field } = await setup();
    await user.type(field, "See SEC-INC-48213 and **this**");
    await user.click(screen.getByRole("tab", { name: "Preview" }));
    const panel = screen.getByRole("tabpanel", { name: "Preview" });
    await waitFor(() =>
      expect(within(panel).getByRole("link", { name: "SEC-INC-48213" })).toBeInstanceOf(
        HTMLElement,
      ),
    );
    expect(panel.querySelector("strong")?.textContent).toBe("this");
    expect(api.previews).toEqual([
      { textMd: "See SEC-INC-48213 and **this**", ticketId: "SEC-INC-48213" },
    ]);

    const backToWrite = screen.getByRole("tab", { name: "Write" });
    await user.click(backToWrite);
    expect(field).toHaveProperty("value", "See SEC-INC-48213 and **this**");
  });

  it("equals the stored result for the same text", async () => {
    const { user, field } = await setup();
    const text = "Rule #88 is wider than FW-REQ-31402. @rkeller please **check**.";
    fireEvent.change(field, { target: { value: text } });
    await user.click(screen.getByRole("tab", { name: "Preview" }));
    const panel = screen.getByRole("tabpanel", { name: "Preview" });
    await waitFor(() => expect(panel.querySelector("strong")).not.toBeNull());
    const previewHtml = markdownIn(panel).innerHTML;

    await user.keyboard("{Control>}{Enter}{/Control}");
    const card = await screen.findByRole("article", { name: "Comment by @rkeller" });
    const storedHtml = markdownIn(card).innerHTML;

    expect(storedHtml).toBe(previewHtml);
    expect(previewHtml).toBe(sanitizeHtml(fakeRender(text), { taskDone: "", taskOpen: "" }));
    expect(screen.getByRole("tab", { name: "Write" }).getAttribute("aria-selected")).toBe("true");
  });

  it("shows an error when the preview fails", async () => {
    const { user, field } = await setup();
    server.use(
      http.post(apiUrl("/markdown/preview"), () =>
        HttpResponse.json({ code: "rate_limited", message: "x" }, { status: 429 }),
      ),
    );
    await user.type(field, "x");
    await user.click(screen.getByRole("tab", { name: "Preview" }));
    expect(await screen.findByText("The preview could not be rendered.")).toBeInstanceOf(
      HTMLElement,
    );
  });
});

describe("limits", () => {
  it("rejects text over the contract limit", async () => {
    const { field, api } = await setup();
    fireEvent.change(field, { target: { value: "a".repeat(MARKDOWN_MAX_LENGTH + 1) } });
    expect(screen.getByRole("alert").textContent).toBe(
      "A comment can have at most 20,000 characters.",
    );
    expect(field.getAttribute("aria-invalid")).toBe("true");
    expect(screen.getByRole("button", { name: "Comment" })).toHaveProperty("disabled", true);
    fireEvent.keyDown(field, { key: "Enter", ctrlKey: true });
    expect(api.entries).toEqual([]);
  });
});
