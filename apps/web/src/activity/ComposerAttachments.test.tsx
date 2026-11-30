import { fireEvent, screen, waitFor, within } from "@testing-library/react";
import { schemas } from "@vibesoar/contracts-ts";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { FILES, file } from "./test/files";
import { installFakeActivityApi } from "./test/fakeApi";
import { renderFeed } from "./test/harness";

const SCREENSHOT = "screenshot-2026-11-06-1432.png";
const TYPE_REFUSAL =
  "Comments keep screenshots and documents. Send a suspicious file to the sandbox from the work item instead.";

let created: string[] = [];
let revoked: string[] = [];

/** The screenshot is named after 14:32 local time; only the clock is faked. */
const SCREENSHOT_TAKEN_AT = new Date(2026, 10, 6, 14, 32, 5);

beforeEach(() => {
  vi.useFakeTimers({ toFake: ["Date"] });
  vi.setSystemTime(SCREENSHOT_TAKEN_AT);
  created = [];
  revoked = [];
  recordObjectUrls();
});

/** jsdom has no object URLs; these record what the composer creates and revokes. */
function recordObjectUrls(): void {
  Object.defineProperty(URL, "createObjectURL", {
    configurable: true,
    writable: true,
    value: () => {
      const url = `blob:https://knots.test/${created.length + 1}`;
      created.push(url);
      return url;
    },
  });
  Object.defineProperty(URL, "revokeObjectURL", {
    configurable: true,
    writable: true,
    value: (url: string) => {
      revoked.push(url);
    },
  });
}

afterEach(() => {
  vi.useRealTimers();
  Reflect.deleteProperty(URL, "createObjectURL");
  Reflect.deleteProperty(URL, "revokeObjectURL");
});

async function setup(options: Parameters<typeof installFakeActivityApi>[0] = {}) {
  const api = installFakeActivityApi({ entries: [], ...options });
  const rendered = await renderFeed();
  const field = await screen.findByRole<HTMLTextAreaElement>("textbox", { name: "Add a comment" });
  const form = screen.getByRole("form", { name: "Add a comment" });
  return { ...rendered, api, field, form };
}

function paste(target: HTMLElement, files: File[]) {
  fireEvent.paste(target, { clipboardData: { files, items: [], types: ["Files"] } });
}

function chips(): HTMLElement[] {
  const list = screen.queryByRole("list", { name: "Files to attach" });
  return list === null ? [] : within(list).getAllByRole("listitem");
}

function status(form: HTMLElement): string {
  return within(form).getByRole("status").textContent ?? "";
}

describe("paste into the work item's comment composer (ADR 0023 A1, AT-005)", () => {
  it("adds an image and a file as chips and places the image at the cursor", async () => {
    const { field, form } = await setup();
    fireEvent.change(field, { target: { value: "Console after isolation:" } });
    paste(field, [FILES.clipboardPng(), FILES.pdf()]);

    await waitFor(() => expect(chips()).toHaveLength(2));
    const [image, pdf] = chips() as [HTMLElement, HTMLElement];
    expect(image.textContent).toContain(SCREENSHOT);
    expect(image.textContent).toContain("70 B");
    expect(image.querySelector("img")?.getAttribute("src")).toBe(created[0]);
    expect(image.querySelector("img")?.getAttribute("alt")).toBe("");
    expect(pdf.textContent).toContain("defender-isolation-report.pdf");
    expect(pdf.querySelector("img")).toBeNull();
    expect(created).toHaveLength(1);

    expect(field.value).toBe(
      `Console after isolation:\n![Screenshot 14:32](attachment:${SCREENSHOT})`,
    );
    expect(status(form)).toBe("2 files attached.");
  });

  it("names a second screenshot of the same minute with a suffix", async () => {
    const { field } = await setup();
    paste(field, [FILES.clipboardPng()]);
    await waitFor(() => expect(chips()).toHaveLength(1));
    paste(field, [FILES.clipboardPng()]);
    await waitFor(() => expect(chips()).toHaveLength(2));
    expect(chips().map((chip) => chip.querySelector('[class~="name"]')?.textContent)).toEqual([
      SCREENSHOT,
      "screenshot-2026-11-06-1432-2.png",
    ]);
    expect(field.value).toBe(
      `![Screenshot 14:32](attachment:${SCREENSHOT})\n` +
        "![Screenshot 14:32](attachment:screenshot-2026-11-06-1432-2.png)",
    );
  });

  it("leaves a text paste to the field", async () => {
    const { field } = await setup();
    const notPrevented = fireEvent.paste(field, {
      clipboardData: { files: [], items: [], types: ["text/plain"] },
    });
    expect(notPrevented).toBe(true);
    expect(chips()).toHaveLength(0);
  });
});

describe("pre-send checks", () => {
  it("refuses a type with the reason and never sends it", async () => {
    const { user, field, form, api } = await setup();
    await user.type(field, "Sample attached.");
    paste(field, [FILES.exe(), FILES.log()]);
    await waitFor(() => expect(chips()).toHaveLength(1));
    expect(form.textContent).toContain(`invoice.pdf.exe was not attached. ${TYPE_REFUSAL}`);
    expect(status(form)).toContain("1 file attached.");
    expect(status(form)).toContain(TYPE_REFUSAL);

    await user.click(screen.getByRole("button", { name: "Comment" }));
    await waitFor(() => expect(api.bodies).toHaveLength(1));
    const body = schemas.CreateCommentBody.parse(api.bodies[0]);
    expect(body.attachments?.map((a) => a.fileName)).toEqual(["proxy-0742.log"]);
    expect(JSON.stringify(api.bodies)).not.toContain("invoice.pdf.exe");
  });

  it("refuses a name with a control character without showing it", async () => {
    const { field, form } = await setup();
    paste(field, [file("x", "evil\u0001name.txt", "text/plain")]);
    await waitFor(() => expect(form.textContent).toContain("its name has a slash"));
    expect(form.textContent).not.toContain("evil");
    expect(chips()).toHaveLength(0);
  });

  it("takes at most 5 files per comment", async () => {
    const { field, form } = await setup();
    paste(
      field,
      [1, 2, 3, 4, 5, 6].map((n) => FILES.pdf(`report-${n}.pdf`)),
    );
    await waitFor(() => expect(chips()).toHaveLength(5));
    expect(form.textContent).toContain(
      "report-6.pdf was not attached: a comment takes at most 5 files.",
    );
  });

  it("refuses a file over 10 MB", async () => {
    const { field, form } = await setup();
    paste(field, [file(new Uint8Array(10 * 1024 * 1024 + 1), "capture.log", "text/plain")]);
    await waitFor(() =>
      expect(form.textContent).toContain(
        "capture.log was not attached: a file can have at most 10 MB.",
      ),
    );
    expect(chips()).toHaveLength(0);
  });

  it("stops a reference to a file that is not attached", async () => {
    const { user, field, form, api } = await setup();
    fireEvent.change(field, { target: { value: "See ![x](attachment:missing.png)" } });
    await user.click(screen.getByRole("button", { name: "Comment" }));
    expect(within(form).getByRole("alert").textContent).toBe(
      "The text places missing.png, which is not attached. Attach the file or remove the reference.",
    );
    expect(api.bodies).toHaveLength(0);
  });
});

describe("chips", () => {
  it("remove revokes the blob: URL and takes the reference out of the text", async () => {
    const { user, field, form } = await setup();
    fireEvent.change(field, { target: { value: "Before" } });
    paste(field, [FILES.clipboardPng()]);
    await waitFor(() => expect(chips()).toHaveLength(1));
    expect(field.value).toContain(`attachment:${SCREENSHOT}`);

    const remove = screen.getByRole("button", { name: `Remove ${SCREENSHOT}` });
    remove.focus();
    await user.keyboard("{Enter}");
    expect(revoked).toEqual([created[0]]);
    expect(chips()).toHaveLength(0);
    expect(field.value).toBe("Before\n");
    expect(status(form)).toBe(`Removed ${SCREENSHOT}.`);
  });

  it("shows the file icon when the page does not allow blob: images", async () => {
    const { field } = await setup();
    paste(field, [FILES.png()]);
    await waitFor(() => expect(chips()).toHaveLength(1));
    const image = chips()[0]?.querySelector("img");
    if (image == null) throw new Error("no thumbnail");
    fireEvent.error(image);
    expect(chips()[0]?.querySelector("img")).toBeNull();
    expect(chips()[0]?.querySelector('svg[aria-hidden="true"]')).not.toBeNull();
  });
});

describe("drop and attach", () => {
  it("adds dropped files", async () => {
    const { form } = await setup();
    fireEvent.dragEnter(form, { dataTransfer: { files: [], types: ["Files"] } });
    expect(form.getAttribute("data-dragging")).toBe("true");
    expect(form.textContent).toContain("Drop files to attach them");
    fireEvent.drop(form, { dataTransfer: { files: [FILES.pdf()], types: ["Files"] } });
    await waitFor(() => expect(chips()).toHaveLength(1));
    expect(form.hasAttribute("data-dragging")).toBe(false);
  });

  it("attaches picked files with the keyboard-reachable Attach files control, a picked image named in the text", async () => {
    const { user, field } = await setup();
    const input = screen.getByLabelText<HTMLInputElement>("Attach files");
    expect(input.type).toBe("file");
    expect(input.multiple).toBe(true);
    expect(input.tabIndex).toBe(0);
    field.focus();
    await user.tab();
    expect(document.activeElement).toBe(input);

    await user.upload(input, [FILES.png(), FILES.log()]);
    await waitFor(() => expect(chips()).toHaveLength(2));
    expect(field.value).toBe("![console](attachment:console.png)");
  });
});

describe("send", () => {
  it("sends the files with the comment as the contract says, revokes the thumbnails and shows the screenshot inline and the PDF as scanning", async () => {
    const { user, field, form, api } = await setup();
    await user.type(field, "Isolation report attached.");
    paste(field, [FILES.clipboardPng(), FILES.pdf()]);
    await waitFor(() => expect(chips()).toHaveLength(2));

    await user.click(screen.getByRole("button", { name: "Comment" }));
    await waitFor(() => expect(status(form)).toBe("Comment added with 2 files."));

    expect(api.bodies).toHaveLength(1);
    const parsed = schemas.CreateCommentBody.safeParse(api.bodies[0]);
    expect(parsed.success).toBe(true);
    expect(api.bodies[0]).toEqual({
      textMd: `Isolation report attached.\n![Screenshot 14:32](attachment:${SCREENSHOT})`,
      attachments: [
        {
          fileName: SCREENSHOT,
          mediaType: "image/png",
          contentBase64: Buffer.from(FILES.pngBytes()).toString("base64"),
        },
        {
          fileName: "defender-isolation-report.pdf",
          mediaType: "application/pdf",
          contentBase64: Buffer.from("%PDF-1.7\n1 0 obj\n<<>>\nendobj\n%%EOF\n").toString("base64"),
        },
      ],
    });
    expect(revoked).toEqual(created);
    expect(chips()).toHaveLength(0);
    expect(field.value).toBe("");

    const card = await screen.findByRole("article", { name: "Comment by @rkeller" });
    const inline = card.querySelector('[class~="markdown"] img');
    expect(inline?.getAttribute("src")).toMatch(
      /^\/api\/v1\/tickets\/SEC-INC-48213\/attachments\/[0-9a-f-]{36}$/,
    );
    expect(inline?.getAttribute("alt")).toBe("Screenshot 14:32");
    expect(within(card).getByText("Scanning…")).toBeInstanceOf(HTMLElement);
  });

  it("sends a comment without files exactly as before", async () => {
    const { user, field, api } = await setup();
    await user.type(field, "No files.");
    await user.click(screen.getByRole("button", { name: "Comment" }));
    await waitFor(() => expect(api.bodies).toHaveLength(1));
    expect(api.bodies[0]).toEqual({ textMd: "No files." });
  });

  it("keeps the files and explains the server's refusal", async () => {
    const { user, field, form } = await setup({
      commentStatus: 422,
      commentCode: "attachment_scanner_missing",
    });
    await user.type(field, "Report attached.");
    paste(field, [FILES.pdf()]);
    await waitFor(() => expect(chips()).toHaveLength(1));
    await user.click(screen.getByRole("button", { name: "Comment" }));
    expect((await within(form).findByRole("alert")).textContent).toBe(
      "Documents cannot be attached right now: no virus scanner is configured. Screenshots still work.",
    );
    expect(chips()).toHaveLength(1);
    expect(field.value).toBe("Report attached.");
  });
});
