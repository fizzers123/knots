import { screen, waitFor, within } from "@testing-library/react";
import { afterEach, describe, expect, it } from "vitest";

import type { StoredAttachment } from "./api";
import { installFakeActivityApi, makeEntry } from "./test/fakeApi";
import { renderFeed } from "./test/harness";

const TICKET = "SEC-INC-48213";
const ENTRY = "6f1c2b0e-1d2a-4c3b-9e8f-0a1b2c3d4e5f";
const SHA_PDF = "c35b21d6ca39aa7cc3b79a705d989f1a6e88b99ab43988d74048799e3db926a3";
const url = (id: string) => `/api/v1/tickets/${TICKET}/attachments/${id}`;

function stored(overrides: Partial<StoredAttachment> & Pick<StoredAttachment, "id">) {
  const file: StoredAttachment = {
    ticketId: TICKET,
    entryId: ENTRY,
    fileName: "defender-isolation-report.pdf",
    mediaType: "application/pdf",
    kind: "document",
    sizeBytes: 48213,
    sha256: SHA_PDF,
    width: null,
    height: null,
    scanStatus: "clean",
    scannerSignature: null,
    createdBy: "avogel",
    createdAt: "2026-10-27T08:05:00Z",
    ...overrides,
  };
  return file;
}

const IMAGE = stored({
  id: "3c5e7a9b-1d2f-4a6c-8e0b-2d4f6a8c0e1b",
  fileName: "screenshot-2026-10-27-0805.png",
  mediaType: "image/png",
  kind: "image",
  sizeBytes: 70,
  sha256: "6b7fa434f92a8b80aab02d9bf1a12e49ffcae424e4013a1c4f68b67e3d2bbcd0",
  width: 1280,
  height: 720,
  scanStatus: "not_needed",
});
const CLEAN = stored({ id: "5e7a9c1d-3f5b-4c8e-a0d2-4f6b8d0a2c3e" });
const SCANNING = stored({
  id: "7a9c1e3f-5b7d-4e0a-b2c4-6d8f0b2d4e5f",
  fileName: "proxy-0742.log",
  mediaType: "text/plain",
  sizeBytes: 61,
  scanStatus: "scanning",
});
const INFECTED = stored({
  id: "9c1e3f5b-7d9f-4a2c-84e6-8f0b2d4f6a7b",
  fileName: "eicar.txt",
  mediaType: "text/plain",
  sizeBytes: 68,
  sha256: "fe796dcce928a3876beb11ba9d0df018f810cc4760289b92eb16e1430a9c44f0",
  scanStatus: "infected",
  scannerSignature: "Win.Test.EICAR_HDB-1",
});
const FAILED = stored({
  id: "b1e3f5a7-9d1b-4c3e-a6f8-0b2d4f6a8c9d",
  fileName: "export.csv",
  mediaType: "text/csv",
  scanStatus: "failed",
});

function comment(attachments: StoredAttachment[], html = "<p>Evidence attached.</p>") {
  return makeEntry({
    id: ENTRY,
    kind: "comment",
    actorId: "avogel",
    textMd: "Evidence attached.",
    html,
    attachments,
  });
}

async function card() {
  return screen.findByRole("article", { name: "Comment by @avogel" });
}

const clipboard = Object.getOwnPropertyDescriptor(navigator, "clipboard");
afterEach(() => {
  if (clipboard === undefined) Reflect.deleteProperty(navigator, "clipboard");
  else Object.defineProperty(navigator, "clipboard", clipboard);
});

/** Called after user-event's setup, which installs a clipboard stub of its own. */
function replaceTheClipboardStubOfUserEventSetup(): string[] {
  const written: string[] = [];
  Object.defineProperty(navigator, "clipboard", {
    configurable: true,
    value: { writeText: (text: string) => Promise.resolve(void written.push(text)) },
  });
  return written;
}

describe("a comment's stored documents in the feed (ADR 0023 A5 to A8, AT-005)", () => {
  it("show the three states: Scanning…, Download and Blocked", async () => {
    installFakeActivityApi({ entries: [comment([SCANNING, CLEAN, INFECTED, FAILED])] });
    await renderFeed();
    const files = within(await card()).getByRole("list", { name: "Attached files" });
    const [scanning, clean, infected, failed] = within(files).getAllByRole("listitem") as [
      HTMLElement,
      HTMLElement,
      HTMLElement,
      HTMLElement,
    ];

    expect(within(scanning).getByText("Scanning…")).toBeInstanceOf(HTMLElement);
    expect(within(scanning).queryByRole("link")).toBeNull();

    const download = within(clean).getByRole("link", {
      name: "Download defender-isolation-report.pdf",
    });
    expect(download.textContent).toBe("Download");
    expect(download.getAttribute("href")).toBe(url(CLEAN.id));
    expect(download.getAttribute("download")).toBe("defender-isolation-report.pdf");
    expect(clean.textContent).toContain("47 KB");
    expect(clean.textContent).toContain("c35b21d6ca39");
    expect(clean.textContent).not.toContain(SHA_PDF);

    expect(within(infected).getByText("Blocked: flagged by the virus scanner")).toBeInstanceOf(
      HTMLElement,
    );
    expect(infected.textContent).toContain("Signature Win.Test.EICAR_HDB-1");
    expect(infected.textContent).toContain("68 B");
    expect(within(infected).queryByRole("link")).toBeNull();
    expect(infected.querySelector("a, img")).toBeNull();

    expect(within(failed).getByText("Scan failed: held for a platform admin")).toBeInstanceOf(
      HTMLElement,
    );
    expect(within(failed).queryByRole("link")).toBeNull();
  });

  it("copy the full SHA-256 and announce it", async () => {
    installFakeActivityApi({ entries: [comment([CLEAN])] });
    const { user } = await renderFeed();
    const written = replaceTheClipboardStubOfUserEventSetup();
    const entry = await card();
    await user.click(
      within(entry).getByRole("button", {
        name: "Copy the SHA-256 of defender-isolation-report.pdf",
      }),
    );
    expect(written).toEqual([SHA_PDF]);
    await waitFor(() =>
      expect(within(entry).getByRole("status").textContent).toBe(
        "SHA-256 of defender-isolation-report.pdf copied.",
      ),
    );
  });

  it("show the full hash to select when the clipboard refuses", async () => {
    installFakeActivityApi({ entries: [comment([CLEAN])] });
    const { user } = await renderFeed();
    Object.defineProperty(navigator, "clipboard", {
      configurable: true,
      value: { writeText: () => Promise.reject(new Error("denied")) },
    });
    const entry = await card();
    await user.click(within(entry).getByRole("button", { name: /Copy the SHA-256/ }));
    await waitFor(() => expect(entry.textContent).toContain(SHA_PDF));
  });
});

describe("a comment's stored images in the feed (ADR 0023 A5 to A8, AT-005)", () => {
  it("show as thumbnails that open full size in a new tab", async () => {
    installFakeActivityApi({ entries: [comment([IMAGE])] });
    await renderFeed();
    const images = within(await card()).getByRole("list", { name: "Attached images" });
    const link = within(images).getByRole("link", {
      name: "Open screenshot-2026-10-27-0805.png full size",
    });
    expect(link.getAttribute("href")).toBe(url(IMAGE.id));
    expect(link.getAttribute("target")).toBe("_blank");
    expect(link.getAttribute("rel")).toBe("noopener noreferrer");
    const thumb = link.querySelector("img");
    expect(thumb?.getAttribute("src")).toBe(url(IMAGE.id));
    expect(thumb?.getAttribute("alt")).toBe("screenshot-2026-10-27-0805.png");
    expect(thumb?.getAttribute("width")).toBe("1280");
  });

  it("placed in the text stay inline, get their file name as alt and are not repeated", async () => {
    installFakeActivityApi({
      entries: [
        comment([IMAGE, CLEAN], `<p>Console:</p><p><img src="${url(IMAGE.id)}" alt=""></p>`),
      ],
    });
    await renderFeed();
    const entry = await card();
    const inline = entry.querySelector('[class~="markdown"] img');
    expect(inline?.getAttribute("src")).toBe(url(IMAGE.id));
    expect(inline?.getAttribute("alt")).toBe("screenshot-2026-10-27-0805.png");
    expect(inline?.closest("a")?.getAttribute("href")).toBe(url(IMAGE.id));
    expect(within(entry).queryByRole("list", { name: "Attached images" })).toBeNull();
    expect(within(entry).getByRole("list", { name: "Attached files" })).toBeInstanceOf(HTMLElement);
  });

  it("of another ticket never load in a comment", async () => {
    const other = "/api/v1/tickets/SEC-INC-48214/attachments/3c5e7a9b-1d2f-4a6c-8e0b-2d4f6a8c0e1b";
    installFakeActivityApi({
      entries: [comment([], `<p>x <img src="${other}" alt="other"></p>`)],
    });
    await renderFeed();
    const entry = await card();
    expect(entry.querySelector("img")).toBeNull();
  });

  it("never show in a system note", async () => {
    installFakeActivityApi({
      entries: [
        makeEntry({ kind: "system", html: `<p>note <img src="${url(IMAGE.id)}" alt="x"></p>` }),
      ],
    });
    await renderFeed();
    const list = await screen.findByRole("list", { name: "Activity" });
    expect(list.querySelector("img")).toBeNull();
  });
});
