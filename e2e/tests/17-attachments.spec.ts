import { createHash } from "node:crypto";

import { expect, test, type APIRequestContext, type Locator, type Page } from "@playwright/test";

import { API_URL } from "../src/env";
import {
  EXIF_CAMERA,
  PNG_COMMENT,
  eicar,
  pngChunkTypes,
  reportPdf,
  screenshotPng,
} from "../src/files";
import { cast, runId } from "../src/people";
import { changesWorld } from "../src/world";

/**
 * Screenshots and files in comments (ADR 0023, AT-006) on the live stack with the mock
 * scanner (VIBESOAR_ATTACHMENT_SCANNER=mock on the API and the worker). R. Keller pastes a
 * console screenshot that carries EXIF into a comment on SEC-INC-48213 and attaches a PDF
 * and the EICAR test file, in one comment: the screenshot shows inline, the PDF becomes
 * downloadable once the worker scanned it, EICAR is blocked with its system note, and the
 * stored image has no metadata. auditor1 reads the files without a composer. On Jana
 * Meier's own request, she sees the files of the requester replies and nothing of an
 * internal comment's files (UI and API).
 */
const people = cast();
changesWorld("comments with files on SEC-INC-48213 and SEC-RPT-48248");
test.afterAll(() => people.close());

const INCIDENT = "SEC-INC-48213";
/** Jana Meier's phishing report from the portal (seed and live reset), SOC L1's queue. */
const REQUEST = "SEC-RPT-48248";
const SIGNATURE = "Eicar-Test-Signature";
const BLOCKED_NOTE = `flagged by the virus scanner (signature ${SIGNATURE}) and is blocked`;
/** One marker per run, so a second run on the same stack finds its own comments. */
const RUN = runId();
const INCIDENT_TEXT = `AT-006 ${RUN}: Defender console after the isolation.`;
const INTERNAL_TEXT = `AT-006 ${RUN}: internal triage notes for the SOC only.`;
const STAFF_REPLY = `AT-006 ${RUN}: the steps we took, for you to keep.`;
const OWN_REPLY = `AT-006 ${RUN}: this is what the mail looked like on my screen.`;
const PDF_NAME = "containment-report.pdf";
const EICAR_NAME = "eicar-test.txt";
const SCREENSHOT = /^screenshot-\d{4}-\d{2}-\d{2}-\d{4}(-\d+)?\.png$/;
const SCAN_TIMEOUT = 90_000;

interface Attachment {
  id: string;
  fileName: string;
  mediaType: string;
  kind: "image" | "document";
  sizeBytes: number;
  sha256: string;
  width: number | null;
  height: number | null;
  scanStatus: string;
  scannerSignature: string | null;
}

interface Entry {
  id: string;
  kind: "comment" | "system";
  textMd: string;
  visibility: string;
  createdAt: string;
  attachments?: Attachment[];
}

interface EntryPage {
  items: Entry[];
  nextCursor?: string | null;
}

/** Every activity entry of `ticketId` the caller reads (all pages). */
async function entries(request: APIRequestContext, ticketId: string): Promise<Entry[]> {
  const found: Entry[] = [];
  let cursor: string | null | undefined;
  do {
    const query = new URLSearchParams({ limit: "200" });
    if (cursor) query.set("cursor", cursor);
    const response = await request.get(`${API_URL}/api/v1/tickets/${ticketId}/activity?${query}`);
    expect(response.status(), `activity of ${ticketId}`).toBe(200);
    const page = (await response.json()) as EntryPage;
    found.push(...page.items);
    cursor = page.nextCursor;
  } while (cursor);
  return found;
}

/** The one comment of `ticketId` whose text contains `marker`. */
async function comment(
  request: APIRequestContext,
  ticketId: string,
  marker: string,
): Promise<Entry> {
  const matching = (await entries(request, ticketId)).filter(
    (entry) => entry.kind === "comment" && entry.textMd.includes(marker),
  );
  expect(matching, `one comment "${marker}" on ${ticketId}`).toHaveLength(1);
  return matching[0] as Entry;
}

function fileOf(entry: Entry, match: (file: Attachment) => boolean, what: string): Attachment {
  const file = (entry.attachments ?? []).find(match);
  expect(file, `${what} on the comment`).toBeDefined();
  return file as Attachment;
}

function attachmentUrl(ticketId: string, attachmentId: string): string {
  return `${API_URL}/api/v1/tickets/${ticketId}/attachments/${attachmentId}`;
}

/** Waits until the worker scanned every document of the comment `marker`. */
async function scanned(
  request: APIRequestContext,
  ticketId: string,
  marker: string,
): Promise<Entry> {
  await expect
    .poll(
      async () =>
        (await comment(request, ticketId, marker)).attachments
          ?.filter((file) => file.kind === "document")
          .map((file) => file.scanStatus)
          .sort(),
      { timeout: SCAN_TIMEOUT, intervals: [1_000, 2_000, 5_000] },
    )
    .not.toContain("scanning");
  return comment(request, ticketId, marker);
}

/**
 * Pastes `data` into `field` as the clipboard would (a ClipboardEvent with a DataTransfer
 * holding one file); the composer's paste handler takes it as a screenshot.
 */
async function paste(field: Locator, name: string, type: string, data: Buffer): Promise<void> {
  await field.evaluate(
    (element, file) => {
      const bytes = Uint8Array.from(atob(file.base64), (c) => c.charCodeAt(0));
      const transfer = new DataTransfer();
      transfer.items.add(new File([bytes], file.name, { type: file.type }));
      element.dispatchEvent(
        new ClipboardEvent("paste", { clipboardData: transfer, bubbles: true, cancelable: true }),
      );
    },
    { base64: data.toString("base64"), name, type },
  );
}

function activity(page: Page): Locator {
  return page.getByRole("region", { name: "Activity" });
}

function postedComment(page: Page, author: string, text: string): Locator {
  return activity(page)
    .getByRole("article", { name: `Comment by @${author}` })
    .filter({ hasText: text });
}

/**
 * The comment's inline images: an `<img>` of the ticket's attachment route inside a link to
 * the same file, in the comment's text. A file the text does not place would show in the
 * list "Attached images" instead (asserted empty where an image is placed).
 */
function inlineImages(scope: Locator, ticketId: string): Locator {
  return scope.locator(`a[href^="/api/v1/tickets/${ticketId}/attachments/"] > img`);
}

function thumbnails(scope: Locator): Locator {
  return scope.getByRole("list", { name: "Attached images" });
}

async function loaded(image: Locator): Promise<void> {
  await expect
    .poll(() => image.evaluate((element) => (element as HTMLImageElement).naturalWidth))
    .toBeGreaterThan(0);
}

async function shot(locator: Locator, name: string): Promise<void> {
  const path = test.info().outputPath(name);
  await locator.screenshot({ path });
  await test.info().attach(name, { path, contentType: "image/png" });
}

async function openIncident(page: Page): Promise<void> {
  await page.goto(`/tickets/${INCIDENT}`);
  await expect(activity(page)).toBeVisible();
}

test("attachments: R. Keller pastes a screenshot and attaches a PDF and the EICAR file", async ({
  browser,
}) => {
  const page = await people.page(browser, "rkeller");
  await openIncident(page);
  const composer = page.getByRole("form", { name: "Add a comment" });
  const box = composer.getByRole("textbox", { name: "Add a comment" });
  await box.fill(INCIDENT_TEXT);

  const chips =
    await test.step("Ctrl+V of a screenshot: a chip, and the reference at the cursor on its own line", async () => {
      await paste(box, "image.png", "image/png", screenshotPng());
      const filesToAttach = composer
        .getByRole("list", { name: "Files to attach" })
        .getByRole("listitem");
      await expect(filesToAttach).toHaveCount(1);
      await expect(box).toHaveValue(
        new RegExp(
          `^${INCIDENT_TEXT.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}\\n!\\[Screenshot \\d{2}:\\d{2}\\]\\(attachment:screenshot-\\d{4}-\\d{2}-\\d{2}-\\d{4}(-\\d+)?\\.png\\)$`,
        ),
      );
      return filesToAttach;
    });

  await test.step("attach files: the PDF and the EICAR file through the file input", async () => {
    await composer.getByLabel("Attach files").setInputFiles([
      { name: PDF_NAME, mimeType: "application/pdf", buffer: reportPdf() },
      { name: EICAR_NAME, mimeType: "text/plain", buffer: eicar() },
    ]);
    await expect(chips).toHaveCount(3);
    for (const name of [PDF_NAME, EICAR_NAME]) {
      await expect(composer.getByRole("button", { name: `Remove ${name}` })).toBeVisible();
    }
    await expect(composer.getByRole("button", { name: /^Remove screenshot-/ })).toBeVisible();
  });
  await test.step("nothing was refused before sending", async () => {
    await expect(composer.getByText(/was not attached/)).toHaveCount(0);
  });
  await shot(composer, "composer-with-chips.png");

  await box.press("Control+Enter");
  await expect(
    page.getByRole("status").filter({ hasText: "Comment added with 3 files." }),
  ).toHaveCount(1);
  await expect(box).toHaveValue("");
  await expect(chips).toHaveCount(0);

  const posted = postedComment(page, "rkeller", INCIDENT_TEXT);
  await expect(posted).toHaveCount(1);
  await test.step("the screenshot shows inline, where the author placed it, and it loads (CSP, CORP)", async () => {
    const inline = inlineImages(posted, INCIDENT);
    await expect(inline).toHaveCount(1);
    await expect(inline).toHaveAttribute("alt", /^Screenshot \d{2}:\d{2}$/);
    await expect(thumbnails(posted)).toHaveCount(0);
    await loaded(inline);
  });
  await test.step("the documents are listed with their names; neither is downloadable before its scan", async () => {
    const files = posted.getByRole("list", { name: "Attached files" }).getByRole("listitem");
    await expect(files).toHaveCount(2);
    await expect(files.filter({ hasText: PDF_NAME })).toHaveCount(1);
    await expect(files.filter({ hasText: EICAR_NAME })).toHaveCount(1);
    await expect(posted.getByRole("link", { name: `Download ${EICAR_NAME}` })).toHaveCount(0);
  });
  await test.step("the API: one comment with the three files, the image re-encoded and not scanned", async () => {
    const entry = await comment(page.request, INCIDENT, INCIDENT_TEXT);
    expect(entry.attachments).toHaveLength(3);
    const image = fileOf(entry, (file) => file.kind === "image", "the screenshot");
    expect(image.fileName).toMatch(SCREENSHOT);
    expect(image).toMatchObject({ mediaType: "image/png", scanStatus: "not_needed", width: 480 });
    expect(image.height).toBe(270);
    for (const name of [PDF_NAME, EICAR_NAME]) {
      const document = fileOf(entry, (file) => file.fileName === name, name);
      expect(document.kind).toBe("document");
      expect(["scanning", "clean", "infected"]).toContain(document.scanStatus);
    }
  });
});

test("attachments: the PDF becomes downloadable after the scan, EICAR is blocked with its note", async ({
  browser,
}) => {
  const page = await people.page(browser, "rkeller");
  const entry = await scanned(page.request, INCIDENT, INCIDENT_TEXT);
  const pdf = fileOf(entry, (file) => file.fileName === PDF_NAME, PDF_NAME);
  const sample = fileOf(entry, (file) => file.fileName === EICAR_NAME, EICAR_NAME);
  expect(pdf).toMatchObject({ scanStatus: "clean", scannerSignature: null });
  expect(sample).toMatchObject({ scanStatus: "infected", scannerSignature: SIGNATURE });

  await openIncident(page);
  const posted = postedComment(page, "rkeller", INCIDENT_TEXT);
  await expect(posted).toHaveCount(1);
  const files = posted.getByRole("list", { name: "Attached files" }).getByRole("listitem");
  const download = files
    .filter({ hasText: PDF_NAME })
    .getByRole("link", { name: `Download ${PDF_NAME}` });
  await expect(download).toBeVisible();
  const blocked = files.filter({ hasText: EICAR_NAME });
  await expect(blocked).toContainText("Blocked: flagged by the virus scanner");
  await expect(blocked).toContainText(`Signature ${SIGNATURE}`);
  await expect(blocked.getByRole("link")).toHaveCount(0);
  await test.step("the worker's system note on the work item: exactly one for this comment's sample (the API: notes since the comment), and shown in the feed", async () => {
    await expect
      .poll(
        async () =>
          (await entries(page.request, INCIDENT)).filter(
            (note) =>
              note.kind === "system" &&
              note.textMd.includes(BLOCKED_NOTE) &&
              Date.parse(note.createdAt) >= Date.parse(entry.createdAt),
          ).length,
        { timeout: 30_000 },
      )
      .toBe(1);
    await page.reload();
    await expect(activity(page).getByText(BLOCKED_NOTE).first()).toBeVisible();
  });
  await shot(posted, "comment-with-screenshot-and-pdf.png");
  await test.step("the download serves exactly the stored bytes, as an attachment that cannot run", async () => {
    const href = await download.getAttribute("href");
    expect(href).toBe(`/api/v1/tickets/${INCIDENT}/attachments/${pdf.id}`);
    const served = await page.request.get(attachmentUrl(INCIDENT, pdf.id));
    expect(served.status()).toBe(200);
    const headers = served.headers();
    expect(headers["content-type"]).toBe("application/pdf");
    expect(headers["content-disposition"]).toMatch(/^attachment;/);
    expect(headers["content-disposition"]).toContain(PDF_NAME);
    expect(headers["x-content-type-options"]).toBe("nosniff");
    expect(headers["content-security-policy"]).toMatch(/^sandbox; default-src 'none'/);
    expect(headers["cross-origin-resource-policy"]).toBe("same-origin");
    expect(headers["cache-control"]).toBe("private, no-store");
    const body = await served.body();
    expect(body.equals(reportPdf())).toBe(true);
    expect(createHash("sha256").update(body).digest("hex")).toBe(pdf.sha256);
  });
  await test.step("the infected file is never served: 409 attachment_not_available, no bytes", async () => {
    const refused = await page.request.get(attachmentUrl(INCIDENT, sample.id));
    expect(refused.status()).toBe(409);
    const reason = await refused.text();
    expect(reason).toContain("attachment_not_available");
    expect(reason).not.toContain("EICAR");
  });
});

test("attachments: a downloaded image has no EXIF, no text chunk, the stored hash", async ({
  browser,
}) => {
  const page = await people.page(browser, "rkeller");
  const entry = await comment(page.request, INCIDENT, INCIDENT_TEXT);
  const image = fileOf(entry, (file) => file.kind === "image", "the screenshot");
  const served = await page.request.get(attachmentUrl(INCIDENT, image.id));
  expect(served.status()).toBe(200);
  expect(served.headers()["content-type"]).toBe("image/png");
  expect(served.headers()["content-disposition"]).toMatch(/^inline/);
  const body = await served.body();
  expect(body.subarray(0, 8).toString("hex")).toBe("89504e470d0a1a0a");
  const chunks = pngChunkTypes(body);
  expect(chunks[0]).toBe("IHDR");
  expect(chunks.at(-1)).toBe("IEND");
  await test.step("the uploaded file had eXIf (camera model, GPS) and tEXt; the stored one has neither", async () => {
    expect(pngChunkTypes(screenshotPng())).toEqual(["IHDR", "eXIf", "tEXt", "IDAT", "IEND"]);
    for (const metadata of ["eXIf", "tEXt", "iTXt", "zTXt", "iCCP"]) {
      expect(chunks, `no ${metadata} chunk`).not.toContain(metadata);
    }
    expect(body.includes(Buffer.from(EXIF_CAMERA))).toBe(false);
    expect(body.includes(Buffer.from(PNG_COMMENT))).toBe(false);
    expect(body.includes(Buffer.from("MM\0*"))).toBe(false);
  });
  expect(createHash("sha256").update(body).digest("hex")).toBe(image.sha256);
  expect(body.length).toBe(image.sizeBytes);
});

test("attachments: auditor1 sees the files and has no composer", async ({ browser }) => {
  const page = await people.page(browser, "auditor1");
  await openIncident(page);
  const posted = postedComment(page, "rkeller", INCIDENT_TEXT);
  await expect(posted).toHaveCount(1);
  const inline = inlineImages(posted, INCIDENT);
  await expect(inline).toHaveCount(1);
  await loaded(inline);
  await expect(posted.getByRole("link", { name: `Download ${PDF_NAME}` })).toBeVisible();
  await expect(posted.getByText("Blocked: flagged by the virus scanner")).toBeVisible();
  await test.step("read only: no composer, so no file input either", async () => {
    await expect(page.getByRole("form", { name: "Add a comment" })).toHaveCount(0);
    await expect(page.getByLabel("Attach files")).toHaveCount(0);
  });

  const entry = await comment(page.request, INCIDENT, INCIDENT_TEXT);
  const pdf = fileOf(entry, (file) => file.fileName === PDF_NAME, PDF_NAME);
  expect((await page.request.get(attachmentUrl(INCIDENT, pdf.id))).status()).toBe(200);
  const write = await page.request.post(`${API_URL}/api/v1/tickets/${INCIDENT}/comments`, {
    data: {
      textMd: "auditor e2e: never stored",
      attachments: [
        {
          fileName: PDF_NAME,
          mediaType: "application/pdf",
          contentBase64: reportPdf().toString("base64"),
        },
      ],
    },
  });
  expect(write.status()).toBe(403);
});

test("attachments: Jana Meier sees only the files of requester replies on her own request", async ({
  browser,
}) => {
  const { analyst, internalImage } =
    await test.step("A. Vogel (SOC L1) writes an internal comment with a screenshot on the report…", async () => {
      const analyst = await people.page(browser, "avogel");
      await analyst.goto(`/tickets/${REQUEST}`);
      await expect(activity(analyst)).toBeVisible();
      const composer = analyst.getByRole("form", { name: "Add a comment" });
      const box = composer.getByRole("textbox", { name: "Add a comment" });
      await box.fill(INTERNAL_TEXT);
      await paste(box, "image.png", "image/png", screenshotPng());
      await expect(
        composer.getByRole("list", { name: "Files to attach" }).getByRole("listitem"),
      ).toHaveCount(1);
      await box.press("Control+Enter");
      await expect(
        analyst.getByRole("status").filter({ hasText: "Comment added with 1 file." }),
      ).toHaveCount(1);
      const internal = await comment(analyst.request, REQUEST, INTERNAL_TEXT);
      expect(internal.visibility).toBe("internal");
      const internalImage = fileOf(internal, (file) => file.kind === "image", "the internal image");
      return { analyst, internalImage };
    });
  await test.step("…and a reply to the requester with a PDF (requester visibility, through the API)", async () => {
    const reply = await analyst.request.post(`${API_URL}/api/v1/tickets/${REQUEST}/comments`, {
      data: {
        textMd: STAFF_REPLY,
        visibility: "requester",
        attachments: [
          {
            fileName: PDF_NAME,
            mediaType: "application/pdf",
            contentBase64: reportPdf().toString("base64"),
          },
        ],
      },
    });
    expect(reply.status(), await reply.text()).toBe(201);
  });
  const { page, context } =
    await test.step("Jana Meier replies in the portal with a pasted screenshot", async () => {
      const { page, context } = await people.get(browser, "jmeier");
      await page.goto(`/portal/requests/${REQUEST}`);
      const form = page.getByRole("form", { name: "Reply" });
      const field = form.getByRole("textbox", { name: "Your reply" });
      await field.fill(OWN_REPLY);
      await paste(field, "image.png", "image/png", screenshotPng());
      await expect(
        form.getByRole("list", { name: "Files to attach" }).getByRole("listitem"),
      ).toHaveCount(1);
      await expect(field).toHaveValue(/!\[Screenshot \d{2}:\d{2}\]\(attachment:screenshot-/);
      await form.getByRole("button", { name: "Send the reply" }).click();
      await expect(field).toHaveValue("");
      return { page, context };
    });
  await test.step("once the staff reply's PDF is scanned she sees her screenshot inline and can download the PDF", async () => {
    await scanned(context.request, REQUEST, STAFF_REPLY);
    await page.reload();
    const replies = page.getByRole("main").getByRole("region", { name: "Replies and updates" });
    const own = replies.getByRole("listitem").filter({ hasText: OWN_REPLY });
    await expect(own).toHaveCount(1);
    const ownImage = inlineImages(own, REQUEST);
    await expect(ownImage).toHaveCount(1);
    await expect(thumbnails(own)).toHaveCount(0);
    await loaded(ownImage);
    const staff = replies.getByRole("listitem").filter({ hasText: STAFF_REPLY });
    await expect(staff.getByRole("link", { name: `Download ${PDF_NAME}` })).toBeVisible();
  });
  await test.step("nothing of the internal comment: not its text, not its file", async () => {
    await expect(page.getByRole("main")).not.toContainText(INTERNAL_TEXT);
    await expect(page.locator(`img[src$="/attachments/${internalImage.id}"]`)).toHaveCount(0);
  });
  await test.step("the API gives her the same: only the requester replies' files; the internal one is 404", async () => {
    const visible = await entries(context.request, REQUEST);
    const ids = visible.flatMap((entry) => (entry.attachments ?? []).map((file) => file.id));
    expect(ids).not.toContain(internalImage.id);
    expect(JSON.stringify(visible)).not.toContain(INTERNAL_TEXT);
    const mine = await comment(context.request, REQUEST, OWN_REPLY);
    const staffReply = await comment(context.request, REQUEST, STAFF_REPLY);
    expect(mine.attachments).toHaveLength(1);
    expect(staffReply.attachments).toHaveLength(1);
    for (const entry of [mine, staffReply]) {
      expect(entry.visibility).toBe("requester");
      for (const file of entry.attachments ?? []) {
        expect((await context.request.get(attachmentUrl(REQUEST, file.id))).status()).toBe(200);
      }
    }
    expect((await context.request.get(attachmentUrl(REQUEST, internalImage.id))).status()).toBe(
      404,
    );
  });
});
