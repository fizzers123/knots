import { operations, schemas, type AttachmentUpload } from "@vibesoar/contracts-ts";
import { http, HttpResponse, type HttpHandler, type JsonBodyType } from "msw";

import type { ActivityEntry, StoredAttachment } from "./api";
import { attachmentUrl } from "./attachments";

const API = "/api/v1";
const DEMO = "SEC-INC-48213";
const SCAN_MS = 3000;
const LOG_STILL_SCANNING_MS = 10 * 60_000;
const LEAVE_TO_THE_FIXTURE_HANDLERS = undefined;
const EICAR_MARK = "EICAR-STANDARD-ANTIVIRUS-TEST-FILE";

interface StoredFile {
  bytes: Uint8Array<ArrayBuffer>;
  mediaType: string;
}

const comments = new Map<string, ActivityEntry[]>();
const files = new Map<string, StoredFile>();
let seeded: Promise<void> | undefined;

const fixtureItems = (
  (operations["listActivity"]?.response as { items?: ActivityEntry[] } | undefined)?.items ?? []
).filter((item) => item.ticketId === DEMO);

function escapeHtml(text: string): string {
  return text
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

/** Paragraphs, **bold** and `attachment:` images: enough to look at the feed. */
function render(textMd: string, ticketId: string, attached: readonly StoredAttachment[]): string {
  const byName = new Map(attached.map((file) => [file.fileName, file]));
  return textMd
    .split(/\n{2,}/)
    .map((block) => {
      const html = escapeHtml(block)
        .replace(/\*\*([^*]+)\*\*/g, "<strong>$1</strong>")
        .replace(/!\[([^\]\n]*)\]\(attachment:([^)\s]+)\)/g, (whole, alt: string, name: string) => {
          const file = byName.get(name);
          return file === undefined
            ? whole
            : `<img src="${attachmentUrl(ticketId, file.id)}" alt="${alt}">`;
        })
        .replace(/\n/g, "<br>\n");
      return `<p>${html}</p>`;
    })
    .join("\n");
}

async function sha256(bytes: Uint8Array<ArrayBuffer>): Promise<string> {
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", bytes));
  return [...digest].map((byte) => byte.toString(16).padStart(2, "0")).join("");
}

function decode(base64: string): Uint8Array<ArrayBuffer> {
  const binary = atob(base64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) bytes[i] = binary.charCodeAt(i);
  return bytes;
}

function encode(bytes: Uint8Array): string {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary);
}

async function imageSize(bytes: Uint8Array<ArrayBuffer>): Promise<[number, number]> {
  try {
    const bitmap = await createImageBitmap(new Blob([bytes]));
    const size: [number, number] = [bitmap.width, bitmap.height];
    bitmap.close();
    return size;
  } catch {
    return [1, 1];
  }
}

function newId(): string {
  return crypto.randomUUID();
}

/** Stores an upload as the API would: an image as PNG/JPEG, a document as scanning. */
async function store(
  upload: AttachmentUpload,
  entry: Pick<ActivityEntry, "id" | "ticketId" | "actorId" | "createdAt">,
): Promise<StoredAttachment> {
  const bytes = decode(upload.contentBase64);
  const image = (upload.mediaType ?? "").startsWith("image/");
  const id = newId();
  const mediaType = image
    ? upload.mediaType === "image/jpeg"
      ? "image/jpeg"
      : "image/png"
    : upload.fileName.endsWith(".pdf")
      ? "application/pdf"
      : upload.fileName.endsWith(".csv")
        ? "text/csv"
        : upload.fileName.endsWith(".json")
          ? "application/json"
          : "text/plain";
  files.set(id, { bytes, mediaType });
  const [width, height] = image ? await imageSize(bytes) : [null, null];
  return {
    id,
    ticketId: entry.ticketId,
    entryId: entry.id,
    fileName: upload.fileName,
    mediaType: mediaType as StoredAttachment["mediaType"],
    kind: image ? "image" : "document",
    sizeBytes: bytes.length,
    sha256: await sha256(bytes),
    width,
    height,
    scanStatus: image ? "not_needed" : "scanning",
    scannerSignature: null,
    createdBy: entry.actorId ?? "rkeller",
    createdAt: entry.createdAt,
  };
}

/** After a while, the "scanner" decides (ADR 0023 A5). */
function scanLater(attachment: StoredAttachment, entry: ActivityEntry, after: number): void {
  if (attachment.kind !== "document") return;
  window.setTimeout(() => {
    const stored = files.get(attachment.id);
    const infected =
      stored !== undefined && new TextDecoder().decode(stored.bytes).includes(EICAR_MARK);
    attachment.scanStatus = infected ? "infected" : "clean";
    attachment.scannerSignature = infected ? "Win.Test.EICAR_HDB-1" : null;
    if (infected) {
      const note: ActivityEntry = {
        id: newId(),
        ticketId: entry.ticketId,
        kind: "system",
        actorId: null,
        via: "attachments",
        textMd:
          "A file attached to a comment was flagged by the virus scanner (signature Win.Test.EICAR_HDB-1) and is blocked.",
        entityRef: null,
        eventRef: null,
        classification: "internal",
        visibility: "internal",
        containsCid: false,
        html: "<p>A file attached to a comment was flagged by the virus scanner (signature Win.Test.EICAR_HDB-1) and is blocked.</p>",
        version: 1,
        createdAt: new Date().toISOString(),
        editedAt: null,
      };
      listFor(entry.ticketId).push(note);
    }
  }, after);
}

function listFor(ticketId: string): ActivityEntry[] {
  let list = comments.get(ticketId);
  if (list === undefined) {
    list = [];
    comments.set(ticketId, list);
  }
  return list;
}

async function addComment(
  ticketId: string,
  actorId: string,
  textMd: string,
  uploads: readonly AttachmentUpload[],
  createdAt: string,
  visibility: ActivityEntry["visibility"] = "internal",
  scanAfter = SCAN_MS,
): Promise<ActivityEntry> {
  const entry: ActivityEntry = {
    id: newId(),
    ticketId,
    kind: "comment",
    actorId,
    via: null,
    textMd,
    entityRef: null,
    eventRef: null,
    classification: "internal",
    visibility,
    containsCid: false,
    html: "",
    version: 1,
    createdAt,
    editedAt: null,
  };
  const attachments: StoredAttachment[] = [];
  for (const upload of uploads) attachments.push(await store(upload, entry));
  entry.html = render(textMd, ticketId, attachments);
  if (attachments.length > 0) entry.attachments = attachments;
  listFor(ticketId).push(entry);
  for (const attachment of attachments) scanLater(attachment, entry, scanAfter);
  return entry;
}

/** A fictional console screenshot, drawn on a canvas. */
async function drawnScreenshot(): Promise<Uint8Array> {
  const canvas = document.createElement("canvas");
  canvas.width = 960;
  canvas.height = 540;
  const g = canvas.getContext("2d");
  if (g === null) return new Uint8Array();
  const font = "Atkinson Hyperlegible Next Variable, sans-serif";
  g.fillStyle = "#1f2329";
  g.fillRect(0, 0, 960, 540);
  g.fillStyle = "#2c6e49";
  g.fillRect(0, 0, 960, 44);
  g.fillStyle = "#ffffff";
  g.font = `bold 20px ${font}`;
  g.fillText("Endpoint console · LAPTOP-ZH-0412", 20, 29);
  g.fillStyle = "#c0392b";
  g.fillRect(20, 70, 180, 34);
  g.fillStyle = "#ffffff";
  g.font = `bold 16px ${font}`;
  g.fillText("ISOLATED", 66, 93);
  g.fillStyle = "#d5d9df";
  g.font = `16px ${font}`;
  const lines = [
    "07:41:58  Outbound connection to 203.0.113.47:443 via proxy (blocked)",
    "07:42:03  Credential stealer detected: invoice-viewer.exe",
    "07:42:05  Device isolation requested by policy",
    "07:42:31  Device isolated. Only the management channel stays open.",
    "07:44:12  Investigation package collected (412 MB)",
  ];
  lines.forEach((line, index) => g.fillText(line, 20, 150 + index * 34));
  g.strokeStyle = "#878f9a";
  g.strokeRect(20, 340, 920, 170);
  g.fillStyle = "#878f9a";
  g.fillText("Process tree: explorer.exe → 7zFM.exe → invoice-viewer.exe", 36, 380);
  g.fillText("Signer: none · First seen: 2026-10-27 07:41 UTC", 36, 414);
  const blob = await new Promise<Blob | null>((resolve) => canvas.toBlob(resolve, "image/png"));
  return blob === null ? new Uint8Array() : new Uint8Array(await blob.arrayBuffer());
}

const PDF_TEXT =
  "%PDF-1.4\n1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n" +
  "2 0 obj << /Type /Pages /Kids [] /Count 0 >> endobj\n" +
  "trailer << /Root 1 0 R >>\n%%EOF\n";

function seed(): Promise<void> {
  seeded ??= (async () => {
    const png = await drawnScreenshot();
    const report = await addComment(
      DEMO,
      "avogel",
      "Defender isolated the device at 07:42. Console right after isolation:\n" +
        "![Screenshot 07:44](attachment:screenshot-2026-10-27-0744.png)\n\n" +
        "Isolation report attached.",
      [
        {
          fileName: "screenshot-2026-10-27-0744.png",
          mediaType: "image/png",
          contentBase64: encode(png),
        },
        {
          fileName: "defender-isolation-report.pdf",
          mediaType: "application/pdf",
          contentBase64: encode(new TextEncoder().encode(PDF_TEXT)),
        },
      ],
      "2026-10-27T07:46:00Z",
    );
    const reportScannedLongAgo = report.attachments?.[1];
    if (reportScannedLongAgo !== undefined) reportScannedLongAgo.scanStatus = "clean";
    const flagged = await addComment(
      DEMO,
      "rkeller",
      "Sample from the mailbox and the proxy log of the C2 connection.",
      [
        {
          fileName: "sample.txt",
          mediaType: "text/plain",
          contentBase64: encode(
            new TextEncoder().encode(`X5O!P%@AP[4\\PZX54(P^)7CC)7}$${EICAR_MARK}!$H+H*`),
          ),
        },
        {
          fileName: "proxy-0742.log",
          mediaType: "text/plain",
          contentBase64: encode(
            new TextEncoder().encode(
              "2026-10-27T07:41:58Z proxy CONNECT 203.0.113.47:443 blocked\n",
            ),
          ),
        },
      ],
      "2026-10-27T07:58:00Z",
      "internal",
      LOG_STILL_SCANNING_MS,
    );
    const sampleBlockedFromTheStart = flagged.attachments?.[0];
    if (sampleBlockedFromTheStart !== undefined) {
      sampleBlockedFromTheStart.scanStatus = "infected";
      sampleBlockedFromTheStart.scannerSignature = "Win.Test.EICAR_HDB-1";
    }
  })();
  return seeded;
}

/**
 * Dev only (`vite dev` with MSW): comments with screenshots and files (ADR 0023) without
 * the API. Comments are kept in memory per work item; files are served back like
 * `getAttachment` (an image inline, a document only when clean, 409 otherwise). A document
 * is "scanned" after 3 s: the EICAR test string is blocked, anything else becomes clean.
 * SEC-INC-48213 starts with one comment holding a drawn console screenshot and a PDF, and
 * one with a blocked file and a log still being scanned. Loaded by `src/shell/devMocks.ts`;
 * never in production. Fictional data only.
 */
export const handlers: readonly HttpHandler[] = [
  http.get(`${API}/tickets/:ticketId/activity`, async ({ request, params }) => {
    const ticketId = String(params.ticketId);
    if (ticketId === DEMO) await seed();
    const filter = new URL(request.url).searchParams.get("filter") ?? "all";
    const items = [...(ticketId === DEMO ? fixtureItems : []), ...listFor(ticketId)]
      .filter((item) =>
        filter === "comments"
          ? item.kind === "comment"
          : filter === "history"
            ? item.kind === "system"
            : true,
      )
      .sort((a, b) => (a.createdAt ?? "").localeCompare(b.createdAt ?? ""));
    if (ticketId !== DEMO && listFor(ticketId).length === 0) return LEAVE_TO_THE_FIXTURE_HANDLERS;
    return HttpResponse.json({ items, nextCursor: null } as unknown as JsonBodyType);
  }),
  http.post(`${API}/tickets/:ticketId/comments`, async ({ request, params }) => {
    const parsed = schemas.CreateCommentBody.safeParse(await request.json());
    if (!parsed.success) {
      return HttpResponse.json({ code: "validation_error", message: "x" }, { status: 422 });
    }
    const ticketId = String(params.ticketId);
    if (ticketId === DEMO) await seed();
    const entry = await addComment(
      ticketId,
      "rkeller",
      parsed.data.textMd,
      parsed.data.attachments ?? [],
      new Date().toISOString(),
      parsed.data.visibility,
    );
    return HttpResponse.json(entry as unknown as JsonBodyType, { status: 201 });
  }),
  http.get(`${API}/tickets/:ticketId/attachments/:attachmentId`, async ({ params }) => {
    const ticketId = String(params.ticketId);
    if (ticketId === DEMO) await seed();
    const id = String(params.attachmentId);
    const stored = files.get(id);
    const attachment = listFor(ticketId)
      .flatMap((entry) => entry.attachments ?? [])
      .find((file) => file.id === id);
    if (stored === undefined || attachment === undefined) {
      return HttpResponse.json({ code: "not_found", message: "x" }, { status: 404 });
    }
    if (attachment.kind === "document" && attachment.scanStatus !== "clean") {
      return HttpResponse.json({ code: "attachment_not_available", message: "x" }, { status: 409 });
    }
    return new HttpResponse(stored.bytes, {
      headers: {
        "Content-Type": stored.mediaType,
        "Content-Disposition": `${attachment.kind === "image" ? "inline" : "attachment"}; filename="${attachment.id}"`,
        "X-Content-Type-Options": "nosniff",
        "Cache-Control": "private, no-store",
      },
    });
  }),
];
