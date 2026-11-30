import { createHash } from "node:crypto";

import { schemas, type AttachmentUpload } from "@vibesoar/contracts-ts";
import { http, HttpResponse } from "msw";

import { apiUrl, server } from "../../shell/test/server";
import type { ActivityEntry, StoredAttachment } from "../api";

function escapeHtml(text: string): string {
  return text
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

/**
 * A tiny server-like renderer: escaping, bold, ticket and mention references, and
 * `![alt](attachment:<name>)` resolved to the file's URL when `files` names it (A8).
 * Images are resolved last, so the reference rules never touch the URL.
 */
export function fakeRender(textMd: string, files?: ReadonlyMap<string, string>): string {
  const body = escapeHtml(textMd)
    .replace(/\*\*([^*]+)\*\*/g, "<strong>$1</strong>")
    .replace(
      /\b((?:SEC|FW|ACC|SVC)-[A-Z]{3}-[0-9]{4,9})\b/g,
      '<a href="/tickets/$1" class="ref ref-ticket" rel="noopener noreferrer nofollow">$1</a>',
    )
    .replace(
      /(^|\s)@([a-z][a-z0-9_.-]{0,61}[a-z0-9_])/g,
      '$1<a href="/users/$2" class="ref ref-mention" rel="noopener noreferrer nofollow">@$2</a>',
    );
  const withImages = body.replace(
    /!\[([^\]\n]*)\]\(attachment:([^)\s]+)\)/g,
    (whole, alt: string, name: string) => {
      const url = files?.get(name);
      return url === undefined ? whole : `<img src="${url}" alt="${alt}">`;
    },
  );
  return `<p>${withImages}</p>`;
}

let counter = 0;
export function entryId(): string {
  counter += 1;
  return `00000000-0000-4000-8000-${counter.toString(16).padStart(12, "0")}`;
}

export function makeEntry(overrides: Partial<ActivityEntry> & Pick<ActivityEntry, "kind">) {
  const textMd = overrides.textMd ?? "Isolation confirmed.";
  const entry: ActivityEntry = {
    id: entryId(),
    ticketId: "SEC-INC-48213",
    actorId: "rkeller",
    via: null,
    textMd,
    entityRef: null,
    eventRef: null,
    classification: "internal",
    visibility: "internal",
    containsCid: false,
    html: fakeRender(textMd),
    version: 1,
    createdAt: "2026-10-27T08:05:00Z",
    editedAt: null,
    ...overrides,
  };
  return entry;
}

export interface FakeActivityApi {
  entries: ActivityEntry[];
  /** Every createComment body, as sent (validated with the contract's zod schema). */
  bodies: unknown[];
  /** Stored bytes by attachment id, served by getAttachment. */
  files: Map<string, { bytes: Uint8Array; mediaType: string; scanStatus: string }>;
  requests: { filter: string | null; cursor: string | null }[];
  previews: { textMd: string; ticketId: string | null | undefined }[];
}

export interface FakeActivityOptions {
  entries?: ActivityEntry[];
  render?: (textMd: string) => string;
  pageSize?: number;
  commentStatus?: number;
  /** The error code of a refused comment (with `commentStatus` 422 or 413). */
  commentCode?: string;
}

/** A stored file as the server would answer it for an upload (images PNG, documents scanning). */
export function storedAttachment(
  upload: AttachmentUpload,
  entry: Pick<ActivityEntry, "id" | "ticketId" | "actorId" | "createdAt">,
  overrides: Partial<StoredAttachment> = {},
): StoredAttachment {
  const bytes = Buffer.from(upload.contentBase64, "base64");
  const image = (upload.mediaType ?? "").startsWith("image/");
  return {
    id: entryId(),
    ticketId: entry.ticketId,
    entryId: entry.id,
    fileName: upload.fileName,
    mediaType: image ? "image/png" : upload.mediaType === "" ? "text/plain" : "application/pdf",
    kind: image ? "image" : "document",
    sizeBytes: bytes.length,
    sha256: createHash("sha256").update(bytes).digest("hex"),
    width: image ? 1 : null,
    height: image ? 1 : null,
    scanStatus: image ? "not_needed" : "scanning",
    scannerSignature: null,
    createdBy: entry.actorId ?? "rkeller",
    createdAt: entry.createdAt,
    ...overrides,
  };
}

/**
 * A stateful stand-in for the VS-014 activity endpoints. Comments and previews share
 * one `render`, like the real server, so "preview equals stored" is testable. A stored
 * file is served as ADR 0023 A7 says: an image inline, a document only when clean (409
 * otherwise).
 */
export function installFakeActivityApi(options: FakeActivityOptions = {}): FakeActivityApi {
  const render = options.render ?? fakeRender;
  const pageSize = options.pageSize ?? 50;
  const state: FakeActivityApi = {
    entries: [...(options.entries ?? [])],
    bodies: [],
    files: new Map(),
    requests: [],
    previews: [],
  };

  server.use(
    http.get(apiUrl("/tickets/:ticketId/activity"), ({ request, params }) => {
      const url = new URL(request.url);
      const filter = url.searchParams.get("filter");
      const cursor = url.searchParams.get("cursor");
      state.requests.push({ filter, cursor });
      const matching = state.entries.filter(
        (entry) =>
          entry.ticketId === params.ticketId &&
          (filter === "comments"
            ? entry.kind === "comment"
            : filter === "history"
              ? entry.kind === "system"
              : true),
      );
      const start = cursor === null ? 0 : Number(cursor);
      const items = matching.slice(start, start + pageSize);
      const next = start + pageSize < matching.length ? String(start + pageSize) : null;
      return HttpResponse.json({ items, nextCursor: next, total: matching.length });
    }),
    http.post(apiUrl("/tickets/:ticketId/comments"), async ({ request, params }) => {
      const raw: unknown = await request.json();
      state.bodies.push(raw);
      const body = schemas.CreateCommentBody.parse(raw);
      if (options.commentStatus !== undefined && options.commentStatus >= 400) {
        const code =
          options.commentCode ?? (options.commentStatus === 429 ? "rate_limited" : "forbidden");
        return HttpResponse.json({ code, message: "x" }, { status: options.commentStatus });
      }
      const entry = makeEntry({
        kind: "comment",
        ticketId: String(params.ticketId),
        textMd: body.textMd,
        createdAt: "2026-10-27T09:00:00Z",
      });
      const attachments = (body.attachments ?? []).map((upload) => storedAttachment(upload, entry));
      for (const [index, file] of attachments.entries()) {
        const upload = body.attachments?.[index];
        if (upload === undefined) continue;
        state.files.set(file.id, {
          bytes: Buffer.from(upload.contentBase64, "base64"),
          mediaType: file.mediaType,
          scanStatus: file.scanStatus,
        });
      }
      const urls = new Map(
        attachments.map((file) => [
          file.fileName,
          `/api/v1/tickets/${file.ticketId}/attachments/${file.id}`,
        ]),
      );
      entry.html =
        options.render === undefined ? fakeRender(body.textMd, urls) : render(body.textMd);
      if (attachments.length > 0) entry.attachments = attachments;
      state.entries.push(entry);
      return HttpResponse.json(entry, { status: 201 });
    }),
    http.post(apiUrl("/markdown/preview"), async ({ request }) => {
      const body = schemas.PreviewMarkdownBody.parse(await request.json());
      state.previews.push({ textMd: body.textMd, ticketId: body.ticketId });
      return HttpResponse.json({ html: render(body.textMd) });
    }),
    http.get(apiUrl("/tickets/:ticketId/attachments/:attachmentId"), ({ params }) => {
      const file = state.files.get(String(params.attachmentId));
      if (file === undefined) {
        return HttpResponse.json({ code: "not_found", message: "x" }, { status: 404 });
      }
      if (file.scanStatus !== "not_needed" && file.scanStatus !== "clean") {
        return HttpResponse.json(
          { code: "attachment_not_available", message: "x" },
          { status: 409 },
        );
      }
      return new HttpResponse(file.bytes, {
        headers: { "Content-Type": file.mediaType, "X-Content-Type-Options": "nosniff" },
      });
    }),
  );
  return state;
}
