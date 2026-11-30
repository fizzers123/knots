import {
  getGetAttachmentUrl,
  type AttachmentUpload,
  type CommentAttachment,
} from "@vibesoar/contracts-ts";

const MIB = 1024 * 1024;
/** Per file, decoded (`MAX_ATTACHMENT_BYTES`). */
export const MAX_ATTACHMENT_BYTES = 10 * MIB;
/** Files per comment (`MAX_ATTACHMENTS`). */
export const MAX_ATTACHMENTS = 5;
/** All files of one comment together (`MAX_COMMENT_ATTACHMENT_BYTES`). */
export const MAX_COMMENT_ATTACHMENT_BYTES = 20 * MIB;
/** `MAX_FILE_NAME`. */
export const MAX_FILE_NAME = 120;

export type AttachmentKind = CommentAttachment["kind"];

/** Why a file is refused before sending; each has its catalog text (`activity.attachments.refused.*`). */
export type Refusal =
  "type" | "tooLarge" | "empty" | "name" | "tooMany" | "commentTooLarge" | "unreadable";

export type CheckResult =
  { ok: true; kind: AttachmentKind; mediaType: string } | { ok: false; refusal: Refusal };

/**
 * A control or formatting character: C0, DEL, C1, and the invisible and bidirectional
 * formatting characters (a right-to-left override turns `gpj.exe` into `exe.jpg` on
 * screen). The generated zod pattern cannot hold the C0 escapes, so the web checks them
 * here, as `file_name_problem` does on the server.
 */
const CONTROL_OR_FORMAT = /[\p{Cc}\p{Cf}]/u;

/** Whether `name` is a valid attachment file name (`file_name_problem` is `None`). */
export function isValidFileName(name: string): boolean {
  return (
    name.length >= 1 &&
    name.length <= MAX_FILE_NAME &&
    !name.includes("/") &&
    !name.includes("\\") &&
    !name.includes("..") &&
    !CONTROL_OR_FORMAT.test(name)
  );
}

/** The lower-case extension of a name, `""` for none (`.bashrc` has none). */
export function extensionOf(name: string): string {
  const dot = name.lastIndexOf(".");
  if (dot <= 0 || dot === name.length - 1) return "";
  return name.slice(dot + 1).toLowerCase();
}

/** `report.pdf` taken: `report-2.pdf`, then `report-3.pdf`. */
export function uniqueName(name: string, taken: ReadonlySet<string>): string {
  if (!taken.has(name)) return name;
  const extension = extensionOf(name);
  const stem = extension === "" ? name : name.slice(0, name.length - extension.length - 1);
  for (let n = 2; ; n += 1) {
    const suffix = `-${n}`;
    const base = stem.slice(0, MAX_FILE_NAME - suffix.length - extension.length - 1);
    const candidate = extension === "" ? `${base}${suffix}` : `${base}${suffix}.${extension}`;
    if (!taken.has(candidate)) return candidate;
  }
}

/** Names a browser gives a pasted bitmap that has no file behind it. */
const GENERIC_CLIPBOARD_NAME = /^(?:image|blob|unknown|clipboard)?(?:\.[a-z]{3,4})?$/i;

/** Whether a pasted file is a screenshot (a bitmap from the clipboard, no real name). */
export function isClipboardBitmap(file: File): boolean {
  return file.type.startsWith("image/") && GENERIC_CLIPBOARD_NAME.test(file.name);
}

function pad(value: number): string {
  return String(value).padStart(2, "0");
}

/** `HH:MM` of `at`, local time: the alt text "Screenshot 14:32". */
export function clockTime(at: Date): string {
  return `${pad(at.getHours())}:${pad(at.getMinutes())}`;
}

/**
 * `screenshot-2026-11-06-1432.png`, unique among `taken`: a second screenshot in the same
 * minute becomes `screenshot-2026-11-06-1432-2.png` (file names are unique per comment).
 */
export function screenshotName(at: Date, mediaType: string, taken: ReadonlySet<string>): string {
  const extension = mediaType === "image/jpeg" ? "jpg" : (IMAGE_EXTENSION[mediaType] ?? "png");
  const stamp = `${at.getFullYear()}-${pad(at.getMonth() + 1)}-${pad(at.getDate())}-${pad(
    at.getHours(),
  )}${pad(at.getMinutes())}`;
  return uniqueName(`screenshot-${stamp}.${extension}`, taken);
}

const IMAGE_EXTENSION: Readonly<Record<string, string>> = {
  "image/png": "png",
  "image/jpeg": "jpg",
  "image/gif": "gif",
  "image/webp": "webp",
};

/** A name that can stand in a markdown link destination as is. */
const REFERENCE_SAFE = /^[A-Za-z0-9][A-Za-z0-9._-]*$/;

/**
 * The markdown that places an image in the text, `![Screenshot 14:32](attachment:…)`,
 * or `undefined` when the name cannot stand in a link (spaces, brackets): the image is
 * then attached without a place in the text.
 */
export function imageReference(alt: string, fileName: string): string | undefined {
  if (!REFERENCE_SAFE.test(fileName)) return undefined;
  const text = alt.replace(/[[\]\\]/g, "");
  return `![${text}](attachment:${fileName})`;
}

function escapeRegExp(text: string): string {
  return text.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

/** Removes every `![…](attachment:<fileName>)` of a removed file from the text. */
export function removeReferences(textMd: string, fileName: string): string {
  const pattern = new RegExp(
    `!\\[[^\\]\\n]*\\]\\(attachment:${escapeRegExp(fileName)}\\)\\n?`,
    "g",
  );
  return textMd.replace(pattern, "");
}

const REFERENCE_RE = /!\[[^\]\n]*\]\(attachment:([^)\s]+)\)/g;

/** The `attachment:<name>` references of the text that name no attached file. */
export function unknownReferences(textMd: string, names: ReadonlySet<string>): string[] {
  return [...textMd.matchAll(REFERENCE_RE)]
    .map((match) => match[1] ?? "")
    .filter((name) => !names.has(name));
}

const PNG = "image/png";
const JPEG = "image/jpeg";
const GIF = "image/gif";
const WEBP = "image/webp";
const PDF = "application/pdf";
const TEXT = "text/plain";
const CSV = "text/csv";
const JSON_TYPE = "application/json";
const DOCX = "application/vnd.openxmlformats-officedocument.wordprocessingml.document";
const XLSX = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet";
const PPTX = "application/vnd.openxmlformats-officedocument.presentationml.presentation";

/** Per sniffed type: the extensions that match it (`_EXTENSIONS`). */
const EXTENSIONS: Readonly<Record<string, readonly string[]>> = {
  [PNG]: ["png"],
  [JPEG]: ["jpg", "jpeg"],
  [GIF]: ["gif"],
  [WEBP]: ["webp"],
  [PDF]: ["pdf"],
  [DOCX]: ["docx"],
  [XLSX]: ["xlsx"],
  [PPTX]: ["pptx"],
};
/** Per sniffed type: the declared browser types that match it (`_DECLARED`). */
const DECLARED: Readonly<Record<string, readonly string[]>> = {
  [PNG]: [PNG],
  [JPEG]: [JPEG, "image/jpg", "image/pjpeg"],
  [GIF]: [GIF],
  [WEBP]: [WEBP],
  [PDF]: [PDF, "application/x-pdf"],
  [DOCX]: [DOCX],
  [XLSX]: [XLSX],
  [PPTX]: [PPTX],
  [TEXT]: [TEXT, "text/x-log"],
  [CSV]: [CSV, TEXT, "application/csv", "text/x-csv", "application/vnd.ms-excel"],
  [JSON_TYPE]: [JSON_TYPE, TEXT, "text/json"],
};
const OOXML_BY_EXTENSION: Readonly<Record<string, string>> = {
  docx: DOCX,
  xlsx: XLSX,
  pptx: PPTX,
};
/** Text has no magic: the extension decides (`_TEXT_EXTENSIONS`). A mail is text. */
const TEXT_EXTENSIONS: Readonly<Record<string, string>> = {
  txt: TEXT,
  log: TEXT,
  csv: CSV,
  json: JSON_TYPE,
  eml: TEXT,
};
const EML_DECLARED = ["message/rfc822", TEXT];
const NO_HINT = ["", "application/octet-stream"];
const IMAGE_TYPES = new Set([PNG, JPEG, GIF, WEBP]);

/** The `accept` of the file input: a hint for the picker, never a check. */
export const ACCEPT = [...Object.values(EXTENSIONS).flat(), ...Object.keys(TEXT_EXTENSIONS)]
  .map((extension) => `.${extension}`)
  .join(",");

function bytesOf(...values: number[]): Uint8Array {
  return Uint8Array.from(values);
}
function ascii(text: string): Uint8Array {
  return Uint8Array.from(text, (c) => c.charCodeAt(0));
}

const EXECUTABLE_MAGIC = [
  ascii("MZ"),
  bytesOf(0x7f, 0x45, 0x4c, 0x46),
  bytesOf(0xfe, 0xed, 0xfa, 0xce),
  bytesOf(0xfe, 0xed, 0xfa, 0xcf),
  bytesOf(0xce, 0xfa, 0xed, 0xfe),
  bytesOf(0xcf, 0xfa, 0xed, 0xfe),
  bytesOf(0xca, 0xfe, 0xba, 0xbe),
  bytesOf(0x00, 0x61, 0x73, 0x6d),
  ascii("dex\n"),
];
const ARCHIVE_MAGIC = [
  bytesOf(0x37, 0x7a, 0xbc, 0xaf, 0x27, 0x1c),
  bytesOf(0x52, 0x61, 0x72, 0x21, 0x1a, 0x07),
  bytesOf(0x1f, 0x8b),
  ascii("BZh"),
  bytesOf(0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00),
  bytesOf(0x28, 0xb5, 0x2f, 0xfd),
  ascii("MSCF"),
  bytesOf(0x50, 0x4b, 0x05, 0x06),
  bytesOf(0x50, 0x4b, 0x07, 0x08),
];
const OLE_MAGIC = bytesOf(0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1);
const ZIP_MAGIC = bytesOf(0x50, 0x4b, 0x03, 0x04);
const MARKUP_SIGNS = ["<!doctype", "<html", "<svg", "<?xml", "<script", "<body", "<iframe"];
const MARKUP_PROBE_BYTES = 1024;

function startsWith(data: Uint8Array, prefix: Uint8Array, offset = 0): boolean {
  if (data.length < offset + prefix.length) return false;
  return prefix.every((byte, index) => data[offset + index] === byte);
}

function decodeAscii(data: Uint8Array): string {
  return String.fromCharCode(...data);
}

function isWhitespace(byte: number): boolean {
  return byte === 0x20 || byte === 0x09 || byte === 0x0a || byte === 0x0d;
}

/** A PDF ends with `%%EOF` and nothing but whitespace after it (`_check_pdf`). */
function pdfEndsCleanly(tail: Uint8Array): boolean {
  const text = decodeAscii(tail);
  const end = text.lastIndexOf("%%EOF");
  if (end < 0) return false;
  return [...tail.subarray(end + 5)].every(isWhitespace);
}

function textProblem(data: Uint8Array): boolean {
  if (data.includes(0)) return true;
  try {
    new TextDecoder("utf-8", { fatal: true }).decode(data);
  } catch {
    return true;
  }
  let start = startsWith(data, bytesOf(0xef, 0xbb, 0xbf)) ? 3 : 0;
  while (start < data.length && isWhitespace(data[start] ?? 0)) start += 1;
  const head = decodeAscii(data.subarray(start, start + MARKUP_PROBE_BYTES)).toLowerCase();
  if (head.startsWith("#!") || head.startsWith("%!")) return true;
  if (head.startsWith("{\\rtf")) return true;
  return head.startsWith("<") || MARKUP_SIGNS.some((sign) => head.includes(sign));
}

/** The sniffed media type of the bytes, or `undefined` when a comment does not keep it. */
function sniffMediaType(head: Uint8Array, extension: string): string | "text" | undefined {
  if (startsWith(head, bytesOf(0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a))) return PNG;
  if (startsWith(head, bytesOf(0xff, 0xd8, 0xff))) return JPEG;
  if (startsWith(head, ascii("GIF87a")) || startsWith(head, ascii("GIF89a"))) return GIF;
  if (startsWith(head, ascii("RIFF")) && startsWith(head, ascii("WEBP"), 8)) return WEBP;
  if (startsWith(head, ascii("%PDF-"))) return PDF;
  if (startsWith(head, ZIP_MAGIC)) return OOXML_BY_EXTENSION[extension];
  if (startsWith(head, OLE_MAGIC)) return undefined;
  if (EXECUTABLE_MAGIC.some((magic) => startsWith(head, magic))) return undefined;
  if (ARCHIVE_MAGIC.some((magic) => startsWith(head, magic))) return undefined;
  if (startsWith(head, ascii("ustar"), 257)) return undefined;
  return "text";
}

function declaredMatches(mediaType: string, extension: string, declared: string): boolean {
  const hint = declared.split(";", 1)[0]?.trim().toLowerCase() ?? "";
  if (NO_HINT.includes(hint)) return true;
  const allowed = extension === "eml" ? EML_DECLARED : (DECLARED[mediaType] ?? []);
  return allowed.includes(hint);
}

/** What a comment would keep, from the bytes (`data`: the file, or its head and tail). */
export function classify(
  head: Uint8Array,
  tail: Uint8Array,
  whole: Uint8Array | undefined,
  fileName: string,
  declaredType: string,
): CheckResult {
  const extension = extensionOf(fileName);
  const sniffed = sniffMediaType(head, extension);
  if (sniffed === undefined) return { ok: false, refusal: "type" };
  let mediaType: string;
  if (sniffed === "text") {
    const textType = TEXT_EXTENSIONS[extension];
    if (textType === undefined || whole === undefined || textProblem(whole)) {
      return { ok: false, refusal: "type" };
    }
    mediaType = textType;
  } else {
    if (!(EXTENSIONS[sniffed] ?? []).includes(extension)) return { ok: false, refusal: "type" };
    if (sniffed === PDF && !pdfEndsCleanly(tail)) return { ok: false, refusal: "type" };
    mediaType = sniffed;
  }
  if (!declaredMatches(mediaType, extension, declaredType)) return { ok: false, refusal: "type" };
  return { ok: true, kind: IMAGE_TYPES.has(mediaType) ? "image" : "document", mediaType };
}

function readBytes(blob: Blob): Promise<Uint8Array> {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => {
      const result = reader.result;
      if (result instanceof ArrayBuffer) resolve(new Uint8Array(result));
      else reject(new Error("unreadable"));
    };
    reader.onerror = () => reject(new Error("unreadable"));
    reader.readAsArrayBuffer(blob);
  });
}

const HEAD_BYTES = 4096;
const TAIL_BYTES = 1024;

/**
 * Checks one file as the server would, without sending it.
 *
 * Screenshots and files in comments (ADR 0023): this module holds the checks the browser
 * makes before anything is sent, the names of pasted screenshots and the base64 encoding
 * of the upload. The server decides (it sniffs every byte again); these checks only spare
 * the author a refused request and say why, before sending (A1).
 *
 * The rules mirror `vibesoar_contracts.activity` (limits, file names) and
 * `vibesoar_attachments.sniff` (what a file is by its bytes). Nothing here logs or sends
 * a file name or content anywhere.
 */
export async function checkFile(file: File, name: string): Promise<CheckResult> {
  if (!isValidFileName(name)) return { ok: false, refusal: "name" };
  if (file.size === 0) return { ok: false, refusal: "empty" };
  if (file.size > MAX_ATTACHMENT_BYTES) return { ok: false, refusal: "tooLarge" };
  try {
    const head = await readBytes(file.slice(0, HEAD_BYTES));
    const tail = await readBytes(file.slice(Math.max(0, file.size - TAIL_BYTES)));
    const textual = sniffMediaType(head, extensionOf(name)) === "text";
    const whole = textual ? await readBytes(file) : undefined;
    return classify(head, tail, whole, name, file.type);
  } catch {
    return { ok: false, refusal: "unreadable" };
  }
}

/** Standard, canonical base64 of the file (what `FileReader` gives, without the prefix). */
export function encodeBase64(file: Blob): Promise<string> {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => {
      const result = reader.result;
      if (typeof result !== "string") {
        reject(new Error("unreadable"));
        return;
      }
      resolve(result.slice(result.indexOf(",") + 1));
    };
    reader.onerror = () => reject(new Error("unreadable"));
    reader.readAsDataURL(file);
  });
}

/** The declared type the contract accepts: lower case, without parameters, or empty. */
export function declaredType(file: Blob): string {
  const type = file.type.split(";", 1)[0]?.trim().toLowerCase() ?? "";
  return /^[a-z0-9][a-z0-9!#$&^_.+-]{0,62}\/[a-z0-9][a-z0-9!#$&^_.+-]{0,62}$/.test(type)
    ? type
    : "";
}

export interface PendingUpload {
  file: Blob;
  fileName: string;
}

/** Encodes the files one by one; `onProgress(done, total)` after each. */
export async function toUploads(
  files: readonly PendingUpload[],
  onProgress?: (done: number, total: number) => void,
): Promise<AttachmentUpload[]> {
  const uploads: AttachmentUpload[] = [];
  for (const { file, fileName } of files) {
    uploads.push({
      fileName,
      mediaType: declaredType(file),
      contentBase64: await encodeBase64(file),
    });
    onProgress?.(uploads.length, files.length);
  }
  return uploads;
}

/** `48 KB`, `1.2 MB`: binary units as the limits are, one decimal from 1 MB. */
export function formatBytes(bytes: number, locale: string): string {
  if (bytes < 1024) return `${new Intl.NumberFormat(locale).format(bytes)} B`;
  if (bytes < MIB) {
    return `${new Intl.NumberFormat(locale, { maximumFractionDigits: 0 }).format(bytes / 1024)} KB`;
  }
  return `${new Intl.NumberFormat(locale, { maximumFractionDigits: 1 }).format(bytes / MIB)} MB`;
}

/** The first 12 hex digits of a SHA-256, enough to compare by eye. */
export function shortHash(sha256: string): string {
  return sha256.slice(0, 12);
}

/** The download URL of a stored file; the server's markdown uses the same path (A8). */
export function attachmentUrl(ticketId: string, attachmentId: string): string {
  return getGetAttachmentUrl(encodeURIComponent(ticketId), encodeURIComponent(attachmentId));
}
