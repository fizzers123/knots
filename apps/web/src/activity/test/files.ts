/** The 1×1 PNG of the contract fixtures (`ATTACHMENT_PNG_B64`). */
const PNG_B64 =
  "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==";

function pngBytes(): Uint8Array {
  return Uint8Array.from(Buffer.from(PNG_B64, "base64"));
}

/** A `File` from text, bytes or byte values. */
export function file(
  content: string | Uint8Array | readonly number[],
  name: string,
  type = "",
): File {
  const partBackedByAPlainArrayBuffer =
    typeof content === "string" ? content : new Uint8Array(content);
  return new File([partBackedByAPlainArrayBuffer], name, { type });
}

/**
 * Small fictional files for the attachment tests: the magic bytes are real, the content
 * is not (a 1×1 PNG, a PDF skeleton, a proxy log line with a documentation address).
 */
export const FILES = {
  pngBytes,
  png: (name = "console.png") => file(pngBytes(), name, "image/png"),
  /** A pasted bitmap: what a browser gives for a screenshot from the clipboard. */
  clipboardPng: () => file(pngBytes(), "image.png", "image/png"),
  jpeg: () => file([0xff, 0xd8, 0xff, 0xe0, 0, 0x10], "photo.jpg", "image/jpeg"),
  gif: () => file("GIF89a\u0001\u0000", "anim.gif", "image/gif"),
  webp: () => file("RIFF\u0000\u0000\u0000\u0000WEBPVP8 ", "shot.webp", "image/webp"),
  pdf: (name = "defender-isolation-report.pdf") =>
    file("%PDF-1.7\n1 0 obj\n<<>>\nendobj\n%%EOF\n", name, "application/pdf"),
  log: () =>
    file(
      "2026-10-27T07:41:58Z proxy CONNECT 203.0.113.47:443 blocked\n",
      "proxy-0742.log",
      "text/plain",
    ),
  csv: () => file("host,ip\nLAPTOP-ZH-0412,198.51.100.12\n", "hosts.csv", "text/csv"),
  json: () => file('{"device":"LAPTOP-ZH-0412"}', "device.json", "application/json"),
  eml: () =>
    file(
      "From: billing@invoices.example\nSubject: Invoice\n\nSee attachment.\n",
      "phish.eml",
      "message/rfc822",
    ),
  docx: () =>
    file(
      [0x50, 0x4b, 0x03, 0x04, 0x14, 0, 0, 0],
      "findings.docx",
      "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    ),
  exe: () => file("MZ\u0090\u0000\u0003", "invoice.pdf.exe", "application/x-msdownload"),
};
