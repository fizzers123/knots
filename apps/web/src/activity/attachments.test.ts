import { schemas } from "@vibesoar/contracts-ts";
import { describe, expect, it } from "vitest";

import {
  checkFile,
  encodeBase64,
  extensionOf,
  formatBytes,
  imageReference,
  isClipboardBitmap,
  isValidFileName,
  MAX_ATTACHMENT_BYTES,
  removeReferences,
  screenshotName,
  shortHash,
  toUploads,
  uniqueName,
  unknownReferences,
} from "./attachments";
import { FILES, file } from "./test/files";

describe("file names", () => {
  it("refuses what file_name_problem refuses, including C0 controls zod lets through", () => {
    for (const bad of [
      "",
      "a".repeat(121),
      "dir/report.pdf",
      "dir\\report.pdf",
      "..report.pdf",
      "report\u0000.pdf",
      "report\u0007.pdf",
      "report\n.pdf",
      "report\u007f.pdf",
      "report\u0085.pdf",
      "invoice‮gpj.exe",
      "zero​width.png",
      "bom﻿.txt",
    ]) {
      expect(isValidFileName(bad), JSON.stringify(bad)).toBe(false);
    }
    for (const good of ["report.pdf", "Proxy log 07:42.log", "Übersicht (Finanz).xlsx", "a"]) {
      expect(isValidFileName(good), good).toBe(true);
    }
  });

  it("keeps names unique within the comment", () => {
    expect(uniqueName("report.pdf", new Set())).toBe("report.pdf");
    expect(uniqueName("report.pdf", new Set(["report.pdf"]))).toBe("report-2.pdf");
    expect(uniqueName("report.pdf", new Set(["report.pdf", "report-2.pdf"]))).toBe("report-3.pdf");
    expect(uniqueName("README", new Set(["README"]))).toBe("README-2");
    const long = `${"a".repeat(116)}.pdf`;
    expect(uniqueName(long, new Set([long])).length).toBeLessThanOrEqual(120);
  });

  it("reads the extension like the server", () => {
    expect(extensionOf("a.PNG")).toBe("png");
    expect(extensionOf(".bashrc")).toBe("");
    expect(extensionOf("noext")).toBe("");
    expect(extensionOf("archive.tar.gz")).toBe("gz");
  });
});

describe("screenshots", () => {
  const at = new Date(2026, 10, 6, 14, 32, 10);

  it("are named after the minute, with a suffix for a second one in the same minute", () => {
    const first = screenshotName(at, "image/png", new Set());
    expect(first).toBe("screenshot-2026-11-06-1432.png");
    expect(screenshotName(at, "image/png", new Set([first]))).toBe(
      "screenshot-2026-11-06-1432-2.png",
    );
    expect(screenshotName(at, "image/jpeg", new Set())).toBe("screenshot-2026-11-06-1432.jpg");
  });

  it("are recognised by their generic clipboard name", () => {
    expect(isClipboardBitmap(new File(["x"], "image.png", { type: "image/png" }))).toBe(true);
    expect(isClipboardBitmap(new File(["x"], "", { type: "image/png" }))).toBe(true);
    expect(isClipboardBitmap(new File(["x"], "console.png", { type: "image/png" }))).toBe(false);
    expect(isClipboardBitmap(new File(["x"], "image.png", { type: "text/plain" }))).toBe(false);
  });

  it("are placed with a markdown reference, and only with a name a link can hold", () => {
    expect(imageReference("Screenshot 14:32", "screenshot-2026-11-06-1432.png")).toBe(
      "![Screenshot 14:32](attachment:screenshot-2026-11-06-1432.png)",
    );
    expect(imageReference("x", "with space.png")).toBeUndefined();
    expect(imageReference("x", "a(1).png")).toBeUndefined();
    expect(imageReference("a]b[c", "a.png")).toBe("![abc](attachment:a.png)");
  });

  it("references are removed with their file and unknown ones are found", () => {
    const text = "Before\n![Shot](attachment:a.png)\nmiddle ![B](attachment:b.png) end";
    expect(removeReferences(text, "a.png")).toBe("Before\nmiddle ![B](attachment:b.png) end");
    expect(removeReferences(text, "a.pn")).toBe(text);
    expect(unknownReferences(text, new Set(["a.png"]))).toEqual(["b.png"]);
    expect(unknownReferences(text, new Set(["a.png", "b.png"]))).toEqual([]);
  });
});

describe("checkFile: the browser's checks before sending (ADR 0023 A1 to A3), the same rules as the server", () => {
  it.each([
    ["png", FILES.png(), "image"],
    ["jpeg", FILES.jpeg(), "image"],
    ["gif", FILES.gif(), "image"],
    ["webp", FILES.webp(), "image"],
    ["pdf", FILES.pdf(), "document"],
    ["log", FILES.log(), "document"],
    ["csv", FILES.csv(), "document"],
    ["json", FILES.json(), "document"],
    ["eml", FILES.eml(), "document"],
    ["docx", FILES.docx(), "document"],
  ] as const)("accepts a %s", async (_name, accepted, kind) => {
    const result = await checkFile(accepted, accepted.name);
    expect(result).toMatchObject({ ok: true, kind });
  });

  it.each([
    ["an executable", FILES.exe()],
    ["an ELF binary", file([0x7f, 0x45, 0x4c, 0x46, 1, 2], "tool.log")],
    ["a shell script", file("#!/bin/sh\nrm -rf /\n", "run.txt", "text/plain")],
    ["an SVG", file('<svg xmlns="http://www.w3.org/2000/svg" onload="x()"/>', "chart.png")],
    ["an SVG named .txt", file("<svg onload=x()>", "notes.txt", "text/plain")],
    ["HTML", file("<!doctype html><script>x()</script>", "page.txt")],
    ["a script inside text", file("hello <script>x()</script>", "page.log")],
    ["RTF", file("{\\rtf1 x}", "notes.txt")],
    ["a zip", file([0x50, 0x4b, 0x03, 0x04, 0, 0], "evidence.zip")],
    ["a zip named .pdf", file([0x50, 0x4b, 0x03, 0x04, 0, 0], "report.pdf")],
    ["a 7z", file([0x37, 0x7a, 0xbc, 0xaf, 0x27, 0x1c, 0], "a.txt")],
    ["gzip", file([0x1f, 0x8b, 8, 0], "a.log")],
    ["legacy Office", file([0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1, 0], "macro.docx")],
    ["a PNG named .jpg", file(FILES.pngBytes(), "shot.jpg", "image/jpeg")],
    ["a PNG declared as PDF", file(FILES.pngBytes(), "shot.png", "application/pdf")],
    ["a PDF with data after %%EOF", file("%PDF-1.7\n%%EOF\nMZpayload", "report.pdf")],
    ["a PDF without %%EOF", file("%PDF-1.7\n1 0 obj", "report.pdf")],
    ["text with NUL bytes", file([0x61, 0x00, 0x62], "a.txt")],
    ["text that is not UTF-8", file([0x61, 0xff, 0xfe, 0x62], "a.txt")],
    ["text with an unknown extension", file("plain words", "notes.md")],
    ["text without an extension", file("plain words", "notes")],
  ])("refuses %s as a type", async (_name, refused) => {
    expect(await checkFile(refused, refused.name)).toEqual({ ok: false, refusal: "type" });
  });

  it("refuses an empty file, a file over 10 MiB and a bad name", async () => {
    expect(await checkFile(file("", "a.txt"), "a.txt")).toEqual({ ok: false, refusal: "empty" });
    const big = file(new Uint8Array(MAX_ATTACHMENT_BYTES + 1), "big.log");
    expect(await checkFile(big, big.name)).toEqual({ ok: false, refusal: "tooLarge" });
    const named = file("x", "a\u0001.txt");
    expect(await checkFile(named, named.name)).toEqual({ ok: false, refusal: "name" });
  });
});

describe("encoding", () => {
  it("is canonical base64 the contract accepts", async () => {
    const png = FILES.png();
    const encoded = await encodeBase64(png);
    expect(encoded).toBe(Buffer.from(FILES.pngBytes()).toString("base64"));
    const uploads = await toUploads([
      { file: png, fileName: "screenshot-2026-11-06-1432.png" },
      { file: FILES.log(), fileName: "proxy-0742.log" },
    ]);
    expect(uploads.map((u) => u.mediaType)).toEqual(["image/png", "text/plain"]);
    expect(schemas.CreateCommentBody.safeParse({ textMd: "x", attachments: uploads }).success).toBe(
      true,
    );
  });

  it("reports progress per file", async () => {
    const seen: string[] = [];
    await toUploads(
      [
        { file: FILES.png(), fileName: "a.png" },
        { file: FILES.pdf(), fileName: "b.pdf" },
      ],
      (done, total) => seen.push(`${done}/${total}`),
    );
    expect(seen).toEqual(["1/2", "2/2"]);
  });
});

describe("showing", () => {
  it("formats sizes and short hashes", () => {
    expect(formatBytes(68, "en")).toBe("68 B");
    expect(formatBytes(48213, "en")).toBe("47 KB");
    expect(formatBytes(3 * 1024 * 1024 + 300_000, "en")).toBe("3.3 MB");
    expect(shortHash("c35b21d6ca39aa7cc3b79a705d989f1a6e88b99ab43988d74048799e3db926a3")).toBe(
      "c35b21d6ca39",
    );
  });
});
