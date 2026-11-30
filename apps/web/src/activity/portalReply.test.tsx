import { fireEvent, screen, waitFor, within } from "@testing-library/react";
import { schemas } from "@vibesoar/contracts-ts";
import { http, HttpResponse } from "msw";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { capture, myRequest, serveMe } from "../portal/test/helpers";
import { renderApp } from "../shell/test/render";
import { apiUrl, server } from "../shell/test/server";
import { FILES } from "./test/files";

/**
 * The portal's reply box takes screenshots and files too (ADR 0023 A1), and a requester
 * reply shows its files to the requester (A6). These tests live here because the
 * attachment code does; the page is src/portal/MyRequestPage.tsx.
 */
const ID = "SEC-RPT-50120";
const REPLY = "1b5a8f9e-1c2d-4e3f-8a9b-0c1d2e3f4a5b";
const PDF_ID = "5e7a9c1d-3f5b-4c8e-a0d2-4f6b8d0a2c3e";
const IMAGE_ID = "3c5e7a9b-1d2f-4a6c-8e0b-2d4f6a8c0e1b";
const imageUrl = `/api/v1/tickets/${ID}/attachments/${IMAGE_ID}`;

function file(fields: Record<string, unknown>) {
  return {
    ticketId: ID,
    entryId: REPLY,
    width: null,
    height: null,
    scannerSignature: null,
    createdBy: "rkeller",
    createdAt: "2026-10-27T07:34:00Z",
    ...fields,
  };
}

function serveDetail() {
  server.use(
    http.get(apiUrl(`/portal/requests/${ID}`), () => HttpResponse.json(myRequest())),
    http.get(apiUrl(`/tickets/${ID}/activity`), () =>
      HttpResponse.json({
        items: [
          {
            id: REPLY,
            ticketId: ID,
            kind: "comment",
            actorId: "rkeller",
            textMd: "This is the mail we blocked.",
            html: `<p>This is the mail we blocked.</p><p><img src="${imageUrl}" alt=""></p>`,
            classification: "internal",
            visibility: "requester",
            containsCid: false,
            createdAt: "2026-10-27T07:34:00Z",
            attachments: [
              file({
                id: IMAGE_ID,
                fileName: "blocked-mail.png",
                mediaType: "image/png",
                kind: "image",
                sizeBytes: 70,
                sha256: "6b7fa434f92a8b80aab02d9bf1a12e49ffcae424e4013a1c4f68b67e3d2bbcd0",
                width: 1,
                height: 1,
                scanStatus: "not_needed",
              }),
              file({
                id: PDF_ID,
                fileName: "mail-headers.pdf",
                mediaType: "application/pdf",
                kind: "document",
                sizeBytes: 48213,
                sha256: "c35b21d6ca39aa7cc3b79a705d989f1a6e88b99ab43988d74048799e3db926a3",
                scanStatus: "clean",
              }),
            ],
          },
        ],
        nextCursor: null,
      }),
    ),
  );
}

beforeEach(() => {
  vi.useFakeTimers({ toFake: ["Date"] });
  vi.setSystemTime(new Date(2026, 10, 6, 9, 5, 0));
});
afterEach(() => {
  vi.useRealTimers();
});

describe("the portal reply box", { timeout: 20_000 }, () => {
  it("shows a requester reply's files to the requester", async () => {
    serveMe();
    serveDetail();
    await renderApp(`/portal/requests/${ID}`);
    const main = within(screen.getByRole("main"));
    await main.findByText("This is the mail we blocked.");
    const inline = screen.getByRole("main").querySelector('[class~="markdown"] img');
    expect(inline?.getAttribute("src")).toBe(imageUrl);
    expect(inline?.getAttribute("alt")).toBe("blocked-mail.png");
    expect(main.getByRole("link", { name: "Download mail-headers.pdf" }).getAttribute("href")).toBe(
      `/api/v1/tickets/${ID}/attachments/${PDF_ID}`,
    );
  });

  it("sends a pasted screenshot with a requester reply", async () => {
    serveMe();
    serveDetail();
    const bodies = capture(`/tickets/${ID}/comments`, 201, {
      id: "9b5a8f9e-1c2d-4e3f-8a9b-0c1d2e3f4a5b",
      ticketId: ID,
      kind: "comment",
      actorId: "jmeier",
      textMd: "x",
      classification: "internal",
      visibility: "requester",
      containsCid: false,
      createdAt: "2026-11-06T08:05:00Z",
    });
    const { user } = await renderApp(`/portal/requests/${ID}`);
    const box = await screen.findByLabelText<HTMLTextAreaElement>("Your reply");
    await user.type(box, "This is what I saw:");
    fireEvent.paste(box, {
      clipboardData: { files: [FILES.clipboardPng()], items: [], types: ["Files"] },
    });
    const form = screen.getByRole("form", { name: "Reply" });
    await waitFor(() =>
      expect(within(form).getByRole("list", { name: "Files to attach" })).toBeInstanceOf(
        HTMLElement,
      ),
    );
    expect(box.value).toBe(
      "This is what I saw:\n![Screenshot 09:05](attachment:screenshot-2026-11-06-0905.png)",
    );
    expect(within(form).getByLabelText("Attach files")).toBeInstanceOf(HTMLInputElement);

    await user.click(screen.getByRole("button", { name: "Send the reply" }));
    await screen.findByText("Your reply has been sent.");
    expect(bodies).toHaveLength(1);
    const body = schemas.CreateCommentBody.parse(bodies[0]);
    expect(body.visibility).toBe("requester");
    expect(body.attachments?.map((a) => [a.fileName, a.mediaType])).toEqual([
      ["screenshot-2026-11-06-0905.png", "image/png"],
    ]);
    expect(within(form).queryByRole("list", { name: "Files to attach" })).toBeNull();
  });

  it("explains a refused file in the requester's words", async () => {
    serveMe();
    serveDetail();
    capture(`/tickets/${ID}/comments`, 422, {
      code: "attachment_type_refused",
      message: "Server internal wording",
    });
    const { user } = await renderApp(`/portal/requests/${ID}`);
    const box = await screen.findByLabelText("Your reply");
    await user.type(box, "Log attached.");
    fireEvent.paste(box, {
      clipboardData: { files: [FILES.log()], items: [], types: ["Files"] },
    });
    await waitFor(() => expect(screen.getByText("proxy-0742.log")).toBeInstanceOf(HTMLElement));
    await user.click(screen.getByRole("button", { name: "Send the reply" }));
    expect((await screen.findByRole("alert")).textContent).toBe(
      "A file was refused. Comments keep screenshots and documents. Send a suspicious file to the sandbox from the work item instead.",
    );
    expect(document.body.textContent).not.toContain("Server internal wording");
  });
});
