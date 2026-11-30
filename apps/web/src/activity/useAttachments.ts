import {
  useCallback,
  useEffect,
  useRef,
  useState,
  type ClipboardEvent,
  type DragEvent,
} from "react";

import { useT } from "../i18n";
import {
  checkFile,
  clockTime,
  imageReference,
  isClipboardBitmap,
  MAX_ATTACHMENTS,
  MAX_COMMENT_ATTACHMENT_BYTES,
  screenshotName,
  toUploads,
  uniqueName,
  type AttachmentKind,
  type Refusal,
} from "./attachments";
import type { AttachmentUpload } from "@vibesoar/contracts-ts";

export interface PendingAttachment {
  /** Local key only; never sent. */
  key: string;
  file: Blob;
  fileName: string;
  size: number;
  kind: AttachmentKind;
  /** `blob:` URL of an image's thumbnail, revoked on remove and on send. */
  previewUrl: string | undefined;
}

export interface RefusedFile {
  /** The file's name, or `undefined` when the name itself is the problem. */
  fileName: string | undefined;
  refusal: Refusal;
}

export type AddSource = "paste" | "drop" | "pick";

export interface AttachmentsState {
  files: readonly PendingAttachment[];
  refused: readonly RefusedFile[];
  /** The live region's text: "2 files attached", a refusal, "Removed …". */
  announcement: string;
  /** True while a drag with files hovers the composer. */
  dragging: boolean;
  checking: boolean;
  add: (files: readonly File[], source: AddSource) => Promise<void>;
  remove: (key: string) => void;
  dismissRefusals: () => void;
  /** Revokes every thumbnail and forgets the files (after a send). */
  clear: () => void;
  encode: (onProgress?: (done: number, total: number) => void) => Promise<AttachmentUpload[]>;
  onPaste: (event: ClipboardEvent<HTMLElement>) => void;
  dropHandlers: {
    onDragEnter: (event: DragEvent<HTMLElement>) => void;
    onDragOver: (event: DragEvent<HTMLElement>) => void;
    onDragLeave: (event: DragEvent<HTMLElement>) => void;
    onDrop: (event: DragEvent<HTMLElement>) => void;
  };
}

export interface UseAttachmentsOptions {
  /** Inserts markdown at the cursor of the text field (an image reference). */
  insertText: (markdown: string) => void;
  /** Removes the references of a removed file from the text. */
  onRemoved?: (fileName: string) => void;
  /** For tests: the moment a screenshot is named after. */
  now?: () => Date;
}

let keyCounter = 0;

function createPreview(file: Blob): string | undefined {
  if (typeof URL.createObjectURL !== "function") return undefined;
  return URL.createObjectURL(file);
}

function revoke(url: string | undefined): void {
  if (url !== undefined && typeof URL.revokeObjectURL === "function") URL.revokeObjectURL(url);
}

function hasFiles(event: DragEvent<HTMLElement>): boolean {
  return [...event.dataTransfer.types].includes("Files");
}

/** Files of a paste: `clipboardData.files`, else the file items (a bitmap from a screenshot tool). */
function pastedFiles(data: DataTransfer): File[] {
  const files = [...data.files];
  if (files.length > 0) return files;
  return [...data.items]
    .filter((item) => item.kind === "file")
    .map((item) => item.getAsFile())
    .filter((file): file is File => file !== null);
}

/**
 * The files of a comment that is being written (ADR 0023 A1): what was pasted, dropped or
 * picked, checked before sending, with a `blob:` thumbnail for images that is revoked on
 * remove, on send and when the composer goes away. Shared by the work item's composer and
 * the portal's reply box. A paste without files is text, which the field pastes as usual.
 *
 * `latestFiles` holds the latest list for async work and for the unmount cleanup; every
 * change of the list goes through `setList`, so the ref is current before React renders.
 */
export function useAttachments({
  insertText,
  onRemoved,
  now = () => new Date(),
}: UseAttachmentsOptions): AttachmentsState {
  const t = useT();
  const [files, setFiles] = useState<PendingAttachment[]>([]);
  const [refused, setRefused] = useState<RefusedFile[]>([]);
  const [announcement, setAnnouncement] = useState("");
  const [dragging, setDragging] = useState(false);
  const [checking, setChecking] = useState(false);
  const latestFiles = useRef<PendingAttachment[]>([]);
  const setList = useCallback((next: PendingAttachment[]) => {
    latestFiles.current = next;
    setFiles(next);
  }, []);
  const dragDepth = useRef(0);

  useEffect(
    () =>
      function revokeThumbnailsWhenTheComposerGoesAway() {
        for (const file of latestFiles.current) revoke(file.previewUrl);
      },
    [],
  );

  const refusalText = useCallback(
    (item: RefusedFile) =>
      item.fileName === undefined
        ? t(`activity.attachments.refused.${item.refusal}.unnamed`)
        : t(`activity.attachments.refused.${item.refusal}`, { name: item.fileName }),
    [t],
  );

  const add = useCallback(
    async (incoming: readonly File[], source: AddSource) => {
      if (incoming.length === 0) return;
      setChecking(true);
      const accepted: PendingAttachment[] = [];
      const refusedNow: RefusedFile[] = [];
      const taken = new Set(latestFiles.current.map((file) => file.fileName));
      let count = latestFiles.current.length;
      let total = latestFiles.current.reduce((sum, file) => sum + file.size, 0);
      const at = now();
      const references: string[] = [];
      for (const file of incoming) {
        const screenshot = source === "paste" && isClipboardBitmap(file);
        const fileName = screenshot
          ? screenshotName(at, file.type, taken)
          : uniqueName(file.name, taken);
        const shownName = file.name === "" && !screenshot ? undefined : fileName;
        if (count >= MAX_ATTACHMENTS) {
          refusedNow.push({ fileName: shownName, refusal: "tooMany" });
          continue;
        }
        if (total + file.size > MAX_COMMENT_ATTACHMENT_BYTES && file.size > 0) {
          refusedNow.push({ fileName: shownName, refusal: "commentTooLarge" });
          continue;
        }
        const result = await checkFile(file, fileName);
        if (!result.ok) {
          refusedNow.push({
            fileName: result.refusal === "name" ? undefined : shownName,
            refusal: result.refusal,
          });
          continue;
        }
        taken.add(fileName);
        count += 1;
        total += file.size;
        keyCounter += 1;
        accepted.push({
          key: `attachment-${keyCounter}`,
          file,
          fileName,
          size: file.size,
          kind: result.kind,
          previewUrl: result.kind === "image" ? createPreview(file) : undefined,
        });
        if (result.kind === "image") {
          const alt = screenshot
            ? t("activity.attachments.screenshotAlt", { time: clockTime(at) })
            : fileName.replace(/\.[^.]+$/, "");
          const reference = imageReference(alt, fileName);
          if (reference !== undefined) references.push(reference);
        }
      }
      setChecking(false);
      if (accepted.length > 0) setList([...latestFiles.current, ...accepted]);
      setRefused(refusedNow);
      if (references.length > 0) insertText(references.join("\n"));
      const parts: string[] = [];
      if (accepted.length > 0) {
        parts.push(t("activity.attachments.attached", { count: accepted.length }));
      }
      parts.push(...refusedNow.map(refusalText));
      setAnnouncement(parts.join(" "));
    },
    [insertText, now, refusalText, setList, t],
  );

  const remove = useCallback(
    (key: string) => {
      const file = latestFiles.current.find((item) => item.key === key);
      if (file === undefined) return;
      revoke(file.previewUrl);
      setList(latestFiles.current.filter((item) => item.key !== key));
      onRemoved?.(file.fileName);
      setAnnouncement(t("activity.attachments.removed", { name: file.fileName }));
    },
    [onRemoved, setList, t],
  );

  const clear = useCallback(() => {
    for (const file of latestFiles.current) revoke(file.previewUrl);
    setList([]);
    setRefused([]);
    setAnnouncement("");
  }, [setList]);

  const encode = useCallback(
    (onProgress?: (done: number, total: number) => void) =>
      toUploads(
        latestFiles.current.map(({ file, fileName }) => ({ file, fileName })),
        onProgress,
      ),
    [],
  );

  const onPaste = useCallback(
    (event: ClipboardEvent<HTMLElement>) => {
      const pasted = pastedFiles(event.clipboardData);
      const pastedTextOnly = pasted.length === 0;
      if (pastedTextOnly) return;
      event.preventDefault();
      void add(pasted, "paste");
    },
    [add],
  );

  const dropHandlers = {
    onDragEnter: (event: DragEvent<HTMLElement>) => {
      if (!hasFiles(event)) return;
      event.preventDefault();
      dragDepth.current += 1;
      setDragging(true);
    },
    onDragOver: (event: DragEvent<HTMLElement>) => {
      if (!hasFiles(event)) return;
      event.preventDefault();
      event.dataTransfer.dropEffect = "copy";
    },
    onDragLeave: (event: DragEvent<HTMLElement>) => {
      if (!hasFiles(event)) return;
      dragDepth.current = Math.max(0, dragDepth.current - 1);
      if (dragDepth.current === 0) setDragging(false);
    },
    onDrop: (event: DragEvent<HTMLElement>) => {
      dragDepth.current = 0;
      setDragging(false);
      const dropped = [...event.dataTransfer.files];
      if (dropped.length === 0) return;
      event.preventDefault();
      void add(dropped, "drop");
    },
  };

  return {
    files,
    refused,
    announcement,
    dragging,
    checking,
    add,
    remove,
    dismissRefusals: () => setRefused([]),
    clear,
    encode,
    onPaste,
    dropHandlers,
  };
}

/** The catalog text of a refusal, for the composer's list of refused files. */
export function useRefusalText(): (item: RefusedFile) => string {
  const t = useT();
  return (item) =>
    item.fileName === undefined
      ? t(`activity.attachments.refused.${item.refusal}.unnamed`)
      : t(`activity.attachments.refused.${item.refusal}`, { name: item.fileName });
}
