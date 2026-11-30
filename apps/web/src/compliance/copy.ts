export type CopyResult = "copied" | "selected";

/** False when the permission is denied or the context is not secure. */
async function wroteToClipboard(clipboard: Clipboard, text: string): Promise<boolean> {
  try {
    await clipboard.writeText(text);
    return true;
  } catch {
    return false;
  }
}

/**
 * Copy with a fallback: the async Clipboard API needs a secure context and permission.
 * When it is missing or refuses, the text is selected so the user can press Ctrl+C.
 */
export async function copyText(
  text: string,
  field: HTMLTextAreaElement | HTMLInputElement,
): Promise<CopyResult> {
  const clipboard: Clipboard | undefined =
    typeof navigator === "undefined" ? undefined : navigator.clipboard;
  if (
    clipboard !== undefined &&
    typeof clipboard.writeText === "function" &&
    (await wroteToClipboard(clipboard, text))
  ) {
    return "copied";
  }
  field.focus();
  field.select();
  return "selected";
}
