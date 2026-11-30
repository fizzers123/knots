export const MIN_JUSTIFICATION = 20;
export const MAX_JUSTIFICATION = 2000;

export type JustificationProblem = "missing" | "short" | "long" | "control";

/** C0 controls, DEL and C1 controls (`JUSTIFICATION_PATTERN`), line breaks included. */
export function hasControlCharacter(text: string): boolean {
  for (const char of text) {
    const code = char.codePointAt(0) ?? 0;
    if (code < 0x20 || (code >= 0x7f && code <= 0x9f)) return true;
  }
  return false;
}

/**
 * The justification of a reprocess request or a backend switch (BD-001): plain text,
 * trimmed, 20 to 2000 characters, no control characters (`vibesoar_contracts.config
 * .Justification`). Checked here so the form explains a problem before anything is sent;
 * the API checks it again.
 *
 * What is wrong with `text` as a justification, after trimming; `undefined` if valid.
 */
export function justificationProblem(text: string): JustificationProblem | undefined {
  const trimmed = text.trim();
  if (trimmed === "") return "missing";
  if (hasControlCharacter(trimmed)) return "control";
  const codePoints = [...trimmed].length;
  if (codePoints < MIN_JUSTIFICATION) return "short";
  if (codePoints > MAX_JUSTIFICATION) return "long";
  return undefined;
}
