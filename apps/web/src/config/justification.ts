import { schemas } from "@vibesoar/contracts-ts";

/**
 * The mandatory justification of deploy-test and promotion (C7 as amended by BD-001):
 * plain text, trimmed, 20 to 2000 characters, no control characters. The bounds come from
 * the generated zod constants; the control-character rule is the contract's validator
 * (`vibesoar_contracts.config.Justification`), repeated here by code point because the
 * generated schema leaves it out. It is only ever shown as text, never as HTML.
 */
export const JUSTIFICATION_MIN = Math.max(
  schemas.deployConfigVersionToTestBodyJustificationMin,
  schemas.promoteConfigVersionToProdBodyJustificationMin,
);
export const JUSTIFICATION_MAX = Math.min(
  schemas.deployConfigVersionToTestBodyJustificationMax,
  schemas.promoteConfigVersionToProdBodyJustificationMax,
);

/** C0 controls, DEL and C1 controls (U+0000–U+001F, U+007F–U+009F); a newline is one. */
export function hasControlCharacter(text: string): boolean {
  for (const char of text) {
    const code = char.codePointAt(0) ?? 0;
    if (code <= 0x1f || (code >= 0x7f && code <= 0x9f)) return true;
  }
  return false;
}

export type JustificationProblem = "tooShort" | "tooLong" | "control";

/** What is wrong with `raw` once trimmed, or `undefined` when it may be sent. */
export function justificationProblem(raw: string): JustificationProblem | undefined {
  const text = raw.trim();
  if (hasControlCharacter(text)) return "control";
  const length = [...text].length;
  if (length < JUSTIFICATION_MIN) return "tooShort";
  if (length > JUSTIFICATION_MAX) return "tooLong";
  return undefined;
}

/** Characters counted the way the API counts them (code points of the trimmed text). */
export function justificationLength(raw: string): number {
  return [...raw.trim()].length;
}
