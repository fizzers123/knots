export const JUSTIFICATION_MIN = 20;
export const JUSTIFICATION_MAX = 2000;
/** `MAX_NOTE` of the contract: reasons and notes. */
export const NOTE_MAX = 2000;

export type JustificationProblem = "too_short" | "too_long" | "control_characters";

function isControl(code: number): boolean {
  return code <= 0x1f || (code >= 0x7f && code <= 0x9f);
}

/**
 * The first problem of a justification as typed, or `undefined` if it is valid.
 *
 * The mandatory justification of deploy-test and promotion (ADR 0018 K15, BD-001),
 * mirrored from `vibesoar_contracts.config.Justification`: plain text, trimmed, 20 to 2000
 * characters, no control character (C0, DEL, C1). It is sent as text and shown as text,
 * never as HTML. The API checks it again.
 */
export function justificationProblem(value: string): JustificationProblem | undefined {
  const trimmed = value.trim();
  for (let index = 0; index < trimmed.length; index += 1) {
    if (isControl(trimmed.charCodeAt(index))) return "control_characters";
  }
  if (trimmed.length < JUSTIFICATION_MIN) return "too_short";
  if (trimmed.length > JUSTIFICATION_MAX) return "too_long";
  return undefined;
}

/** The value as it is sent: trimmed. */
export function cleanJustification(value: string): string {
  return value.trim();
}
