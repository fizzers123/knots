import type { schemas } from "@vibesoar/contracts-ts";

/**
 * The raw view's text (LY-021, LAYERS L7): a Bronze payload as preformatted lines of JSON,
 * with every masked field marked. Pure functions, unit-tested. Nothing here builds HTML:
 * the lines are rendered as React text, and characters that could hide or reorder what a
 * reader sees (control, bidirectional and invisible format characters) are shown as
 * visible `\uXXXX` escapes, so a payload can never pass for something else (Trojan Source).
 */
type RawItem = ReturnType<typeof schemas.GetSignalRawResponse.parse>;
export type RawPayload = NonNullable<RawItem["payload"]>;

/** `vibesoar_contracts.layers.MASKED`: what the API shows instead of a masked value. */
export const MASKED = "[masked]";

/** Characters that change how text is displayed without being visible themselves. */
function hidden(code: number): boolean {
  return (
    code < 0x20 ||
    (code >= 0x7f && code <= 0x9f) ||
    code === 0xad ||
    code === 0x061c ||
    code === 0x180e ||
    (code >= 0x200b && code <= 0x200f) ||
    (code >= 0x2028 && code <= 0x202e) ||
    (code >= 0x2060 && code <= 0x206f) ||
    code === 0xfeff ||
    (code >= 0xfff9 && code <= 0xfffb) ||
    (code >= 0xe0000 && code <= 0xe007f)
  );
}

function escape(code: number): string {
  if (code <= 0xffff) return `\\u${code.toString(16).toUpperCase().padStart(4, "0")}`;
  return `\\u{${code.toString(16).toUpperCase()}}`;
}

/** `text` with every hidden character shown as an escape, everything else as it is. */
export function visible(text: string): string {
  let out = "";
  for (const char of text) {
    const code = char.codePointAt(0) ?? 0;
    out += hidden(code) ? escape(code) : char;
  }
  return out;
}

/** Whether `text` holds a character `visible` escapes. */
export function hasHidden(text: string): boolean {
  for (const char of text) {
    if (hidden(char.codePointAt(0) ?? 0)) return true;
  }
  return false;
}

/** A JSON string literal, with hidden characters escaped. */
function literal(text: string): string {
  return visible(JSON.stringify(text));
}

export interface RawLine {
  /** Nesting depth, for the indentation. */
  depth: number;
  /** The line's text: JSON, never HTML. */
  text: string;
  /** The value on this line is masked (its path is in `maskedFields`, or it is `[masked]`). */
  masked: boolean;
}

function scalar(value: unknown): string {
  if (value === null) return "null";
  if (typeof value === "string") return literal(value);
  if (typeof value === "number") return Number.isFinite(value) ? String(value) : "null";
  if (typeof value === "boolean") return value ? "true" : "false";
  return "null";
}

function isObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

/** The children of an array or object, keyed by index or name; `undefined` for a scalar. */
function children(value: unknown): [string, unknown][] | undefined {
  if (Array.isArray(value)) {
    return (value as unknown[]).map((item, index): [string, unknown] => [String(index), item]);
  }
  return isObject(value) ? Object.entries(value) : undefined;
}

/**
 * The payload as indented JSON lines, keys in their stored (canonical) order. A line is
 * marked masked when its dotted path (`user.upn`, `items.0.mail`) is in `maskedFields`,
 * when an enclosing path is, or when its value is exactly `[masked]`.
 */
export function rawLines(payload: RawPayload, maskedFields: readonly string[]): RawLine[] {
  const masked = new Set(maskedFields);
  const lines: RawLine[] = [];
  const isMasked = (path: string, inherited: boolean) => inherited || masked.has(path);

  const walk = (
    value: unknown,
    path: string,
    depth: number,
    prefix: string,
    suffix: string,
    inherited: boolean,
  ) => {
    const here = isMasked(path, inherited);
    const entries = children(value);
    if (entries !== undefined) {
      const list = Array.isArray(value);
      const [open, close] = list ? ["[", "]"] : ["{", "}"];
      if (entries.length === 0) {
        lines.push({ depth, text: `${prefix}${open}${close}${suffix}`, masked: here });
        return;
      }
      lines.push({ depth, text: `${prefix}${open}`, masked: here });
      entries.forEach(([key, item], index) => {
        const childPath = path === "" ? key : `${path}.${key}`;
        const childPrefix = list ? "" : `${literal(key)}: `;
        walk(item, childPath, depth + 1, childPrefix, index < entries.length - 1 ? "," : "", here);
      });
      lines.push({ depth, text: `${close}${suffix}`, masked: here });
      return;
    }
    lines.push({
      depth,
      text: `${prefix}${scalar(value)}${suffix}`,
      masked: here || value === MASKED,
    });
  };

  walk(payload, "", 0, "", "", false);
  return lines;
}

/** Whether any key or string value of `value`, at any depth, holds a hidden character. */
export function anyHidden(value: unknown): boolean {
  if (typeof value === "string") return hasHidden(value);
  const entries = children(value);
  return entries !== undefined && entries.some(([key, item]) => hasHidden(key) || anyHidden(item));
}
