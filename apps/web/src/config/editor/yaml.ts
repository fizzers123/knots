/**
 * A small, line-preserving model of the RBAC documents (CF-031): the forms change one
 * value and every other byte of the document stays as the person wrote it, comments
 * included. It reads the YAML the documents use (block mappings with plain keys, plain and
 * quoted scalars, flow sequences and mappings, block sequences of them) and writes values
 * in the documents' own style: block keys, flow collections (`[a, b]`, `{ k: v }`), long
 * flow values on their own line as Prettier wraps them.
 *
 * It is not a YAML parser for anything else. What it cannot place exactly it refuses
 * (`YamlEditError`) instead of guessing; the server compiles every proposal anyway and
 * answers a refusal with its schema path.
 */
export type YamlValue = string | YamlValue[] | { [key: string]: YamlValue };
export type YamlMap = { [key: string]: YamlValue };

export class YamlEditError extends Error {
  override name = "YamlEditError";
}

const KEY_LINE = /^( *)([A-Za-z0-9_][A-Za-z0-9_.-]*):(?: (.*)|)$/;
const ITEM_LINE = /^( *)- (.*)$/;
const LINE_LIMIT = 100;
const INDENT = 2;

interface Entry {
  key: string;
  indent: number;
  /** Index of the key line. */
  line: number;
  /** Index after the last line that belongs to the entry (its value or children). */
  end: number;
  /** The inline value after `key:`, without its comment ("" when on the next lines). */
  inline: string;
  /** The comment of the key line, with its `#`, or "". */
  comment: string;
}

function isBlankOrComment(line: string): boolean {
  const trimmed = line.trim();
  return trimmed === "" || trimmed.startsWith("#");
}

function indentOf(line: string): number {
  return line.length - line.trimStart().length;
}

/** `value # comment` → [`value`, `# comment`], outside quotes only. */
export function splitComment(text: string): [string, string] {
  let quote: string | null = null;
  for (let i = 0; i < text.length; i += 1) {
    const ch = text[i];
    if (quote !== null) {
      if (ch === quote) quote = null;
      continue;
    }
    if (ch === '"' || ch === "'") quote = ch;
    else if (ch === "#" && (i === 0 || text[i - 1] === " ")) {
      return [text.slice(0, i).trimEnd(), text.slice(i)];
    }
  }
  return [text.trimEnd(), ""];
}

export function splitLines(text: string): string[] {
  const lines = text.replace(/\r\n/g, "\n").split("\n");
  if (lines.at(-1) === "") lines.pop();
  return lines;
}

/** One trailing newline, as a person's editor saves it. */
export function joinLines(lines: readonly string[]): string {
  return `${lines.join("\n")}\n`;
}

/** The entries directly inside `[from, to)` at the indentation of the first key line. */
function entriesIn(lines: readonly string[], from: number, to: number): Entry[] {
  const entries: Entry[] = [];
  let indent: number | undefined;
  for (let i = from; i < to; i += 1) {
    const line = lines[i] ?? "";
    if (isBlankOrComment(line)) continue;
    const match = KEY_LINE.exec(line);
    const own = indentOf(line);
    if (indent === undefined) {
      if (match === null) return [];
      indent = own;
    }
    if (own < indent) break;
    if (own > indent || match === null) {
      if (own === indent && ITEM_LINE.test(line) && entries.length > 0) continue;
      if (own === indent) throw new YamlEditError(`unexpected line ${i + 1}`);
      continue;
    }
    const [inline, comment] = splitComment(match[3] ?? "");
    entries.push({ key: match[2] ?? "", indent: own, line: i, end: i + 1, inline, comment });
  }
  for (const entry of entries) entry.end = endOfOwnLines(lines, entry, to);
  return entries;
}

/** An entry runs to its last own line: deeper lines, and block items at its indent. */
function endOfOwnLines(lines: readonly string[], entry: Entry, to: number): number {
  let end = entry.line + 1;
  for (let i = entry.line + 1; i < to; i += 1) {
    const line = lines[i] ?? "";
    if (isBlankOrComment(line)) continue;
    const own = indentOf(line);
    if (own > entry.indent || (own === entry.indent && ITEM_LINE.test(line))) end = i + 1;
    else break;
  }
  return end;
}

function find(lines: readonly string[], path: readonly string[]): Entry | undefined {
  let from = 0;
  let to = lines.length;
  let found: Entry | undefined;
  for (const key of path) {
    found = entriesIn(lines, from, to).find((entry) => entry.key === key);
    if (found === undefined) return undefined;
    from = found.line + 1;
    to = found.end;
  }
  return found;
}

class FlowReader {
  private i = 0;

  constructor(private readonly text: string) {}

  read(): YamlValue {
    const value = this.value();
    this.space();
    if (this.i !== this.text.length) throw new YamlEditError("unexpected text after a value");
    return value;
  }

  private space(): void {
    while (this.i < this.text.length && /\s/.test(this.text[this.i] ?? "")) this.i += 1;
  }

  private value(): YamlValue {
    this.space();
    const ch = this.text[this.i];
    if (ch === "[") return this.sequence();
    if (ch === "{") return this.mapping();
    return this.scalar(true);
  }

  private sequence(): YamlValue[] {
    this.i += 1;
    const items: YamlValue[] = [];
    this.space();
    if (this.text[this.i] === "]") {
      this.i += 1;
      return items;
    }
    for (;;) {
      items.push(this.value());
      this.space();
      const ch = this.text[this.i];
      this.i += 1;
      if (ch === "]") return items;
      if (ch !== ",") throw new YamlEditError("expected , or ]");
      this.space();
      if (this.text[this.i] === "]") {
        this.i += 1;
        return items;
      }
    }
  }

  private mapping(): YamlMap {
    this.i += 1;
    const map: YamlMap = {};
    this.space();
    if (this.text[this.i] === "}") {
      this.i += 1;
      return map;
    }
    for (;;) {
      this.space();
      const key = this.scalar(false);
      this.space();
      if (this.text[this.i] !== ":") throw new YamlEditError("expected :");
      this.i += 1;
      map[key] = this.value();
      this.space();
      const ch = this.text[this.i];
      this.i += 1;
      if (ch === "}") return map;
      if (ch !== ",") throw new YamlEditError("expected , or }");
      this.space();
      if (this.text[this.i] === "}") {
        this.i += 1;
        return map;
      }
    }
  }

  private scalar(inValue: boolean): string {
    const ch = this.text[this.i];
    if (ch === '"' || ch === "'") {
      const end = this.text.indexOf(ch, this.i + 1);
      if (end < 0) throw new YamlEditError("unterminated quote");
      const raw = this.text.slice(this.i + 1, end);
      this.i = end + 1;
      if (ch === '"' && raw.includes("\\")) throw new YamlEditError("escapes are not edited");
      return raw;
    }
    const start = this.i;
    while (this.i < this.text.length) {
      const c = this.text[this.i] ?? "";
      if (",[]{}".includes(c)) break;
      if (c === ":" && (!inValue || /\s/.test(this.text[this.i + 1] ?? " "))) break;
      this.i += 1;
    }
    const value = this.text.slice(start, this.i).trim();
    if (value === "" || /^[&*!|>%@`]/.test(value)) throw new YamlEditError("not a plain scalar");
    return value;
  }
}

export function parseFlow(text: string): YamlValue {
  return new FlowReader(text).read();
}

function valueOf(lines: readonly string[], entry: Entry): YamlValue {
  if (entry.inline !== "") {
    const continuation = lines
      .slice(entry.line + 1, entry.end)
      .filter((line) => !isBlankOrComment(line))
      .map((line) => splitComment(line.trim())[0]);
    return parseFlow([entry.inline, ...continuation].join(" "));
  }
  const children = entriesIn(lines, entry.line + 1, entry.end);
  if (children.length > 0) {
    const map: YamlMap = {};
    for (const child of children) map[child.key] = valueOf(lines, child);
    return map;
  }
  const items: YamlValue[] = [];
  const flow: string[] = [];
  for (const line of lines.slice(entry.line + 1, entry.end)) {
    if (isBlankOrComment(line)) continue;
    const item = ITEM_LINE.exec(line);
    if (item !== null) items.push(parseFlow(splitComment(item[2] ?? "")[0]));
    else flow.push(splitComment(line.trim())[0]);
  }
  if (flow.length > 0 && items.length === 0) return parseFlow(flow.join(" "));
  if (flow.length > 0) throw new YamlEditError("mixed block and flow values");
  return items;
}

/** The whole document as values (the top-level mapping). */
export function readDocument(text: string): YamlMap {
  const lines = splitLines(text);
  const map: YamlMap = {};
  for (const entry of entriesIn(lines, 0, lines.length)) map[entry.key] = valueOf(lines, entry);
  return map;
}

const PLAIN = /^[A-Za-z0-9_][A-Za-z0-9_ .&()/-]*$/;
const RESERVED = /^(true|false|yes|no|on|off|null|~|[0-9][0-9._]*)$/i;

export function formatScalar(value: string): string {
  if (PLAIN.test(value) && value === value.trim() && !RESERVED.test(value)) return value;
  return JSON.stringify(value);
}

/** A value in the documents' flow style: `[a, b]`, `{ k: v }`, scalars plain. */
export function formatFlow(value: YamlValue): string {
  if (typeof value === "string") return formatScalar(value);
  if (Array.isArray(value)) return `[${value.map(formatFlow).join(", ")}]`;
  const parts = Object.entries(value).map(([k, v]) => `${formatScalar(k)}: ${formatFlow(v)}`);
  return parts.length === 0 ? "{}" : `{ ${parts.join(", ")} }`;
}

/** As Prettier: a trailing comment never makes a value wrap. */
function keyLines(indent: number, key: string, value: string, comment: string): string[] {
  const pad = " ".repeat(indent);
  const tail = comment === "" ? "" : ` ${comment}`;
  const single = `${pad}${key}: ${value}`;
  if (single.length <= LINE_LIMIT || !/^[[{]/.test(value)) return [`${single}${tail}`];
  return [`${pad}${key}:${tail}`, `${pad}${" ".repeat(INDENT)}${value}`];
}

/**
 * `text` with the value at `path` set to `value` (written in flow style), or removed when
 * `value` is `null`. Missing parents are created at the end of their parent; a parent
 * below the top level that a removal leaves empty is removed too. Comment lines of the old
 * value go with it; the key line's own comment stays.
 */
export function setValue(text: string, path: readonly string[], value: YamlValue | null): string {
  if (path.length === 0) throw new YamlEditError("empty path");
  const lines = splitLines(text);
  const entry = find(lines, path);
  if (value === null) {
    if (entry === undefined) return joinLines(lines);
    lines.splice(entry.line, entry.end - entry.line);
    const parentPath = path.slice(0, -1);
    if (parentPath.length >= 2) {
      const parent = find(lines, parentPath);
      if (parent !== undefined && parent.inline === "" && parent.end === parent.line + 1) {
        return setValue(joinLines(lines), parentPath, null);
      }
    }
    return joinLines(lines);
  }
  const formatted = formatFlow(value);
  if (entry !== undefined) {
    if (entry.inline === "" && entriesIn(lines, entry.line + 1, entry.end).length > 0) {
      throw new YamlEditError(`${path.join(".")} is a block mapping`);
    }
    const replacement = keyLines(entry.indent, entry.key, formatted, entry.comment);
    lines.splice(entry.line, entry.end - entry.line, ...replacement);
    return joinLines(lines);
  }
  return joinLines(insert(lines, path, formatted));
}

/** `{}` was a placeholder for a block mapping: the key line without it. */
function withoutBlockPlaceholder(parent: Entry): string {
  return `${" ".repeat(parent.indent)}${parent.key}:${parent.comment === "" ? "" : ` ${parent.comment}`}`;
}

function insert(lines: string[], path: readonly string[], formatted: string): string[] {
  const key = path.at(-1) ?? "";
  const parentPath = path.slice(0, -1);
  let at = lines.length;
  let indent = 0;
  if (parentPath.length > 0) {
    let parent = find(lines, parentPath);
    if (parent === undefined) {
      lines = splitLines(setValue(joinLines(lines), parentPath, {}));
      parent = find(lines, parentPath);
      if (parent === undefined) throw new YamlEditError("cannot create the parent");
      lines[parent.line] = withoutBlockPlaceholder(parent);
      parent = { ...parent, inline: "" };
    }
    if (parent.inline !== "") throw new YamlEditError(`${parentPath.join(".")} is a flow value`);
    const children = entriesIn(lines, parent.line + 1, parent.end);
    indent = children[0]?.indent ?? parent.indent + INDENT;
    at = parent.end;
  }
  lines.splice(at, 0, ...keyLines(indent, formatScalar(key), formatted, ""));
  return lines;
}

/** The value at `path`, or `undefined`. */
export function getValue(text: string, path: readonly string[]): YamlValue | undefined {
  let current: YamlValue | undefined = readDocument(text);
  for (const key of path) {
    if (current === undefined || typeof current === "string" || Array.isArray(current)) {
      return undefined;
    }
    current = current[key];
  }
  return current;
}
