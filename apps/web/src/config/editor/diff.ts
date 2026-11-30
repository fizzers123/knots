/**
 * The line diff of a proposal before it is sent (pure): what the commit will change, in
 * the order of the document, as `-`, `+` and context lines. Rendered as text, never HTML.
 */
export type DiffKind = "add" | "remove" | "context";

export interface DiffLine {
  kind: DiffKind;
  text: string;
}

function lines(text: string): string[] {
  const all = text.replace(/\r\n/g, "\n").split("\n");
  if (all.at(-1) === "") all.pop();
  return all;
}

/** Longest common subsequence diff of two texts (documents of at most a few hundred
 * lines, so the quadratic table is fine). */
export function lineDiff(before: string, after: string): DiffLine[] {
  const a = lines(before);
  const b = lines(after);
  const table: number[][] = Array.from({ length: a.length + 1 }, () =>
    new Array<number>(b.length + 1).fill(0),
  );
  for (let i = a.length - 1; i >= 0; i -= 1) {
    const row = table[i] ?? [];
    const next = table[i + 1] ?? [];
    for (let j = b.length - 1; j >= 0; j -= 1) {
      row[j] = a[i] === b[j] ? (next[j + 1] ?? 0) + 1 : Math.max(next[j] ?? 0, row[j + 1] ?? 0);
    }
  }
  const out: DiffLine[] = [];
  let i = 0;
  let j = 0;
  while (i < a.length || j < b.length) {
    if (i < a.length && j < b.length && a[i] === b[j]) {
      out.push({ kind: "context", text: a[i] ?? "" });
      i += 1;
      j += 1;
    } else if (
      i < a.length &&
      (j >= b.length || (table[i + 1]?.[j] ?? 0) >= (table[i]?.[j + 1] ?? 0))
    ) {
      out.push({ kind: "remove", text: a[i] ?? "" });
      i += 1;
    } else {
      out.push({ kind: "add", text: b[j] ?? "" });
      j += 1;
    }
  }
  return out;
}

/** The changed lines with `context` lines around them; gaps become `null`. */
export function hunks(diff: readonly DiffLine[], context = 2): (DiffLine | null)[] {
  const keep = new Set<number>();
  diff.forEach((line, index) => {
    if (line.kind === "context") return;
    for (let k = index - context; k <= index + context; k += 1) keep.add(k);
  });
  const out: (DiffLine | null)[] = [];
  let gap = false;
  diff.forEach((line, index) => {
    if (keep.has(index)) {
      if (gap && out.length > 0) out.push(null);
      out.push(line);
      gap = false;
    } else {
      gap = true;
    }
  });
  return out;
}
