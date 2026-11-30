export interface DiffCell {
  cellType: string;
  source: string;
}

export type LineOp = "same" | "add" | "del";

export interface DiffLine {
  op: LineOp;
  text: string;
}

export type CellChange =
  | { kind: "same"; from: number; to: number; cell: DiffCell }
  | { kind: "changed"; from: number; to: number; cellType: string; lines: DiffLine[] }
  | { kind: "added"; to: number; cell: DiffCell }
  | { kind: "removed"; from: number; cell: DiffCell };

/** Above this many LCS cells a changed block is shown as removed plus added lines. */
const MAX_LCS = 4_000_000;

/** Longest common subsequence table walk; `equal(i, j)` compares a[i] and b[j]. */
function lcsPairs(n: number, m: number, equal: (i: number, j: number) => boolean) {
  const pairs: [number, number][] = [];
  if (n === 0 || m === 0) return pairs;
  if (n * m > MAX_LCS) return pairs;
  const width = m + 1;
  const table = new Uint32Array((n + 1) * width);
  for (let i = n - 1; i >= 0; i -= 1) {
    for (let j = m - 1; j >= 0; j -= 1) {
      table[i * width + j] = equal(i, j)
        ? (table[(i + 1) * width + j + 1] ?? 0) + 1
        : Math.max(table[(i + 1) * width + j] ?? 0, table[i * width + j + 1] ?? 0);
    }
  }
  let i = 0;
  let j = 0;
  while (i < n && j < m) {
    if (equal(i, j)) {
      pairs.push([i, j]);
      i += 1;
      j += 1;
    } else if ((table[(i + 1) * width + j] ?? 0) >= (table[i * width + j + 1] ?? 0)) {
      i += 1;
    } else {
      j += 1;
    }
  }
  return pairs;
}

function splitLines(text: string): string[] {
  return text === "" ? [] : text.replace(/\r\n?/g, "\n").split("\n");
}

/** Line diff of two texts. */
export function diffLines(before: string, after: string): DiffLine[] {
  const a = splitLines(before);
  const b = splitLines(after);
  const pairs = lcsPairs(a.length, b.length, (i, j) => a[i] === b[j]);
  const lines: DiffLine[] = [];
  let i = 0;
  let j = 0;
  for (const [pi, pj] of [...pairs, [a.length, b.length] as [number, number]]) {
    for (; i < pi; i += 1) lines.push({ op: "del", text: a[i] ?? "" });
    for (; j < pj; j += 1) lines.push({ op: "add", text: b[j] ?? "" });
    if (pi < a.length && pj < b.length) {
      lines.push({ op: "same", text: a[pi] ?? "" });
      i = pi + 1;
      j = pj + 1;
    }
  }
  return lines;
}

function sameCell(x: DiffCell | undefined, y: DiffCell | undefined): boolean {
  return x !== undefined && y !== undefined && x.cellType === y.cellType && x.source === y.source;
}

/**
 * Client-side diff of two flow versions, cell by cell, then line by line inside changed
 * cells. Only cell sources are compared (committed notebooks have their outputs cleared).
 * The result is plain data; the view renders it as text (escaped by React).
 *
 * Cell diff: identical cells are matched by LCS; between two matches, removed and added
 * cells of the same type are paired up as changed cells, the rest stay added or removed.
 */
export function diffCells(before: readonly DiffCell[], after: readonly DiffCell[]): CellChange[] {
  const pairs = lcsPairs(before.length, after.length, (i, j) => sameCell(before[i], after[j]));
  const changes: CellChange[] = [];
  let i = 0;
  let j = 0;
  const flush = (untilI: number, untilJ: number) => {
    while (i < untilI || j < untilJ) {
      const from = before[i];
      const to = after[j];
      if (i < untilI && j < untilJ && from !== undefined && to !== undefined) {
        if (from.cellType === to.cellType) {
          changes.push({
            kind: "changed",
            from: i,
            to: j,
            cellType: to.cellType,
            lines: diffLines(from.source, to.source),
          });
          i += 1;
          j += 1;
          continue;
        }
      }
      if (i < untilI && from !== undefined) {
        changes.push({ kind: "removed", from: i, cell: from });
        i += 1;
      } else if (j < untilJ && to !== undefined) {
        changes.push({ kind: "added", to: j, cell: to });
        j += 1;
      } else {
        break;
      }
    }
  };
  for (const [pi, pj] of pairs) {
    flush(pi, pj);
    const cell = before[pi];
    if (cell !== undefined) changes.push({ kind: "same", from: pi, to: pj, cell });
    i = pi + 1;
    j = pj + 1;
  }
  flush(before.length, after.length);
  return changes;
}

/** True if nothing differs. */
export function isUnchanged(changes: readonly CellChange[]): boolean {
  return changes.every((change) => change.kind === "same");
}
