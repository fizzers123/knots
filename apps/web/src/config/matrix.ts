import { Role, TicketType } from "@vibesoar/contracts-ts";

import type { DiffLine } from "./api";

/**
 * The structural diff of two compiled RBAC versions as matrices (pure, unit-tested):
 * role × action for the action scopes, role × ticket type for the per-type reads, and the
 * remaining lines (risk ceilings, approvals, activation, attributes, portal) as a list.
 * What is reviewed is the compiled value, never the text (ADR 0017, CF-T3).
 */
export type Direction = DiffLine["direction"];

export interface MatrixCell {
  before: string | null;
  after: string | null;
  direction: Direction;
  path: string;
}

export interface Matrix {
  rows: string[];
  columns: string[];
  /** `cells.get(row)?.get(column)`; a missing cell is unchanged. */
  cells: Map<string, Map<string, MatrixCell>>;
}

export interface DiffMatrices {
  actions: Matrix;
  typeReads: Matrix;
  /** Every line that is neither an action scope nor a per-type read of a role. */
  other: DiffLine[];
  counts: Readonly<Record<Direction, number>>;
}

const ROLE_ORDER: readonly string[] = Object.values(Role);
const TYPE_ORDER: readonly string[] = Object.values(TicketType);

function byOrder(order: readonly string[]) {
  return (a: string, b: string) => {
    const [ia, ib] = [order.indexOf(a), order.indexOf(b)];
    if (ia !== ib) return (ia < 0 ? order.length : ia) - (ib < 0 ? order.length : ib);
    return a.localeCompare(b);
  };
}

function emptyMatrix(): Matrix {
  return { rows: [], columns: [], cells: new Map() };
}

function put(matrix: Matrix, row: string, column: string, line: DiffLine): void {
  let cells = matrix.cells.get(row);
  if (cells === undefined) {
    cells = new Map();
    matrix.cells.set(row, cells);
  }
  cells.set(column, {
    before: line.before ?? null,
    after: line.after ?? null,
    direction: line.direction,
    path: line.path,
  });
}

function finish(matrix: Matrix, columnOrder: readonly string[]): Matrix {
  const rows = [...matrix.cells.keys()].sort(byOrder(ROLE_ORDER));
  const columns = new Set<string>();
  for (const cells of matrix.cells.values()) for (const column of cells.keys()) columns.add(column);
  return { ...matrix, rows, columns: [...columns].sort(byOrder(columnOrder)) };
}

export function diffMatrices(lines: readonly DiffLine[]): DiffMatrices {
  const actions = emptyMatrix();
  const typeReads = emptyMatrix();
  const other: DiffLine[] = [];
  const counts: Record<Direction, number> = { wider: 0, narrower: 0, both: 0 };
  for (const line of lines) {
    counts[line.direction] += 1;
    const role = line.role ?? undefined;
    if (line.area === "action_scope" && role !== undefined && line.action != null) {
      put(actions, role, line.action, line);
    } else if (line.area === "type_read" && role !== undefined && line.ticketType != null) {
      put(typeReads, role, line.ticketType, line);
    } else {
      other.push(line);
    }
  }
  return {
    actions: finish(actions, []),
    typeReads: finish(typeReads, TYPE_ORDER),
    other,
    counts,
  };
}

export type TextDiffKind = "add" | "remove" | "hunk" | "context";

/** One line of a unified diff, classified for display (always rendered as text). */
export function classifyDiffLine(line: string): TextDiffKind {
  if (line.startsWith("@@")) return "hunk";
  if (line.startsWith("+") && !line.startsWith("+++")) return "add";
  if (line.startsWith("-") && !line.startsWith("---")) return "remove";
  return "context";
}

export function unifiedLines(diff: string): { kind: TextDiffKind; text: string }[] {
  const lines = diff.split("\n");
  if (lines.at(-1) === "") lines.pop();
  return lines.map((text) => ({ kind: classifyDiffLine(text), text }));
}
