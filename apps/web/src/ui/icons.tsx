/**
 * The window icons (one per kind of window, from docs/design/workstation/mockups.html) and
 * the glyphs of the window controls. Decorative only: always aria-hidden, the title and the
 * control's name carry the meaning.
 */
export const WINDOW_ICONS = [
  "queue",
  "list",
  "clock",
  "history",
  "handover",
  "summary",
  "context",
  "activity",
  "steps",
  "reporting",
  "key",
  "layers",
  "chart",
  "rule",
  "alert",
  "code",
  "seal",
  "plug",
  "decide",
] as const;
export type WindowIconKind = (typeof WINDOW_ICONS)[number];

/**
 * 16 × 16 stroke paths; currentColor, so they follow the title bar's ink. Plain strings:
 * circles are written as two arcs (`M x y a r r 0 1 0 2r 0 a r r 0 1 0 -2r 0`).
 */
const PATHS: Readonly<Record<WindowIconKind, string>> = {
  queue: "M1.5 9.5h4l1 2h3l1-2h4M1.5 9.5 3.5 3h9l2 6.5V14h-13z",
  list: "M5 4h9M5 8h9M5 12h9M2 4h.5M2 8h.5M2 12h.5",
  clock: "M2 8a6 6 0 1 0 12 0a6 6 0 1 0-12 0M8 4.5V8l2.5 1.5",
  history: "M2.5 8a5.5 5.5 0 1 0 1.6-3.9M2 2.5v2.5h2.5M8 5v3l2 1",
  handover: "M2 9h4l2 2h6M2 5h7l2 2",
  summary: "M2 2h5v5H2zM9 2h5v5H9zM2 9h5v5H2zM9 9h5v5H9z",
  context: "M1.5 5h13v9h-13zM1.5 5V2.5h4V5M6 5V2.5h4",
  activity: "M2 3h12v8H7l-3 3v-3H2z",
  steps: "M9 1.5 3 9h4.5L6.5 14.5 13 7H8.5z",
  reporting: "M3 14V2M3 2.5h9l-2 3 2 3H3",
  key: "M2 8a3 3 0 1 0 6 0a3 3 0 1 0-6 0M8 8h6.5M12 8v2.5M14 8v2",
  layers: "m8 2 6.5 3.5L8 9 1.5 5.5zM1.5 9 8 12.5 14.5 9",
  chart: "M2 14h12M3.5 14V9h2v5M7 14V4h2v10M10.5 14V7h2v7",
  rule: "M1.5 4h13v8h-13zM4 7h2M4 9.5h7M9 7h3",
  alert: "M8 2 15 14H1zM8 6.5v3.5M8 12h.01",
  code: "M5.5 4 2 8l3.5 4M10.5 4 14 8l-3.5 4M9 2.5 7 13.5",
  seal: "M4 7V5a4 4 0 0 1 8 0v2M3 7h10v7.5H3zM8 10v2",
  plug: "M6 1.5V5M10 1.5V5M3.5 5h9v2.5a4.5 4.5 0 0 1-9 0zM8 12v2.5",
  decide: "M8 1.5 14.5 8 8 14.5 1.5 8zM8 5v4M8 11h.01",
};

export function WindowIcon({
  kind,
  className,
}: {
  kind: WindowIconKind;
  className?: string | undefined;
}) {
  return (
    <svg
      className={className}
      viewBox="0 0 16 16"
      aria-hidden="true"
      focusable="false"
      fill="none"
      stroke="currentColor"
      strokeWidth="1.8"
      strokeLinecap="round"
      strokeLinejoin="round"
    >
      <path d={PATHS[kind]} />
    </svg>
  );
}

export type ControlGlyphKind = "collapse" | "open" | "restore" | "hide";

const GLYPHS: Readonly<Record<ControlGlyphKind, string>> = {
  collapse: "M1.5 8.5h7",
  open: "M1.5 1.5h7v7h-7zM1.5 2.6h7",
  restore: "M3.5 1.5h5v5M1.5 3.5h5v5h-5z",
  hide: "M2 2l6 6M8 2 2 8",
};

export function ControlGlyph({ kind }: { kind: ControlGlyphKind }) {
  return (
    <svg
      viewBox="0 0 10 10"
      aria-hidden="true"
      focusable="false"
      fill="none"
      stroke="currentColor"
      strokeWidth="1.8"
    >
      <path d={GLYPHS[kind]} />
    </svg>
  );
}
