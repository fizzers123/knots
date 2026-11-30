import { createContext, useContext, type ComponentType } from "react";

/**
 * The command palette slot (RD-003 for RD-010). A feature fills it by exporting
 * `palette` (a component taking `PaletteSlotProps`) from `src/<feature>/palette.tsx`; the
 * shell discovers it at build time, as it discovers routes, so RD-010 never edits the
 * shell. With a palette, the top bar's search field and Ctrl K / ⌘K open it; without one,
 * Ctrl K focuses the search field (`GlobalSearch`), as before.
 */
export interface PaletteSlotProps {
  /** Close the palette; the shell returns focus to where it was opened from. */
  onClose: () => void;
}

export type PaletteComponent = ComponentType<PaletteSlotProps>;

export class PaletteSlotError extends Error {
  override name = "PaletteSlotError";
}

/** The palette among the discovered modules: none, or exactly one feature's. */
export function findPalette(
  modules: Readonly<Record<string, unknown>>,
): PaletteComponent | undefined {
  const found = Object.entries(modules).flatMap(([file, module]) => {
    const palette: unknown =
      typeof module === "object" && module !== null && "palette" in module
        ? (module as { palette: unknown }).palette
        : undefined;
    if (typeof palette !== "function" && (typeof palette !== "object" || palette === null)) {
      throw new PaletteSlotError(`${file} must export \`palette\` (a component)`);
    }
    return [palette as PaletteComponent];
  });
  if (found.length > 1) {
    throw new PaletteSlotError(
      `Only one feature may fill the palette slot (found ${found.length})`,
    );
  }
  return found[0];
}

/** Every src/<feature>/palette.tsx, discovered at build time (none until RD-010). */
export const featurePaletteModules: Readonly<Record<string, unknown>> = import.meta.glob(
  "../*/palette.tsx",
  { eager: true },
);

export interface PaletteControl {
  /** True once a feature filled the slot. */
  available: boolean;
  /** Opens the palette (no-op without one). */
  open: () => void;
}

export const PaletteContext = createContext<PaletteControl>({
  available: false,
  open: () => undefined,
});

/** The top bar and features open the palette through this. */
export function usePalette(): PaletteControl {
  return useContext(PaletteContext);
}

/** True for Ctrl K and ⌘K. */
export function isPaletteKey(event: KeyboardEvent): boolean {
  return (event.ctrlKey || event.metaKey) && !event.altKey && event.key.toLowerCase() === "k";
}
