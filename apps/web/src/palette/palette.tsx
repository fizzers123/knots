import { CommandPalette } from "./CommandPalette";

/**
 * Fills the shell's command palette slot (src/shell/palette.tsx, RD-003). The shell
 * discovers this module at build time; only one feature may export `palette`.
 */
export const palette = CommandPalette;
