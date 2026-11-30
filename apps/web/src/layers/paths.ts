/**
 * Paths this feature registers. The menu (`src/home/menu.ts`) links `layersRoutePaths.page`
 * for the roles that hold `layers.read`.
 */
export const layersRoutePaths = {
  /** LY-021: Admin → Layers (ADR 0019 section 2): backends, retention, Bronze counts, seals */
  page: "/admin/layers",
} as const;
