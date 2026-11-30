/**
 * Theme preference: "system" follows prefers-color-scheme, "light" and "dark" set
 * data-theme on <html>. Stored per browser; storage failures fall back to "system".
 */
export const THEME_PREFERENCES = ["system", "light", "dark"] as const;
export type ThemePreference = (typeof THEME_PREFERENCES)[number];

const STORAGE_KEY = "vibesoar.theme";

export function isThemePreference(value: unknown): value is ThemePreference {
  return typeof value === "string" && (THEME_PREFERENCES as readonly string[]).includes(value);
}

export function readStoredTheme(): ThemePreference {
  try {
    const value = window.localStorage.getItem(STORAGE_KEY);
    return isThemePreference(value) ? value : "system";
  } catch {
    return "system";
  }
}

/**
 * Says whether the choice was stored. In private mode or with blocked storage it was not,
 * and the choice lasts for this page only.
 */
function storedInBrowser(preference: ThemePreference): boolean {
  try {
    window.localStorage.setItem(STORAGE_KEY, preference);
    return true;
  } catch {
    return false;
  }
}

export function storeTheme(preference: ThemePreference): void {
  storedInBrowser(preference);
}

export function applyTheme(preference: ThemePreference, root = document.documentElement): void {
  if (preference === "system") {
    delete root.dataset.theme;
  } else {
    root.dataset.theme = preference;
  }
}
