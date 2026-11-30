import { Link } from "@tanstack/react-router";
import type { Ref } from "react";

import { useT } from "../i18n";
import { EnvironmentBanner, RoleSwitcher } from "../roles";
import { GlobalSearch } from "./GlobalSearch";
import searchStyles from "./GlobalSearch.module.css";
import { KnotsMark } from "./KnotsMark";
import { NewMenu } from "./NewMenu";
import { usePalette } from "./palette";
import { routePaths } from "./paths";
import styles from "./TopBar.module.css";
import { UserMenu } from "./UserMenu";

export interface TopBarProps {
  navId: string;
  navOpen: boolean;
  onToggleNav: () => void;
  menuButtonRef: Ref<HTMLButtonElement>;
}

function SearchIcon({ className }: { className: string | undefined }) {
  return (
    <svg className={className} viewBox="0 0 20 20" aria-hidden="true" focusable="false">
      <circle cx="8.5" cy="8.5" r="5.5" fill="none" stroke="currentColor" strokeWidth="2" />
      <path d="M13 13l4.5 4.5" stroke="currentColor" strokeWidth="2" strokeLinecap="round" />
    </svg>
  );
}

/** The search field as a button that opens the palette (RD-010's slot is filled). */
function PaletteField() {
  const t = useT();
  const palette = usePalette();
  return (
    <button
      type="button"
      className={styles.paletteField}
      aria-label={t("shell.palette.open")}
      aria-keyshortcuts="Control+K Meta+K"
      onClick={palette.open}
    >
      <SearchIcon className={styles.paletteIcon} />
      <span className={styles.paletteText}>{t("shell.palette.placeholder")}</span>
      <kbd className={searchStyles.key} aria-hidden="true">
        {t("shell.palette.key")}
      </kbd>
    </button>
  );
}

/**
 * The top bar (RD-003): the app's own title bar. It echoes the windows (face colour,
 * bevel, the green title plate) without fake window controls. Left to right: the menu
 * button (narrow screens), the KNOTS plate, the environment badge, the search field (or
 * the palette's field once RD-010 fills the slot), New ▾, Working as, the user menu.
 */
export function TopBar({ navId, navOpen, onToggleNav, menuButtonRef }: TopBarProps) {
  const t = useT();
  const palette = usePalette();
  return (
    <header className={styles.topBar}>
      <button
        ref={menuButtonRef}
        type="button"
        className={styles.menuButton}
        aria-expanded={navOpen}
        aria-controls={navId}
        aria-label={t(navOpen ? "shell.menu.close" : "shell.menu.open")}
        onClick={onToggleNav}
      >
        <svg viewBox="0 0 20 20" aria-hidden="true" focusable="false">
          <path
            d={navOpen ? "M5 5l10 10M15 5L5 15" : "M3 5h14M3 10h14M3 15h14"}
            stroke="currentColor"
            strokeWidth="2"
            strokeLinecap="square"
          />
        </svg>
      </button>
      <Link to={routePaths.home} className={styles.plate}>
        <KnotsMark className={styles.mark} />
        <span className={styles.brandText}>{t("app.name")}</span>
      </Link>
      <div className={styles.environment}>
        <EnvironmentBanner />
      </div>
      {palette.available ? <PaletteField /> : <GlobalSearch />}
      <NewMenu />
      <div className={styles.role}>
        <RoleSwitcher />
      </div>
      <UserMenu />
    </header>
  );
}
