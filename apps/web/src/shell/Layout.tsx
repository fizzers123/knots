import { Outlet } from "@tanstack/react-router";
import { useEffect, useMemo, useRef, useState, type MouseEvent } from "react";

import { EntityDrawerHost } from "../entities";
import { useRecordOpened } from "../home/recent";
import { useT } from "../i18n";
import { GlobalShortcuts } from "./GlobalShortcuts";
import styles from "./Layout.module.css";
import { isPaletteKey, PaletteContext, type PaletteComponent } from "./palette";
import { ignoresShortcuts, ShortcutProvider } from "./shortcuts";
import { Sidebar } from "./Sidebar";
import { TopBar } from "./TopBar";

export const MAIN_ID = "main-content";
const NAV_ID = "app-navigation";

export interface LayoutProps {
  /** The entity drawer host; on by default. Tests turn it off to cover hostless links. */
  entityDrawer?: boolean;
  /** The component in the command palette slot (RD-010); none until a feature fills it. */
  palette?: PaletteComponent;
}

/**
 * Top bar, topic sidebar and the main area (ADR 0020 U3).
 *
 * "Recently opened" (RD-012) records from the first page on, not only once Home shows.
 * Opening the drawer moves focus into it, so keyboard users land in the navigation.
 * Ctrl K / ⌘K opens the palette from anywhere once a feature fills the slot, and so does
 * "/" outside fields and dialogs, without Ctrl, Alt or Meta. Without one, GlobalSearch
 * keeps both keys and focuses the search field. Entity links anywhere open the overlay
 * drawer over the current page (VS-033).
 */
export function Layout({ entityDrawer = true, palette: Palette }: LayoutProps = {}) {
  useRecordOpened();
  const t = useT();
  const [navOpen, setNavOpen] = useState(false);
  const [paletteOpen, setPaletteOpen] = useState(false);
  const menuButtonRef = useRef<HTMLButtonElement>(null);
  const navRef = useRef<HTMLElement>(null);
  const mainRef = useRef<HTMLElement>(null);
  const paletteOpener = useRef<Element | null>(null);

  useEffect(() => {
    if (navOpen) navRef.current?.focus();
  }, [navOpen]);

  const palette = useMemo(
    () => ({
      available: Palette !== undefined,
      open: () => {
        if (Palette === undefined) return;
        paletteOpener.current = document.activeElement;
        setNavOpen(false);
        setPaletteOpen(true);
      },
    }),
    [Palette],
  );

  useEffect(() => {
    if (Palette === undefined) return undefined;
    const openPaletteOnSlashOrCtrlK = (event: KeyboardEvent) => {
      const plainSlash =
        event.key === "/" &&
        !event.ctrlKey &&
        !event.metaKey &&
        !event.altKey &&
        !ignoresShortcuts(event.target);
      if (!plainSlash && !isPaletteKey(event)) return;
      event.preventDefault();
      palette.open();
    };
    document.addEventListener("keydown", openPaletteOnSlashOrCtrlK);
    return () => document.removeEventListener("keydown", openPaletteOnSlashOrCtrlK);
  }, [Palette, palette]);

  const closePalette = () => {
    setPaletteOpen(false);
    const opener = paletteOpener.current;
    if (opener instanceof HTMLElement && opener.isConnected) opener.focus();
  };

  const closeNav = (reason: "navigate" | "escape") => {
    setNavOpen(false);
    if (reason === "escape") menuButtonRef.current?.focus();
  };

  const skipToMain = (event: MouseEvent<HTMLAnchorElement>) => {
    event.preventDefault();
    mainRef.current?.focus();
  };

  return (
    <ShortcutProvider>
      <PaletteContext.Provider value={palette}>
        <div className={styles.app}>
          <a href={`#${MAIN_ID}`} className={styles.skipLink} onClick={skipToMain}>
            {t("shell.skipToContent")}
          </a>
          <TopBar
            navId={NAV_ID}
            navOpen={navOpen}
            onToggleNav={() => setNavOpen((open) => !open)}
            menuButtonRef={menuButtonRef}
          />
          <Sidebar ref={navRef} id={NAV_ID} open={navOpen} onClose={closeNav} />
          {navOpen && (
            <div className={styles.backdrop} aria-hidden="true" onClick={() => setNavOpen(false)} />
          )}
          <main ref={mainRef} id={MAIN_ID} className={styles.main} tabIndex={-1}>
            <Outlet />
          </main>
          {entityDrawer && <EntityDrawerHost />}
          <GlobalShortcuts />
          {paletteOpen && Palette !== undefined && <Palette onClose={closePalette} />}
        </div>
      </PaletteContext.Provider>
    </ShortcutProvider>
  );
}
