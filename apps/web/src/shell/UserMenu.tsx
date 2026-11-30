import { useQuery } from "@tanstack/react-query";
import { useId, useState } from "react";

import { meQueryOptions } from "../home/queries";
import { useT } from "../i18n";
import { browserNavigator, type Navigator } from "./auth";
import { useDisclosure } from "./disclosure";
import { useOpenShortcutHelp } from "./shortcuts";
import { signOut } from "./signOut";
import { ThemeSelect } from "./ThemeSelect";
import styles from "./TopBar.module.css";

/** "R. Keller" → "RK", "auditor1" → "AU": shown in the avatar, never read out. */
export function initials(name: string): string {
  const words = name
    .replace(/[^\p{L}\p{N}\s]/gu, " ")
    .split(/\s+/)
    .filter(Boolean);
  const letters =
    words.length >= 2
      ? `${words[0]?.[0] ?? ""}${words.at(-1)?.[0] ?? ""}`
      : (words[0] ?? "").slice(0, 2);
  return letters.toUpperCase();
}

/**
 * The user menu (RD-003): the person's initials open who is signed in, the theme, the
 * keyboard shortcuts and "Sign out". Sign-out (`signOut.ts`) ends the KNOTS session and
 * the identity provider's SSO session, then lands on the signed-out page (GP-003).
 */
export function UserMenu({ nav = browserNavigator() }: { nav?: Navigator }) {
  const t = useT();
  const id = useId();
  const me = useQuery(meQueryOptions);
  const { open, toggle, close, rootRef, buttonRef, onKeyDown } = useDisclosure();
  const openHelp = useOpenShortcutHelp();
  /** Focus the avatar first: the help returns focus there when it closes. */
  const openHelpFromTheAvatar = () => {
    close(true);
    openHelp();
  };
  const [busy, setBusy] = useState(false);
  const name = me.data?.user.displayName;
  const panelId = `${id}-panel`;
  return (
    <div ref={rootRef} className={styles.popover} onKeyDown={onKeyDown}>
      <button
        ref={buttonRef}
        type="button"
        className={styles.avatar}
        data-initials={name === undefined ? "" : initials(name)}
        aria-label={name === undefined ? t("shell.user.menu") : t("shell.user.menuOf", { name })}
        aria-expanded={open}
        aria-controls={panelId}
        onClick={toggle}
      />
      <div id={panelId} className={`${styles.panel} ${styles.panelEnd}`} hidden={!open}>
        {open && (
          <>
            {name === undefined ? null : (
              <p className={styles.signedIn}>{t("shell.user.signedInAs", { name })}</p>
            )}
            <ThemeSelect />
            <button
              type="button"
              className={styles.panelButton}
              aria-keyshortcuts="?"
              onClick={openHelpFromTheAvatar}
            >
              <span>{t("shell.shortcuts.open")}</span>
              <kbd className={styles.kbd} aria-hidden="true">
                {t("shell.shortcuts.buttonText")}
              </kbd>
            </button>
            <button
              type="button"
              className={styles.panelButton}
              disabled={busy}
              onClick={() => {
                setBusy(true);
                void signOut(nav);
              }}
            >
              {t("shell.user.signOut")}
            </button>
          </>
        )}
      </div>
    </div>
  );
}
