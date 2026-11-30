import { useRouterState } from "@tanstack/react-router";
import { useState } from "react";

import { useT } from "../i18n";
import { LOGIN_PATH, browserNavigator, type Navigator } from "./auth";
import styles from "./SignedOutPage.module.css";
import { signedOutResult, signInReturnTo, signOut } from "./signOut";

/**
 * The signed-out page (GP-003). The API ends the KNOTS session and, on the back channel,
 * the identity provider's single sign-on session, then sends the browser here: no IdP
 * page in between, no token in the URL. `?result=` says what the page may promise:
 *   ended     both sessions are over, the next sign-in asks for the password;
 *   sso-open  KNOTS is over, the SSO session could not be ended and may still be open;
 *   failed    the sign-out request did not get through (the web app sets this), so the
 *             KNOTS session may still be active: try again.
 *   login-expired  a sign-in came back that the API refused (too old, or not this
 *             browser's, FT-094): nobody is signed in; one "Sign in again", never by itself.
 * Rendered without the layout: the top bar and menu would ask the API, and a 401 there
 * would send the browser straight back to the IdP's sign-in.
 */
export function SignedOutPage({ nav = browserNavigator() }: { nav?: Navigator }) {
  const t = useT();
  const search = useRouterState({ select: (state) => state.location.searchStr });
  const result = signedOutResult(search);
  const [busy, setBusy] = useState(false);
  const returnTo = result === "login-expired" ? signInReturnTo(search) : "/";
  const signInUrl = `${LOGIN_PATH}?returnTo=${encodeURIComponent(returnTo)}`;
  return (
    <main id="main-content" className={styles.main} tabIndex={-1}>
      <div className={styles.card}>
        <p className={styles.brand}>{t("app.name")}</p>
        {result === "failed" ? (
          <>
            <h1 className={styles.title}>{t("shell.signedOut.failed.title")}</h1>
            <p className={styles.warning} role="alert">
              {t("shell.signedOut.failed.body")}
            </p>
            <p className={styles.actions}>
              <button
                type="button"
                className={styles.primary}
                disabled={busy}
                onClick={() => {
                  setBusy(true);
                  void signOut(nav);
                }}
              >
                {t("shell.signedOut.failed.retry")}
              </button>
            </p>
          </>
        ) : result === "login-expired" ? (
          <>
            <h1 className={styles.title}>{t("shell.signedOut.loginExpired.title")}</h1>
            <p className={styles.body}>{t("shell.signedOut.loginExpired.body")}</p>
            <p className={styles.actions}>
              <a className={styles.primary} href={signInUrl}>
                {t("shell.signedOut.signIn")}
              </a>
            </p>
          </>
        ) : (
          <>
            <h1 className={styles.title}>{t("shell.signedOut.title")}</h1>
            {result === "ended" && <p className={styles.body}>{t("shell.signedOut.ended")}</p>}
            {result === "sso-open" && (
              <p className={styles.warning} role="status">
                {t("shell.signedOut.ssoOpen")}
              </p>
            )}
            <p className={styles.actions}>
              <a className={styles.primary} href={signInUrl}>
                {t("shell.signedOut.signIn")}
              </a>
            </p>
          </>
        )}
      </div>
    </main>
  );
}
