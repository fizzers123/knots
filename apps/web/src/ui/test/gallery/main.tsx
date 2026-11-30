import "../../../styles/base.css";

import { StrictMode } from "react";
import { createRoot } from "react-dom/client";

import { I18nProvider } from "../../../i18n";
import { applyTheme, isThemePreference } from "../../../shell/theme";
import { Gallery } from "../Gallery";
import styles from "./frame.module.css";

/**
 * Vite dev entry of the UI kit gallery: /src/ui/test/gallery/index.html?theme=dark
 */
const theme = new URLSearchParams(window.location.search).get("theme");
applyTheme(isThemePreference(theme) ? theme : "system");

const root = document.getElementById("root");
if (root !== null) {
  createRoot(root).render(
    <StrictMode>
      <I18nProvider>
        <main className={styles.main}>
          <Gallery />
        </main>
      </I18nProvider>
    </StrictMode>,
  );
}
