import { useId, useState } from "react";

import { useT } from "../i18n";
import {
  applyTheme,
  isThemePreference,
  readStoredTheme,
  storeTheme,
  THEME_PREFERENCES,
  type ThemePreference,
} from "./theme";
import styles from "./TopBar.module.css";

export function ThemeSelect() {
  const t = useT();
  const id = useId();
  const [preference, setPreference] = useState<ThemePreference>(readStoredTheme);

  return (
    <div className={styles.theme}>
      <label htmlFor={id} className={styles.themeLabel}>
        {t("shell.theme.label")}
      </label>
      <select
        id={id}
        className={styles.select}
        value={preference}
        onChange={(event) => {
          const next = event.target.value;
          if (!isThemePreference(next)) return;
          setPreference(next);
          applyTheme(next);
          storeTheme(next);
        }}
      >
        {THEME_PREFERENCES.map((value) => (
          <option key={value} value={value}>
            {t(`shell.theme.${value}`)}
          </option>
        ))}
      </select>
    </div>
  );
}
