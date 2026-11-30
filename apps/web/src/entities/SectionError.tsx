import { useT } from "../i18n";
import styles from "./EntityPanel.module.css";

/** One failing source degrades one section, never the whole drawer (NFR-12). */
export function SectionError({ onRetry }: { onRetry: () => void }) {
  const t = useT();
  return (
    <p className={styles.error} role="alert">
      {t("entities.drawer.sectionError")}{" "}
      <button type="button" className={styles.textButton} onClick={onRetry}>
        {t("common.retry")}
      </button>
    </p>
  );
}
