import { useT } from "../i18n";
import { isTestItem } from "./model";
import styles from "./Tags.module.css";

/**
 * The striped "Test item: not a real incident" banner of a work item tagged `testing`
 * (LIVE L9, L12): canaries, scenario runs and operator rehearsals. It says what the tag
 * means for the item, so nobody works or reports it as a real case.
 */
export function TestItemBanner({ tagIds }: { tagIds: readonly string[] | undefined }) {
  const t = useT();
  if (!isTestItem(tagIds)) return null;
  return (
    <section className={styles.banner} aria-label={t("tags.banner.label")} data-test-item="">
      <p className={styles.bannerTitle}>{t("tags.banner.title")}</p>
      <p className={styles.bannerText}>{t("tags.banner.body")}</p>
    </section>
  );
}
