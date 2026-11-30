import { Link } from "@tanstack/react-router";

import { HomeDashboard } from "../home";
import { useT } from "../i18n";
import styles from "./pages.module.css";
import { routePaths } from "./paths";

/**
 * The home page: straight to work (UX WP3). No brand banner and no "choose a queue" text;
 * the top bar carries the brand mark, the role home page (src/home/) the content and its
 * greeting. The title is "Home", the name the mockup's breadcrumb gives the page; Home is
 * the root of every trail, so it has no breadcrumb of its own (RD-003).
 */
export function HomePage() {
  const t = useT();
  return (
    <div className={styles.home}>
      <h1 className={styles.title}>{t("shell.home.title")}</h1>
      <HomeDashboard />
    </div>
  );
}

export function NotFoundPage() {
  const t = useT();
  return (
    <div className={styles.page}>
      <h1 className={styles.title}>{t("shell.notFound.title")}</h1>
      <p className={styles.body}>{t("shell.notFound.body")}</p>
      <p className={styles.body}>
        <Link to={routePaths.home}>{t("shell.notFound.back")}</Link>
      </p>
    </div>
  );
}

/** Route error boundary. Never shows the error itself; it may contain classified data. */
export function ErrorPage() {
  const t = useT();
  return (
    <div className={styles.page} role="alert">
      <h1 className={styles.title}>{t("shell.error.title")}</h1>
      <p className={styles.body}>{t("shell.error.body")}</p>
    </div>
  );
}
