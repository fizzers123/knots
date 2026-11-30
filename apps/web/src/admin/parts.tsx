import { useT } from "../i18n";
import styles from "./Admin.module.css";

/** The loading state of the admin views; `LoadFailed` and `NoAccess` are the other two. */
export function Pending() {
  const t = useT();
  return (
    <p role="status" className={styles.muted}>
      {t("common.loading")}
    </p>
  );
}

export function LoadFailed({ message, onRetry }: { message: string; onRetry: () => void }) {
  const t = useT();
  return (
    <div role="alert" className={styles.alert}>
      <p>{message}</p>
      <button type="button" className={styles.button} onClick={onRetry}>
        {t("common.retry")}
      </button>
    </div>
  );
}

/** Shown to roles the policy does not let use a view (the menu already hides it). */
export function NoAccess({ message }: { message: string }) {
  return (
    <p role="alert" className={styles.notice}>
      {message}
    </p>
  );
}
