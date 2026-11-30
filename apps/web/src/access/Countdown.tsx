import { useEffect } from "react";

import { useT } from "../i18n";
import styles from "./Access.module.css";
import { useNow } from "./hooks";
import { formatRemaining } from "./sessions";
import { useFormatTime } from "./time";

const WARN_MS = 5 * 60_000;

export interface CountdownProps {
  expiresAt: string;
  /** Called once when the time is up, for example to refetch the sessions. */
  onExpire?: () => void;
}

export function Countdown({ expiresAt, onExpire }: CountdownProps) {
  const t = useT();
  const formatTime = useFormatTime();
  const now = useNow();
  const remaining = Date.parse(expiresAt) - now;
  const expired = remaining <= 0;
  useEffect(() => {
    if (expired) onExpire?.();
  }, [expired, onExpire]);
  return (
    <p className={styles.countdown} data-warn={!expired && remaining <= WARN_MS}>
      <span role="timer" aria-label={t("access.countdown.label")} className={styles.timer}>
        {expired ? t("access.countdown.expired") : formatRemaining(remaining)}
      </span>{" "}
      <span className={styles.muted}>
        {t("access.countdown.until", { time: formatTime(expiresAt) })}
      </span>
    </p>
  );
}
