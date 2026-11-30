import { useEffect, useId, useRef } from "react";

import { useT } from "../i18n";
import { Button, buttonClassName } from "../ui";
import { stepUpHref } from "./api";
import styles from "./Access.module.css";

export interface StepUpPromptProps {
  stepUpUrl: string;
  /** `connect`: no role was activated. `extend`: the session was not changed. */
  purpose: "connect" | "extend";
  onCancel: () => void;
}

/**
 * Shown when the API answers `401 step_up_required`. Nothing proceeds from here: the
 * link starts the IdP re-authentication and brings the user back to this page.
 */
export function StepUpPrompt({ stepUpUrl, purpose, onCancel }: StepUpPromptProps) {
  const t = useT();
  const titleId = useId();
  const bodyId = useId();
  const link = useRef<HTMLAnchorElement>(null);
  useEffect(() => {
    link.current?.focus();
  }, []);
  const returnTo = `${window.location.pathname}${window.location.search}`;
  return (
    <div className={styles.stepUp} role="group" aria-labelledby={titleId} aria-describedby={bodyId}>
      <p id={titleId} className={styles.stepUpTitle}>
        {t("access.stepUp.title")}
      </p>
      <p id={bodyId} className={styles.muted}>
        {t(purpose === "connect" ? "access.stepUp.body" : "access.stepUp.extendBody")}
      </p>
      <div className={styles.actions}>
        <a
          ref={link}
          className={buttonClassName("primary")}
          href={stepUpHref(stepUpUrl, returnTo)}
          aria-describedby={bodyId}
        >
          {t("access.stepUp.action")}
        </a>
        <Button onClick={onCancel}>{t("access.connect.cancel")}</Button>
      </div>
    </div>
  );
}
