import { useId, useRef, useState } from "react";

import { useT } from "../i18n";
import { Button } from "../ui";
import type { Signal } from "./api";
import { SuppressDialog, type SuppressHome } from "./SuppressDialog";
import { blockedReason } from "./scope";
import styles from "./Suppressions.module.css";

export interface SuppressSimilarProps {
  signal: Signal;
  from?: SuppressHome | undefined;
}

/**
 * The "Suppress similar" button of a signal (FT-030). Disabled, with the reason in words,
 * for what the floors in code never suppress (a high or critical signal, a reported mail, a
 * staff report, a DLP hit, a cid signal); otherwise it opens the dialog.
 */
export function SuppressSimilar({ signal, from }: SuppressSimilarProps) {
  const t = useT();
  const hintId = useId();
  const trigger = useRef<HTMLButtonElement>(null);
  const [open, setOpen] = useState(false);
  const blocked = blockedReason(signal);
  return (
    <span className={styles.row}>
      <Button
        ref={trigger}
        size="small"
        disabled={blocked !== undefined}
        aria-label={t("suppressions.similar.buttonLabel", { title: signal.title })}
        aria-describedby={blocked === undefined ? undefined : hintId}
        data-blocked={blocked}
        onClick={() => setOpen(true)}
      >
        {t("suppressions.similar.button")}
      </Button>
      {blocked === undefined ? null : (
        <span id={hintId} className={styles.muted} data-testid="suppress-blocked">
          {t("suppressions.similar.blocked", { reason: t(`suppressions.refusal.${blocked}`) })}
        </span>
      )}
      {open ? (
        <SuppressDialog
          signal={signal}
          from={from}
          onClose={() => {
            setOpen(false);
            trigger.current?.focus();
          }}
        />
      ) : null}
    </span>
  );
}
