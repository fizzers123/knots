import type { ConfigDomainId } from "@vibesoar/contracts-ts";
import { useId, useState } from "react";

import { Dialog, NoteField } from "../flows/Dialog";
import { useT } from "../i18n";
import { useRollback } from "./api";
import styles from "./Config.module.css";
import { ErrorNotice } from "./parts";

const NOTE_MAX = 2000;

/**
 * Rollback (ADR 0017 section 2, step 7): one click by any platform admin, only from the
 * degraded PROD version to the version it replaced, under the conditions the API checks
 * (today's guardrails, the pinned cases, `restorePrevious`). The two versions are named
 * again, so a stale view rolls nothing back; the reason is kept in the audit trail.
 */
export function RollbackDialog({
  domain,
  target,
  onClose,
}: {
  domain: ConfigDomainId;
  target: { from: number; to: number };
  onClose: () => void;
}) {
  const t = useT();
  const rollback = useRollback();
  const confirmId = useId();
  const [reason, setReason] = useState("");
  const [confirmed, setConfirmed] = useState(false);
  return (
    <Dialog
      title={t("config.rollback.title", target)}
      description={
        <>
          <p>{t("config.rollback.body", target)}</p>
          <p>{t("config.rollback.conditions", target)}</p>
        </>
      }
      submitLabel={t("config.rollback.action")}
      pending={rollback.isPending}
      canSubmit={confirmed && reason.trim() !== ""}
      danger
      onClose={onClose}
      onSubmit={() =>
        rollback.mutate(
          {
            domain,
            body: { fromVersion: target.from, toVersion: target.to, reason: reason.trim() },
          },
          { onSuccess: onClose },
        )
      }
    >
      <div className={styles.checkboxField}>
        <input
          id={confirmId}
          type="checkbox"
          checked={confirmed}
          required
          onChange={(event) => setConfirmed(event.target.checked)}
        />
        <label htmlFor={confirmId}>{t("config.rollback.confirm", target)}</label>
      </div>
      <NoteField
        label={t("config.rollback.reason")}
        hint={t("config.audited")}
        value={reason}
        required
        maxLength={NOTE_MAX}
        onChange={setReason}
      />
      {rollback.isError ? <ErrorNotice error={rollback.error} /> : null}
    </Dialog>
  );
}
