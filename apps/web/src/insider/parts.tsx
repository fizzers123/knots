import { Link } from "@tanstack/react-router";
import { createContext, useCallback, useContext, useMemo, useState, type ReactNode } from "react";

import { EntityLink } from "../entities";
import { useT } from "../i18n";
import { mono } from "../styles/classes";
import { Chip, type ChipTone } from "../ui";
import { isConfigOutage, type InsiderCase } from "./api";
import { furtherReasons, refusalFloor, refusalMessage, type RevealStage } from "./model";
import { insiderRoutePaths } from "./paths";
import styles from "./Insider.module.css";

export function Refusal({ error }: { error: unknown }) {
  const t = useT();
  const floor = refusalFloor(error);
  const more = furtherReasons(error);
  return (
    <div role="alert" className={styles.alert}>
      <p>{refusalMessage(error, t)}</p>
      {floor !== undefined ? (
        <p className={styles.floor}>{t("insider.error.floor", { floor })}</p>
      ) : null}
      {more.length > 0 ? (
        <ul aria-label={t("insider.error.alsoRefused")}>
          {more.map((reason) => (
            <li key={reason}>{t(`insider.error.${reason}`)}</li>
          ))}
        </ul>
      ) : null}
    </div>
  );
}

/**
 * A text the API masked for this reader (its object's `masked` flag): the catalog's message,
 * never the API's marker (NFR-07, NFR-14).
 */
export function MaskedText({ block = false }: { block?: boolean }) {
  const t = useT();
  const Tag = block ? "p" : "span";
  return (
    <Tag className={block ? styles.maskedBlock : styles.masked} data-cid-masked="true">
      <span className={styles.maskedLabel}>{t("insider.masked.label")}</span>{" "}
      <span>{t("insider.masked.reason")}</span>
    </Tag>
  );
}

/**
 * Free text from the API as plain text, never as HTML (NFR-11); `masked` (the flag next to
 * it, AN-063) shows the catalog's message instead, whatever the text says. The text itself
 * is never compared with a marker.
 */
export function PlainText({
  value,
  masked = false,
  block = false,
}: {
  value: string;
  masked?: boolean | undefined;
  block?: boolean;
}) {
  if (masked) return <MaskedText block={block} />;
  return block ? <p className={styles.plain}>{value}</p> : <>{value}</>;
}

/** A link to an insider case page (never the ticket page: it answers 404 for a case). */
export function CaseRef({ ticketId }: { ticketId: string }) {
  return (
    <Link to={insiderRoutePaths.case} params={{ ticketId }} className={mono}>
      {ticketId}
    </Link>
  );
}

const DEVICE_REF_RE = /^psn-[0-9a-f]{16}\/device-([1-9][0-9]{0,2})$/;

/**
 * An entity reference of the case: the subject (`psn-<16 hex>`) as its label, the subject's
 * devices as "Subject A's device n", every other entity as a link to its page.
 */
export function EntityRef({ refId, insiderCase }: { refId: string; insiderCase: InsiderCase }) {
  const t = useT();
  const { pseudonym } = insiderCase;
  if (refId === pseudonym.id) return <span data-pseudonym={pseudonym.id}>{pseudonym.label}</span>;
  const device = DEVICE_REF_RE.exec(refId);
  if (device !== null && refId.startsWith(pseudonym.id)) {
    return (
      <span data-pseudonym={pseudonym.id}>
        {t("insider.device", { label: pseudonym.label, number: device[1] ?? "" })}
      </span>
    );
  }
  if (refId.startsWith("psn-")) return <span className={mono}>{refId}</span>;
  return <EntityLink entityId={refId}>{refId}</EntityLink>;
}

export function stageTone(stage: RevealStage | string): ChipTone {
  if (stage === "approved") return "success";
  if (stage === "rejected") return "danger";
  if (stage === "expired") return "neutral";
  if (stage === "hr_approved") return "info";
  return "warning";
}

export function StageChip({ stage }: { stage: string }) {
  const t = useT();
  return <Chip tone={stageTone(stage)}>{t(`insider.stage.${stage}`)}</Chip>;
}

interface OutageState {
  outage: boolean;
  /** Called with a failed action's error: a configuration outage turns the notice on. */
  report: (error: unknown) => void;
}

const OutageContext = createContext<OutageState>({ outage: false, report: () => undefined });

/**
 * Without a loaded `insider` version no case can be opened, revealed, extended or released
 * (503 `insider_config_unavailable`). The reads go on: the page keeps showing the case and
 * says once, above the actions, that they are not available right now (IR8).
 */
export function OutageProvider({ children }: { children: ReactNode }) {
  const [outage, setOutage] = useState(false);
  const report = useCallback((error: unknown) => {
    if (isConfigOutage(error)) setOutage(true);
  }, []);
  const value = useMemo(() => ({ outage, report }), [outage, report]);
  return <OutageContext.Provider value={value}>{children}</OutageContext.Provider>;
}

export function useOutage(): OutageState {
  return useContext(OutageContext);
}

export function OutageNotice() {
  const t = useT();
  const { outage } = useOutage();
  if (!outage) return null;
  return (
    <p role="status" className={styles.notice} data-testid="insider-outage">
      {t("insider.outage")}
    </p>
  );
}
