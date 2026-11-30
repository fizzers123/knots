import type { ReactNode } from "react";

import { useT } from "../i18n";
import { mono as monoClass, visuallyHidden } from "../styles/classes";
import styles from "./badges.module.css";
import { formatSlaSpan, slaClockState, type SlaClockInput, type SlaClockState } from "./sla";

export const CHIP_TONES = ["neutral", "accent", "success", "warning", "danger", "info"] as const;
export type ChipTone = (typeof CHIP_TONES)[number];

export interface ChipProps {
  children: ReactNode;
  tone?: ChipTone;
  /** A pill (default) or a square box, for dataset names and versions ("PROD v3"). */
  shape?: "pill" | "box";
  /** A dashed border: something not live yet ("1 newer in TEST"). */
  dashed?: boolean;
  /** The mono face, for ids, versions and dataset names. */
  mono?: boolean;
  title?: string;
}

/** Badges (ADR 0020 U1): status never depends on colour alone. A chip is a general pill or box. */
export function Chip({
  children,
  tone = "neutral",
  shape = "pill",
  dashed = false,
  mono = false,
  title,
}: ChipProps) {
  const className = [styles.chip, mono ? monoClass : undefined].filter(Boolean).join(" ");
  return (
    <span
      className={className}
      data-tone={tone}
      data-shape={shape}
      data-dashed={dashed || undefined}
      title={title}
    >
      {children}
    </span>
  );
}

export const SEVERITIES = ["critical", "high", "medium", "low"] as const;
export type SeverityLevel = (typeof SEVERITIES)[number];

/** A severity, priority or risk class: a dot plus the word. */
export function Severity({ level, label }: { level: SeverityLevel; label?: string }) {
  const t = useT();
  return (
    <span className={`${styles.chip} ${styles.severity}`} data-severity={level}>
      <span className={styles.dot} aria-hidden="true" />
      {label ?? t(`ui.severity.${level}`)}
    </span>
  );
}

export const CLASSIFICATIONS = ["internal", "confidential", "cid"] as const;
export type ClassificationLevel = (typeof CLASSIFICATIONS)[number];

/** A ticket's or a field's classification as a named pill. */
export function Classification({ value, label }: { value: ClassificationLevel; label?: string }) {
  const t = useT();
  return (
    <span className={`${styles.chip} ${styles.classification}`} data-classification={value}>
      {label ?? t(`ui.classification.${value}`)}
    </span>
  );
}

export const LAYERS = ["bronze", "silver", "gold"] as const;
export type LayerName = (typeof LAYERS)[number];

/** A pipeline layer: a square plus its name. `bare` drops the pill (sidebar sub-headings). */
export function Layer({
  layer,
  label,
  bare = false,
}: {
  layer: LayerName;
  label?: string;
  bare?: boolean;
}) {
  const t = useT();
  return (
    <span className={bare ? styles.layerBare : `${styles.chip} ${styles.layer}`} data-layer={layer}>
      <span className={styles.square} aria-hidden="true" />
      {label ?? t(`ui.layer.${layer}`)}
    </span>
  );
}

export interface SlaClockProps extends SlaClockInput {
  /** Override the computed state (a page that already summarised its clocks). */
  state?: SlaClockState;
}

/**
 * The SLA clock in the mono face: "0 h 42", "−1 h 10", "met", with the at-risk and
 * breached states said in words.
 */
export function SlaClock({ state, ...input }: SlaClockProps) {
  const t = useT();
  const current = state ?? slaClockState(input);
  const due = input.dueAt == null ? undefined : Date.parse(input.dueAt);
  let shown: string;
  let said: string;
  switch (current) {
    case "none":
      shown = t("ui.sla.none");
      said = t("ui.sla.said.none");
      break;
    case "met":
      shown = t("ui.sla.met");
      said = t("ui.sla.said.met");
      break;
    case "breached": {
      const end = input.metAt == null ? input.now : Date.parse(input.metAt);
      const time = formatSlaSpan(due === undefined ? 0 : Math.max(end - due, 0), t);
      shown = t("ui.sla.overdue", { time });
      said = t("ui.sla.said.breached", { time });
      break;
    }
    case "at_risk":
    case "running": {
      const time = formatSlaSpan(due === undefined ? 0 : Math.max(due - input.now, 0), t);
      shown = time;
      said = t(current === "at_risk" ? "ui.sla.said.atRisk" : "ui.sla.said.running", { time });
      break;
    }
  }
  const text = (
    <span aria-hidden="true">
      {current === "at_risk" ? <span className={styles.riskMark}>▲ </span> : null}
      {shown}
    </span>
  );
  return (
    <span className={`${monoClass} ${styles.sla}`} data-sla={current}>
      {input.dueAt == null ? text : <time dateTime={input.dueAt}>{text}</time>}
      <span className={visuallyHidden}>{said}</span>
    </span>
  );
}

/** ▲ plus words, in the high colour: "Degraded", "Late", "1 rule without request". */
export function Warning({ children }: { children: ReactNode }) {
  const t = useT();
  return (
    <span className={styles.warning}>
      <span className={styles.warningMark} aria-hidden="true">
        ▲
      </span>
      <span className={visuallyHidden}>{t("ui.warning.prefix")} </span>
      <span>{children}</span>
    </span>
  );
}
