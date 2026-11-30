import { useT } from "../i18n";
import { Chip, type ChipTone } from "../ui";
import styles from "./Inventory.module.css";
import type { Criticality, Environment } from "./queries";

const ENVIRONMENT_TONES: Record<Environment, ChipTone> = {
  PROD: "danger",
  TEST: "warning",
  DEV: "neutral",
};

const CRITICALITY_TONES: Record<Criticality, ChipTone> = {
  tier0: "danger",
  tier1: "warning",
  tier2: "neutral",
  tier3: "neutral",
};

/**
 * Environment and criticality badges, drawn with the kit's Chip (RD-028). Colour is never
 * the only signal: each badge has its text, TEST a dashed border, and a full accessible
 * name ("Environment PROD", "Criticality Tier 1") on the wrapper.
 */
export function EnvironmentBadge({ environment }: { environment: Environment }) {
  const t = useT();
  const text = t(`inventory.environment.${environment}`);
  return (
    <span
      className={styles.badge}
      data-env={environment}
      role="img"
      aria-label={t("inventory.environment.label", { environment: text })}
    >
      <Chip tone={ENVIRONMENT_TONES[environment]} shape="box" dashed={environment === "TEST"}>
        {text}
      </Chip>
    </span>
  );
}

export function CriticalityBadge({ criticality }: { criticality: Criticality }) {
  const t = useT();
  const text = t(`inventory.criticality.${criticality}`);
  return (
    <span
      className={styles.badge}
      data-tier={criticality}
      role="img"
      aria-label={t("inventory.criticality.label", { tier: text })}
    >
      <Chip tone={CRITICALITY_TONES[criticality]} shape="box">
        {text}
      </Chip>
    </span>
  );
}
