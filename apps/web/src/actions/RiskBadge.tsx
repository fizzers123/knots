import { useT } from "../i18n";
import { Chip, Severity, type ChipTone } from "../ui";
import type { ActionRunStatus, RiskClass } from "./queries";

/**
 * The actions feature's badges, drawn with the UI kit (ADR 0020 U1): a risk class is a
 * severity dot plus its words, four-eyes and run states are named chips. Status never
 * depends on colour alone.
 */
export function RiskBadge({ riskClass }: { riskClass: RiskClass }) {
  const t = useT();
  return <Severity level={riskClass} label={t(`actions.risk.${riskClass}`)} />;
}

export function FourEyesBadge() {
  const t = useT();
  return <Chip tone="info">{t("actions.fourEyes")}</Chip>;
}

const STATUS_TONES: Partial<Record<ActionRunStatus, ChipTone>> = {
  waiting_for_approval: "warning",
  failed: "danger",
  rejected: "danger",
  succeeded: "success",
};

export function StatusBadge({ status }: { status: ActionRunStatus }) {
  const t = useT();
  return <Chip tone={STATUS_TONES[status] ?? "neutral"}>{t(`actions.status.${status}`)}</Chip>;
}
