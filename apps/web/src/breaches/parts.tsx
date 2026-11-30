import { useT, type Translate } from "../i18n";
import { ApiError } from "../shell/api";
import { mono } from "../styles/classes";
import { CidPlaceholder } from "../ticket/format";
import { Chip, type ChipTone } from "../ui";
import { BreachApiError } from "./api";
import { kindOf } from "./model";
import styles from "./Breaches.module.css";

/** The refusal codes the catalog explains (`breaches.error.<code>`). */
export const KNOWN_REFUSALS = [
  "assessment_incomplete",
  "assessment_locked",
  "assignee_required",
  "breach_closed",
  "breach_steps_mismatch",
  "cid_pattern_remains",
  "classification_above_clearance",
  "correction_lapsed",
  "correction_pending",
  "deadline_open",
  "delay_reason_given",
  "delay_reason_missing",
  "delay_reason_not_needed",
  "delay_reason_required",
  "discovered_after_creation",
  "discovered_before_parent",
  "discovered_only_earlier",
  "discovery_correction_pending",
  "documentation_incomplete",
  "dpo_team_unknown",
  "draft_lapsed",
  "draft_not_approved",
  "due_moved",
  "hash_mismatch",
  "in_the_future",
  "no_assessment",
  "no_obligation_applies",
  "no_rule",
  "not_a_privacy_regime",
  "not_assessing",
  "notice_already_sent",
  "notice_lapsed",
  "notice_missing",
  "notice_not_approved",
  "notice_open",
  "notice_section_missing",
  "obligation_applies",
  "obligation_undecided",
  "out_of_scope",
  "previous_submission_missing",
  "revision_already_decided",
  "self_approval",
  "sent_before_approval",
  "sign_off_lapsed",
  "sign_off_missing",
  "sign_off_required",
  "stale_revision",
  "too_short",
  "unknown_controller",
  "unknown_rule",
  "unknown_template",
  "unknown_vocabulary_entry",
] as const;

const KNOWN = new Set<string>(KNOWN_REFUSALS);

/** Refusals after which the page reloads what it shows (the subject moved on). */
export const RELOAD_REFUSALS = new Set([
  "stale_revision",
  "hash_mismatch",
  "sign_off_lapsed",
  "draft_lapsed",
  "notice_lapsed",
  "revision_already_decided",
  "notice_already_sent",
  "correction_lapsed",
  "correction_pending",
  "due_moved",
  "delay_reason_given",
]);

/** The refusal of a breach call by its code, never by its text. */
export function refusalMessage(error: unknown, t: Translate): string {
  if (!(error instanceof ApiError)) return t("breaches.error.other");
  const reason = error.reason ?? error.code;
  if (reason !== undefined && KNOWN.has(reason)) return t(`breaches.error.${reason}`);
  if (error.code === "privacy_config_unavailable" || reason === "privacy_config_unavailable") {
    return t("breaches.error.unavailable");
  }
  if (error.code === "step_up_required") return t("breaches.error.stepUp");
  if (error.status === 503) return t("breaches.error.unavailable");
  if (error.status === 403) return t("breaches.error.forbidden");
  if (error.status === 404) return t("breaches.error.notFound");
  if (error.status === 409) return t("breaches.error.conflict");
  if (error.status === 422) return t("breaches.error.invalid");
  if (error.status === 429) return t("breaches.error.rateLimited");
  if (error.kind === "invalid_response") return t("breaches.error.invalidResponse");
  return t("breaches.error.other");
}

const PART_KEYS = new Set([
  "breach_types",
  "data_categories",
  "subject_categories",
  "subjects_approx",
  "records_approx",
  "consequences",
  "risk_rating",
  "rationale",
  "measures",
]);
const FIELD_KEYS = new Set(["likelihood", "severity", "subjectInformationNeeded"]);
const SECTION_KEYS = new Set(["breach_type", "consequences", "measures", "contact"]);

/** What a refusal names: the missing parts, fields and sections, the open clocks. */
export function refusalDetails(error: unknown, t: Translate): string[] {
  if (!(error instanceof BreachApiError)) return [];
  return [
    ...error.missingParts.filter((p) => PART_KEYS.has(p)).map((p) => t(`breaches.part.${p}`)),
    ...error.missingFields.filter((f) => FIELD_KEYS.has(f)).map((f) => t(`breaches.field.${f}`)),
    ...error.missingSections
      .filter((s) => SECTION_KEYS.has(s))
      .map((s) => t(`breaches.section.${s}`)),
    ...error.deadlines.map((d) => t("breaches.error.openDeadline", { deadline: d })),
    ...error.regimeIds.map((r) => t("breaches.error.regime", { regimeId: r })),
  ];
}

export function Refusal({ error }: { error: unknown }) {
  const t = useT();
  const details = refusalDetails(error, t);
  return (
    <div role="alert" className={styles.alert}>
      <p>{refusalMessage(error, t)}</p>
      {details.length > 0 ? (
        <ul aria-label={t("breaches.error.whatIsMissing")}>
          {details.map((d) => (
            <li key={d}>{d}</li>
          ))}
        </ul>
      ) : null}
    </div>
  );
}

/** "Legal deadline" (statutory) or "Bank target" (target): never the same words or tone. */
export function KindLabel({ deadline }: { deadline: { kind?: string | null | undefined } }) {
  const t = useT();
  const kind = kindOf(deadline);
  return (
    <span data-deadline-kind={kind}>
      <Chip tone={kind === "statutory" ? "danger" : "info"} shape="box">
        {t(kind === "statutory" ? "breaches.kind.statutory" : "breaches.kind.target")}
      </Chip>
    </span>
  );
}

export function approvalTone(status: string): ChipTone {
  if (status === "approved") return "success";
  if (status === "rejected") return "danger";
  if (status === "lapsed") return "neutral";
  return "warning";
}

export function StatusChip({ status }: { status: string }) {
  const t = useT();
  return <Chip tone={approvalTone(status)}>{t(`breaches.approval.${status}`)}</Chip>;
}

/** A SHA-256 shortened for the eye; the whole value in the title and for screen readers. */
export function Hash({ sha256 }: { sha256: string }) {
  const t = useT();
  return (
    <span className={mono} title={sha256} aria-label={t("breaches.hash", { sha256 })}>
      {sha256.slice(0, 12)}…
    </span>
  );
}

/**
 * Free text from the API as plain text, or the CID placeholder where the API masked it
 * for the reader (`masked`, from the object's `maskedFields`, AN-079): never the value.
 * API text on the breach pages is rendered as text, never as HTML (NFR-11).
 */
export function PlainText({
  value,
  masked,
  block = false,
}: {
  value: string;
  masked: boolean;
  block?: boolean;
}) {
  if (masked) return <CidPlaceholder block={block} />;
  return block ? <p className={styles.plain}>{value}</p> : <>{value}</>;
}
