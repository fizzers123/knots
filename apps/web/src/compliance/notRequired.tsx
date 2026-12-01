import { useT } from "../i18n";
import { useDisplayName } from "../shell/people";
import { mono } from "../styles/classes";
import { CidPlaceholder } from "../ticket/format";
import styles from "./Compliance.module.css";
import { DateTime } from "./parts";

export interface Dispensation {
  subjectInformation: "yes" | "no" | "dispensed";
  ground?: string | null | undefined;
  revision: number;
  decidedBy: string;
  /** `null` where the answer's `maskedFields` names it: the breach masks its dates for the
   * reader, who did not sign it off (AN-107, AN-110). Decide from `maskedFields` only. */
  decidedAt: string | null;
}

/** The reason in plain words: "No notice needed" or the ground's label. */
export function useDispensationReason(): (dispensation: Dispensation) => string {
  const t = useT();
  return (dispensation) =>
    dispensation.subjectInformation === "dispensed" && dispensation.ground != null
      ? t("compliance.notRequired.dispensed", {
          ground: t(`compliance.notRequired.ground.${dispensation.ground}`),
        })
      : t("compliance.notRequired.no");
}

/**
 * A data-subject clock that needs no notice (AN-059): the breach's signed-off assessment
 * decided that the persons concerned are not informed (`subjectInformation` `no`, or
 * `dispensed` on a ground of FADP Art. 24(5) or GDPR Art. 34(3)). Shown in place of the
 * countdown, never as overdue and never hidden: "Not required", the decision or its ground,
 * the DPO who signed the revision off and when. A clock met by a notice sent after its due
 * time is shown met, and late (`MetLate`). `timeMasked`: the answer's `maskedFields` names the
 * sign-off time (the breach masks its dates for the reader, AN-110); the CID placeholder
 * stands in its place.
 */
export function NotRequired({
  dispensation,
  timeMasked,
}: {
  dispensation: Dispensation;
  timeMasked: boolean;
}) {
  const t = useT();
  const name = useDisplayName();
  const reason = useDispensationReason();
  return (
    <span className={styles.notRequired} data-testid="not-required">
      <span className={`${mono} ${styles.clock}`} data-clock="not_required">
        {t("compliance.notRequired.label")}
      </span>{" "}
      <span>{reason(dispensation)}</span>{" "}
      <span className={styles.muted}>
        {t("compliance.notRequired.decided", {
          person: name(dispensation.decidedBy),
          revision: dispensation.revision,
        })}{" "}
        {timeMasked || dispensation.decidedAt === null ? (
          <CidPlaceholder />
        ) : (
          <DateTime iso={dispensation.decidedAt} />
        )}
      </span>
    </span>
  );
}

/** Met after its due time: a notice sent late (AN-059), or a late submission. */
export function isMetLate(deadline: {
  dueAt?: string | null | undefined;
  metAt?: string | null | undefined;
}): boolean {
  if (deadline.dueAt == null || deadline.metAt == null) return false;
  return Date.parse(deadline.metAt) > Date.parse(deadline.dueAt);
}

export function MetLate() {
  const t = useT();
  return (
    <span className={`${mono} ${styles.clock}`} data-clock="met_late">
      {t("compliance.deadline.late")}
    </span>
  );
}
