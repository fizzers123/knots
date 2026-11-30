import { useQuery } from "@tanstack/react-query";
import { useState } from "react";

import { useT } from "../i18n";
import { CidPlaceholder } from "../ticket/format";
import { isMasked } from "../ticket/masked";
import {
  entitlementCatalogQueryOptions,
  myRequestQueryOptions,
  type Entitlement,
  type MyRequest,
} from "./api";
import { useFormatDateTime } from "./format";
import styles from "./Portal.module.css";

/**
 * A conflict of the segregation of duties (SoD) warning of access requests. Before
 * submitting the warning comes from the chosen entitlement's declared conflicts; after
 * submitting from the request's `sodConflicts`: the catalog check at submission, plus what
 * KNOTS Simple Identity Governance finds when it has assessed the request (SM-012: in the
 * worker, usually within seconds; the assessment only ever adds conflicts). A conflict
 * without `conflictsWith` means a conflict exists but its details are not the requester's
 * to know (they asked for someone else).
 */
type SodConflict = NonNullable<MyRequest["sodConflicts"]>[number];

/** Catalog names by entitlement ID; an ID the catalog does not list shows as the ID. */
function useEntitlementName(): (id: string) => string {
  const catalog = useQuery(entitlementCatalogQueryOptions);
  return (id) => catalog.data?.items.find((item) => item.id === id)?.name ?? id;
}

/** Before submitting: the conflicts the catalog declares for the chosen entitlement. */
export function SodPreview({
  entitlement,
  headingLevel,
}: {
  entitlement: Entitlement;
  headingLevel: 3 | 4;
}) {
  const t = useT();
  const name = useEntitlementName();
  const conflicts = entitlement.sodConflictsWith ?? [];
  if (conflicts.length === 0) return null;
  const Heading = headingLevel === 3 ? "h3" : "h4";
  return (
    <section className={styles.warning} aria-label={t("portal.sod.title")}>
      <Heading className={styles.warningTitle}>{t("portal.sod.title")}</Heading>
      <p>{t("portal.sod.preview", { name: entitlement.name })}</p>
      <ul className={styles.plainList}>
        {conflicts.map((id) => (
          <li key={id}>{name(id)}</li>
        ))}
      </ul>
      <p>{t("portal.sod.previewHint")}</p>
    </section>
  );
}

/** After submitting: the conflicts the server found. */
export function SodResult({
  conflicts,
  headingLevel,
}: {
  conflicts: readonly SodConflict[];
  headingLevel: 2 | 3;
}) {
  const t = useT();
  const name = useEntitlementName();
  const formatDateTime = useFormatDateTime();
  if (conflicts.length === 0) return null;
  const Heading = headingLevel === 2 ? "h2" : "h3";
  const undisclosed = conflicts.some((conflict) => conflict.conflictsWith == null);
  return (
    <section className={styles.warning} aria-label={t("portal.sod.title")}>
      <Heading className={styles.warningTitle}>{t("portal.sod.title")}</Heading>
      {undisclosed ? (
        <p>{t("portal.sod.undisclosed")}</p>
      ) : (
        <>
          <p>{t("portal.sod.found")}</p>
          <ul className={styles.plainList}>
            {conflicts.map((conflict) => (
              <li key={`${conflict.entitlementId}:${conflict.conflictsWith ?? ""}`}>
                {conflict.heldSince == null
                  ? t("portal.sod.conflictRequested", {
                      name: name(conflict.entitlementId),
                      other: name(conflict.conflictsWith ?? ""),
                    })
                  : t("portal.sod.conflictHeld", {
                      name: name(conflict.entitlementId),
                      other: name(conflict.conflictsWith ?? ""),
                      since: formatDateTime(conflict.heldSince, "date"),
                    })}
              </li>
            ))}
          </ul>
        </>
      )}
      <p>{t("portal.sod.approvers")}</p>
    </section>
  );
}

/** How long after submission the page asks again for the assessment, and how often. */
export const SOD_FOLLOW_UP_MS = 60_000;
export const SOD_POLL_MS = 3_000;

/** `refetchInterval` of an access request: every few seconds during the first minute,
 * so the conflicts the assessment adds appear without a reload. */
export function sodPollInterval(
  item: MyRequest | undefined,
  now: number = Date.now(),
): number | false {
  if (item?.type !== "access_request") return false;
  const submitted = Date.parse(item.createdAt);
  return Number.isFinite(submitted) && now - submitted < SOD_FOLLOW_UP_MS ? SOD_POLL_MS : false;
}

/** Conflicts the API withholds (AN-093): the warning stays, its details are the placeholder. */
function MaskedSod({ headingLevel }: { headingLevel: 2 | 3 }) {
  const t = useT();
  const Heading = headingLevel === 2 ? "h2" : "h3";
  return (
    <section className={styles.warning} aria-label={t("portal.sod.title")}>
      <Heading className={styles.warningTitle}>{t("portal.sod.title")}</Heading>
      <CidPlaceholder block />
      <p>{t("portal.sod.approvers")}</p>
    </section>
  );
}

/** The SoD part of an access request: the conflicts its assessment found, or who checks. */
export function SodAssessment({ item, headingLevel }: { item: MyRequest; headingLevel: 2 | 3 }) {
  const t = useT();
  if (item.type !== "access_request") return null;
  if (isMasked(item, "sodConflicts")) return <MaskedSod headingLevel={headingLevel} />;
  const conflicts = item.sodConflicts ?? [];
  if (conflicts.length > 0) return <SodResult conflicts={conflicts} headingLevel={headingLevel} />;
  return (
    <p className={styles.hint}>
      {t("portal.sod.checkedBy", { name: t("capability.simple.identity") })}
    </p>
  );
}

/** The confirmation after sending: the request as created, then as assessed. */
export function SodFollowUp({ created }: { created: MyRequest }) {
  const [receivedAt] = useState(() => Date.now());
  const request = useQuery({
    ...myRequestQueryOptions(created.ticketId),
    initialData: created,
    initialDataUpdatedAt: receivedAt,
    staleTime: SOD_POLL_MS,
    refetchInterval: (query) => sodPollInterval(query.state.data),
  });
  return <SodAssessment item={request.data} headingLevel={3} />;
}
