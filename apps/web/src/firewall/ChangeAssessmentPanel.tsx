import { useQuery } from "@tanstack/react-query";

import { useT } from "../i18n";
import { ApiError } from "../shell/api";
import { isMasked } from "../ticket/masked";
import { Button } from "../ui";
import { DecisionCard, MaskedDecisionCard } from "./DecisionCard";
import { changeRecordId, readDecision } from "./decision";
import styles from "./Firewall.module.css";
import { PENDING_POLL_MS, firewallChangeQueryOptions, recordQueryOptions } from "./queries";

/**
 * The risk assessment of a firewall change on its FW-CHG work item (SM-011): "Assessment
 * pending" until KNOTS Simple Firewall Rule Management has decided it (polling every few
 * seconds), then the verdict, the risk, the findings and the flow version. A FW-CHG
 * without a change record (created as a plain work item) shows nothing. Its own queries
 * and error, so a failure degrades this panel only (NFR-12). An assessment the API
 * withheld for the reader (the record's `maskedFields`, AN-109) shows the CID placeholder.
 */
export function ChangeAssessmentPanel({ ticketId }: { ticketId: string }) {
  const t = useT();
  const change = useQuery(firewallChangeQueryOptions(ticketId));
  const recordId = change.data ? changeRecordId(change.data.ruleId, ticketId) : "";
  const record = useQuery({
    ...recordQueryOptions(recordId),
    enabled: recordId !== "",
    refetchInterval: (query) =>
      readDecision(query.state.data?.attributes?.assessment)?.status === "pending"
        ? PENDING_POLL_MS
        : false,
  });
  if (change.error instanceof ApiError && [403, 404].includes(change.error.status)) return null;
  if (change.isPending || (recordId !== "" && record.isPending)) {
    return (
      <p className={styles.muted} role="status">
        {t("firewall.decision.loading")}
      </p>
    );
  }
  if (change.isError || record.isError) {
    return (
      <p className={styles.error} role="alert">
        {t("firewall.decision.error")}{" "}
        <Button
          size="small"
          onClick={() => void (change.isError ? change.refetch() : record.refetch())}
        >
          {t("common.retry")}
        </Button>
      </p>
    );
  }
  if (isMasked(record.data, "attributes.assessment")) {
    return <MaskedDecisionCard topic="change" headingLevel={2} />;
  }
  const decision = readDecision(record.data?.attributes?.assessment);
  const proposedBeforeKnotsSimpleAssessedChanges = decision === undefined;
  if (proposedBeforeKnotsSimpleAssessedChanges) return null;
  return <DecisionCard decision={decision} topic="change" headingLevel={2} />;
}
