import { useQuery } from "@tanstack/react-query";
import { useRouter } from "@tanstack/react-router";
import { useState } from "react";

import type { EntityView, EntityViewProps } from "../entities";
import { useT } from "../i18n";
import { Button } from "../ui";
import { DecisionCard, MaskedDecisionCard } from "./DecisionCard";
import { readDecision } from "./decision";
import styles from "./Firewall.module.css";
import { ProposeChangeForm } from "./ProposeChangeForm";
import { firewallRuleQueryOptions } from "./queries";

function FirewallDecisionView({ attributes, maskedFields = [], headingLevel }: EntityViewProps) {
  if (maskedFields.includes("attributes.assessment")) {
    return <MaskedDecisionCard topic="change" headingLevel={headingLevel} />;
  }
  const change = readDecision(attributes.assessment);
  if (change !== undefined) {
    return <DecisionCard decision={change} topic="change" headingLevel={headingLevel} />;
  }
  const selection = readDecision(attributes.recertificationSelection);
  if (selection === undefined) return null;
  return <DecisionCard decision={selection} topic="recertification" headingLevel={headingLevel} />;
}

const TICKET_PATH = /^\/tickets\/([A-Z]{2,4}-[A-Z]{3}-[0-9]{1,9})(?:\/|$)/;

/** The ticket page the drawer is open on, if any (outside a router: none). */
export function useTicketOfPage(): string {
  const router = useRouter({ warn: false }) as { state: { location: { pathname: string } } } | null;
  const path = router?.state.location.pathname ?? "";
  return TICKET_PATH.exec(path)?.[1] ?? "";
}

/** A rule entity, not a change or recertification record (`<rule id>~<ticket id>`). */
export function isRuleEntity(entityId: string): boolean {
  return entityId.startsWith("firewall_rule:") && !entityId.includes("~");
}

function ProposeView({ entityId, headingLevel }: EntityViewProps) {
  const t = useT();
  const [open, setOpen] = useState(false);
  const ticketId = useTicketOfPage();
  const rule = useQuery({ ...firewallRuleQueryOptions(entityId), enabled: isRuleEntity(entityId) });
  if (!isRuleEntity(entityId) || rule.data === undefined) return null;
  if (!open) {
    return (
      <div className={styles.actions}>
        <Button onClick={() => setOpen(true)}>{t("firewall.propose.drawerButton")}</Button>
      </div>
    );
  }
  return (
    <ProposeChangeForm
      rule={rule.data}
      sourceTicketId={ticketId}
      headingLevel={headingLevel}
      onCancel={() => setOpen(false)}
    />
  );
}

/**
 * The firewall views of the entity drawer (convention "entity views per kind",
 * apps/web/README.md), discovered by src/entities/views.tsx:
 * - the KNOTS Simple decision (SM-011): a rule's recertification selection, a change
 *   record's risk assessment (the CID placeholder where `maskedFields` names it, AN-109);
 * - "Propose a change" on a rule (FT-010): narrow, modify or remove it from the ticket the
 *   drawer was opened on (or a ticket the analyst names).
 */
export const entityViews: EntityView[] = [
  { kinds: ["firewall_rule"], id: "firewall.decision", component: FirewallDecisionView },
  { kinds: ["firewall_rule"], id: "firewall.propose", component: ProposeView, order: 10 },
];
