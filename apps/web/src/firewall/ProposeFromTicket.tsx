import { useQuery } from "@tanstack/react-query";
import { useId, useState } from "react";

import { useT } from "../i18n";
import { ApiError } from "../shell/api";
import { bevelRaised } from "../styles/classes";
import { Button } from "../ui";
import styles from "./Firewall.module.css";
import { ProposeChangeForm } from "./ProposeChangeForm";
import { firewallRulesQueryOptions } from "./queries";
import { RequestRuleForm } from "./RequestRuleForm";

export const PROPOSING_TYPES: ReadonlySet<string> = new Set([
  "incident",
  "threat_hunt",
  "problem",
  "vulnerability",
]);

type Mode = "closed" | "change" | "new";

/**
 * "Propose a firewall change" on a security work item (FT-010): change an existing rule
 * (narrow, modify, remove: a FW-CHG child of this ticket) or request a new rule (a FW-REQ).
 * Closed until asked, so it never crowds the work item and loads nothing: the rule list
 * is read only once "Change a rule" is chosen (a 403 or 404 there says so).
 */
export function ProposeFromTicket({ ticketId }: { ticketId: string }) {
  const t = useT();
  const titleId = useId();
  const selectId = useId();
  const [mode, setMode] = useState<Mode>("closed");
  const [ruleId, setRuleId] = useState("");
  const rules = useQuery({
    ...firewallRulesQueryOptions,
    retry: false,
    enabled: mode === "change",
  });
  const denied = rules.error instanceof ApiError && [403, 404].includes(rules.error.status);
  const rule = rules.data?.find((r) => r.id === ruleId);

  return (
    <section
      className={`${styles.panel} ${bevelRaised}`}
      aria-labelledby={titleId}
      data-testid="firewall-propose"
    >
      <h2 id={titleId} className={styles.panelTitle}>
        {t("firewall.propose.cardTitle")}
      </h2>
      {mode === "closed" ? (
        <>
          <p className={styles.muted}>{t("firewall.propose.cardHint")}</p>
          <div className={styles.actions}>
            <Button onClick={() => setMode("change")}>{t("firewall.propose.changeRule")}</Button>
            <Button onClick={() => setMode("new")}>{t("firewall.propose.newRule")}</Button>
          </div>
        </>
      ) : null}
      {mode === "new" ? (
        <RequestRuleForm ticketId={ticketId} onCancel={() => setMode("closed")} />
      ) : null}
      {mode === "change" ? (
        <>
          <label htmlFor={selectId}>{t("firewall.propose.chooseRule")}</label>
          <select id={selectId} value={ruleId} onChange={(e) => setRuleId(e.target.value)}>
            <option value="">{t("firewall.propose.chooseRuleEmpty")}</option>
            {(rules.data ?? []).map((r) => (
              <option key={r.id} value={r.id}>
                {t("firewall.preview.rule", { number: r.rule.policyId, name: r.displayName })}
              </option>
            ))}
          </select>
          {rules.isError ? (
            <p className={styles.error} role="alert">
              {t(denied ? "firewall.propose.rulesDenied" : "firewall.propose.rulesError")}
            </p>
          ) : null}
          {rule === undefined ? (
            <div className={styles.actions}>
              <Button onClick={() => setMode("closed")}>{t("firewall.propose.cancel")}</Button>
            </div>
          ) : (
            <ProposeChangeForm
              key={rule.id}
              rule={rule}
              sourceTicketId={ticketId}
              headingLevel={3}
              onCancel={() => {
                setRuleId("");
                setMode("closed");
              }}
            />
          )}
        </>
      ) : null}
    </section>
  );
}
