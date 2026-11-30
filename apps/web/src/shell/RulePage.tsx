import { useQuery } from "@tanstack/react-query";
import { Link, Navigate, useParams } from "@tanstack/react-router";
import { listFirewallRules, schemas } from "@vibesoar/contracts-ts";

import { useT } from "../i18n";
import { callApi } from "./api";
import styles from "./pages.module.css";
import { routePaths } from "./paths";

export const firewallRulesQueryOptions = {
  queryKey: ["firewall", "rules"] as const,
  queryFn: ({ signal }: { signal: AbortSignal }) =>
    callApi(listFirewallRules({ signal }), schemas.ListFirewallRulesResponse),
};

/** The policy id of a `/rules/<n>` path, or `undefined` if it is not a number. */
export function ruleNumberOf(raw: unknown): number | undefined {
  if (typeof raw !== "string" || !/^[0-9]{1,9}$/.test(raw)) return undefined;
  return Number(raw);
}

/**
 * `#88` in markdown links to /rules/88 (vibesoar_markdown.references). Rule numbers are
 * FortiGate policy ids, unique per firewall: the page looks the number up among the
 * rules the caller may see and replaces itself with that rule's entity page.
 */
export function RulePage() {
  const t = useT();
  const params: Record<string, unknown> = useParams({ strict: false });
  const number = ruleNumberOf(params["ruleNumber"]);
  const rules = useQuery({ ...firewallRulesQueryOptions, enabled: number !== undefined });
  const label = String(number ?? params["ruleNumber"] ?? "");

  if (number === undefined) {
    return (
      <Message
        title={t("shell.rule.title", { number: label })}
        body={t("shell.rule.notFound", { number: label })}
      />
    );
  }
  if (rules.isPending) {
    return (
      <div className={styles.page} role="status">
        <p className={styles.body}>{t("shell.rule.loading", { number: label })}</p>
      </div>
    );
  }
  if (rules.isError) {
    return (
      <Message
        title={t("shell.rule.title", { number: label })}
        body={t("shell.rule.error")}
        alert
      />
    );
  }
  const matches = rules.data.filter((rule) => rule.rule.policyId === number);
  const [only] = matches;
  if (matches.length === 1 && only !== undefined) {
    return <Navigate to={routePaths.entity} params={{ entityId: only.id }} replace />;
  }
  if (matches.length === 0) {
    return (
      <Message
        title={t("shell.rule.title", { number: label })}
        body={t("shell.rule.notFound", { number: label })}
      />
    );
  }
  return (
    <div className={styles.page}>
      <h1 className={styles.title}>{t("shell.rule.title", { number: label })}</h1>
      <p className={styles.body}>{t("shell.rule.choose", { number: label })}</p>
      <ul>
        {matches.map((rule) => (
          <li key={rule.id}>
            <Link to={routePaths.entity} params={{ entityId: rule.id }}>
              {rule.displayName} ({rule.firewall})
            </Link>
          </li>
        ))}
      </ul>
    </div>
  );
}

function Message({ title, body, alert = false }: { title: string; body: string; alert?: boolean }) {
  return (
    <div className={styles.page} role={alert ? "alert" : undefined}>
      <h1 className={styles.title}>{title}</h1>
      <p className={styles.body}>{body}</p>
    </div>
  );
}
