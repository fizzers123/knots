import { useQuery } from "@tanstack/react-query";
import { useParams } from "@tanstack/react-router";
import type { ConfigDomainId, GetConfigAsOfParams } from "@vibesoar/contracts-ts";
import { useId, useState, type FormEvent } from "react";

import { DateTime, fromLocalInputValue, toLocalInputValue } from "../findings/shared";
import { TICKET_ID_RE, type SessionUser } from "../findings/sharedApi";
import { useT } from "../i18n";
import { Button, DataTable, Window } from "../ui";
import { mayAskAccessAsOf, mayReadEvidence } from "./access";
import { asOfQueryOptions, type ConfigAsOf } from "./api";
import styles from "./Config.module.css";
import {
  activationText,
  ConfigGate,
  ConfigPageHeader,
  ErrorNotice,
  FullHash,
  Loading,
  VersionLink,
} from "./parts";
import { parseDomain } from "./paths";

const USER_ID_RE = /^[a-z][a-z0-9_.-]{1,63}$/;
const ACTION_RE = /^[a-z_]+\.[a-z_]+$/;

function Answer({ domain, answer }: { domain: ConfigDomainId; answer: ConfigAsOf }) {
  const t = useT();
  const access = answer.access ?? undefined;
  return (
    <Window id="config-as-of.answer" title={t("config.asOf.answer")} icon="clock">
      <p className={styles.checkTitle}>
        <DateTime iso={answer.at} />
      </p>
      {answer.version == null ? (
        <p className={styles.notice}>{t("config.asOf.noVersion")}</p>
      ) : (
        <dl className={styles.facts}>
          <dt>{t("config.version.label")}</dt>
          <dd>
            <VersionLink domain={domain} version={answer.version} />
          </dd>
          <dt>{t("config.version.compiledHash")}</dt>
          <dd>
            <FullHash value={answer.compiledSha256} />
          </dd>
          {answer.activation != null ? (
            <>
              <dt>{t("config.asOf.activation")}</dt>
              <dd>
                {activationText(answer.activation, t)}{" "}
                <DateTime iso={answer.activation.activatedAt} />
              </dd>
            </>
          ) : null}
        </dl>
      )}
      {access !== undefined ? (
        <>
          <h3 className={styles.h3}>
            {t("config.asOf.access", { user: access.userId, ticket: access.ticketId })}
          </h3>
          <dl className={styles.facts}>
            <dt>{t("config.simulation.eligible")}</dt>
            <dd>
              {t("config.asOf.withSource", {
                value:
                  (access.facts.eligibleRoles ?? [])
                    .map((role) => t(`roles.role.${role}`))
                    .join(", ") || t("config.none"),
                source: t(`config.asOf.source.${access.facts.rolesSource}`),
              })}
            </dd>
            <dt>{t("config.asOf.groups")}</dt>
            <dd>
              {t("config.asOf.withSource", {
                value: (access.facts.groupIds ?? []).join(", ") || t("config.none"),
                source: t(`config.asOf.source.${access.facts.groupsSource}`),
              })}
            </dd>
            <dt>{t("config.asOf.clearance")}</dt>
            <dd>{t(`ticket.classification.${access.facts.clearance ?? "internal"}`)}</dd>
            <dt>{t("config.asOf.itemFacts")}</dt>
            <dd>
              <DateTime iso={access.itemFactsAt} />
            </dd>
          </dl>
          <DataTable label={t("config.asOf.decisions")}>
            <thead>
              <tr>
                <th scope="col">{t("config.shadow.action")}</th>
                <th scope="col">{t("config.asOf.decision")}</th>
                <th scope="col">{t("config.impact.roleSet")}</th>
              </tr>
            </thead>
            <tbody>
              {access.decisions.map((decision) => (
                <tr key={decision.action}>
                  <td className={styles.mono}>{decision.action}</td>
                  <td>
                    {t(decision.allowed ? "config.decision.allowed" : "config.decision.denied", {
                      reason: decision.reason,
                    })}
                  </td>
                  <td>
                    {(decision.roleSet ?? []).map((role) => t(`roles.role.${role}`)).join(" + ") ||
                      t("config.none")}
                  </td>
                </tr>
              ))}
            </tbody>
          </DataTable>
        </>
      ) : null}
    </Window>
  );
}

function AsOf({ domain, user }: { domain: ConfigDomainId; user: SessionUser }) {
  const t = useT();
  const formId = useId();
  const auditor = mayAskAccessAsOf(user.roles);
  const [at, setAt] = useState(() => toLocalInputValue(Date.now()));
  const [person, setPerson] = useState("");
  const [ticketId, setTicketId] = useState("");
  const [action, setAction] = useState("");
  const [touched, setTouched] = useState(false);
  const [asked, setAsked] = useState<GetConfigAsOfParams | undefined>(undefined);
  const answer = useQuery({
    ...asOfQueryOptions(domain, asked ?? { at: "" }),
    enabled: asked !== undefined,
  });

  const iso = fromLocalInputValue(at);
  const personText = person.trim();
  const ticketText = ticketId.trim();
  const actionText = action.trim();
  const asksAccess = auditor && (personText !== "" || ticketText !== "");
  const problems: string[] = [];
  if (iso === undefined) problems.push("config.asOf.atInvalid");
  if (asksAccess && !USER_ID_RE.test(personText)) problems.push("config.simulation.personInvalid");
  if (asksAccess && !TICKET_ID_RE.test(ticketText))
    problems.push("config.simulation.ticketInvalid");
  if (asksAccess && actionText !== "" && !ACTION_RE.test(actionText)) {
    problems.push("config.asOf.actionInvalid");
  }

  const submit = (event: FormEvent) => {
    event.preventDefault();
    setTouched(true);
    if (problems.length > 0 || iso === undefined) return;
    setAsked({
      at: iso,
      ...(asksAccess ? { userId: personText, ticketId: ticketText } : {}),
      ...(asksAccess && actionText !== "" ? { action: actionText } : {}),
    });
  };

  return (
    <>
      <Window id="config-as-of.form" title={t("config.asOf.form")} icon="clock" initiallyActive>
        <form
          className={styles.form}
          noValidate
          onSubmit={submit}
          aria-label={t("config.asOf.form")}
        >
          <p className={styles.muted}>{t("config.asOf.audited")}</p>
          <div className={styles.field}>
            <label htmlFor={`${formId}-at`} className={styles.label}>
              {t("config.asOf.at")}
            </label>
            <input
              id={`${formId}-at`}
              type="datetime-local"
              className={styles.input}
              value={at}
              required
              aria-required="true"
              onChange={(event) => setAt(event.target.value)}
            />
          </div>
          {auditor ? (
            <fieldset className={styles.fieldset}>
              <legend>{t("config.asOf.question")}</legend>
              <p className={styles.muted}>{t("config.asOf.question.hint")}</p>
              <div className={styles.field}>
                <label htmlFor={`${formId}-person`} className={styles.label}>
                  {t("config.simulation.person")}
                </label>
                <input
                  id={`${formId}-person`}
                  className={styles.input}
                  value={person}
                  autoComplete="off"
                  onChange={(event) => setPerson(event.target.value)}
                />
              </div>
              <div className={styles.field}>
                <label htmlFor={`${formId}-ticket`} className={styles.label}>
                  {t("config.asOf.ticket")}
                </label>
                <input
                  id={`${formId}-ticket`}
                  className={styles.input}
                  value={ticketId}
                  autoComplete="off"
                  onChange={(event) => setTicketId(event.target.value)}
                />
              </div>
              <div className={styles.field}>
                <label htmlFor={`${formId}-action`} className={styles.label}>
                  {t("config.asOf.action")}
                </label>
                <input
                  id={`${formId}-action`}
                  className={styles.input}
                  value={action}
                  autoComplete="off"
                  onChange={(event) => setAction(event.target.value)}
                />
              </div>
            </fieldset>
          ) : (
            <p className={styles.muted}>{t("config.asOf.adminOnlyVersion")}</p>
          )}
          {touched && problems.length > 0 ? (
            <ul className={styles.list} role="alert">
              {problems.map((key) => (
                <li key={key} className={styles.fieldError}>
                  {t(key)}
                </li>
              ))}
            </ul>
          ) : null}
          <div className={styles.toolbar}>
            <Button type="submit" variant="primary">
              {t("config.asOf.ask")}
            </Button>
          </div>
        </form>
      </Window>
      {asked !== undefined && answer.isPending ? <Loading /> : null}
      {answer.isError ? <ErrorNotice error={answer.error} /> : null}
      {answer.data !== undefined ? <Answer domain={domain} answer={answer.data} /> : null}
    </>
  );
}

/**
 * /admin/access-config/$domain/as-of: the version of a domain in force at a point in time
 * (from the append-only `config_activations`, CF-024), for auditors and platform admins.
 * An auditor may also ask "could this person do this on that work item then": decided
 * under the version in force then, with the directory facts KNOTS recorded by then, each
 * fact with its source. Every question is an audited read, asked on request only.
 */
export function AsOfPage() {
  const t = useT();
  const params: Record<string, unknown> = useParams({ strict: false });
  const domain = parseDomain(params.domain);
  return (
    <div className={styles.page}>
      <ConfigPageHeader
        trail={[
          ...(domain !== undefined ? [{ label: t(`config.domain.${domain}`) }] : []),
          { label: t("config.nav.asOf") },
        ]}
        title={t("config.asOf.title")}
        description={<p>{t("config.asOf.intro")}</p>}
      />
      <ConfigGate>
        {(_access, user) =>
          domain === undefined ? (
            <p role="alert" className={styles.notice}>
              {t("config.error.notFound")}
            </p>
          ) : mayReadEvidence(user.roles) ? (
            <AsOf domain={domain} user={user} />
          ) : (
            <p role="alert" className={styles.notice}>
              {t("config.evidence.forbidden")}
            </p>
          )
        }
      </ConfigGate>
    </div>
  );
}
