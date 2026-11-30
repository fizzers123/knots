import { useQuery } from "@tanstack/react-query";
import { useParams } from "@tanstack/react-router";
import { Role, type ConfigDomainId } from "@vibesoar/contracts-ts";
import { useId, useState, type FormEvent } from "react";

import { TICKET_ID_RE, type SessionUser } from "../findings/sharedApi";
import { useT, type Translate } from "../i18n";
import { Button, DataTable, Window } from "../ui";
import { directoryQueryOptions } from "../shell/people";
import { simulatesCountsOnly, type ConfigAccess } from "./access";
import {
  InvalidRequestError,
  useSimulateAccess,
  versionsQueryOptions,
  type AccessSimulation,
  type SimulatedAccess,
} from "./api";
import styles from "./Config.module.css";
import { ConfigGate, ConfigPageHeader, ErrorNotice } from "./parts";
import { parseDomain } from "./paths";

const USER_ID_RE = /^[a-z][a-z0-9_.-]{1,63}$/;
type RoleValue = (typeof Role)[keyof typeof Role];
const ROLES: readonly RoleValue[] = Object.values(Role);

function readable(access: SimulatedAccess, t: Translate): string {
  const r = access.readable;
  return t("config.simulation.readableCounts", {
    internal: r.internal,
    confidential: r.confidential,
    cidMasked: r.cidMasked,
    cidRevealed: r.cidRevealed,
  });
}

function actions(access: SimulatedAccess, t: Translate): string {
  const list = access.actions ?? [];
  if (list.length === 0) return t("config.none");
  return list
    .map((grant) =>
      t("config.permission.action", {
        action: grant.action,
        scope: t(`config.scope.${grant.scope}`),
      }),
    )
    .join("; ");
}

function steps(access: SimulatedAccess, t: Translate): string {
  const list = access.approvalSteps ?? [];
  if (list.length === 0) return t("config.none");
  return list
    .map((step) =>
      t("config.simulation.step", {
        kind: t(`config.approvalKind.${step.kind}`),
        detail:
          step.riskClass != null
            ? step.riskClass
            : step.ticketType != null
              ? t(`ticket.type.${step.ticketType}`)
              : "",
        step: step.step,
      }),
    )
    .join("; ");
}

function Result({ result }: { result: AccessSimulation }) {
  const t = useT();
  const types = result.types ?? [];
  return (
    <Window
      id="config-simulation.result"
      title={t("config.simulation.result", {
        user: result.userId,
        prod: result.prodVersion,
        other: result.otherVersion,
      })}
      icon="chart"
    >
      {result.countsOnly === true ? (
        <p className={styles.notice}>{t("config.simulation.countsOnly")}</p>
      ) : null}
      <dl className={styles.facts}>
        <dt>{t("config.simulation.eligible")}</dt>
        <dd>
          {result.eligibleRoles.map((role) => t(`roles.role.${role}`)).join(", ") ||
            t("config.none")}
        </dd>
        <dt>{t("config.simulation.roleSets")}</dt>
        <dd>
          {(result.roleSets ?? [])
            .map((set) => set.map((role) => t(`roles.role.${role}`)).join(" + "))
            .join("; ") || t("config.none")}
        </dd>
        <dt>{t("config.simulation.stepUp")}</dt>
        <dd>
          {(result.stepUpRoles ?? []).map((role) => t(`roles.role.${role}`)).join(", ") ||
            t("config.none")}
        </dd>
        <dt>{t("config.simulation.conflicts")}</dt>
        <dd>{(result.conflicts ?? []).length}</dd>
      </dl>
      <DataTable label={t("config.simulation.types")}>
        <thead>
          <tr>
            <th scope="col">{t("config.impact.ticketType")}</th>
            <th scope="col">{t("config.simulation.side")}</th>
            <th scope="col">{t("config.simulation.readable")}</th>
            <th scope="col">{t("config.simulation.actions")}</th>
            <th scope="col">{t("config.simulation.approvalSteps")}</th>
          </tr>
        </thead>
        {types.map((type) => (
          <tbody key={type.ticketType} className={type.differs ? styles.differs : undefined}>
            <tr>
              <th scope="row" rowSpan={2}>
                {t(`ticket.type.${type.ticketType}`)}
                {type.differs ? (
                  <span className={styles.cellWord}>{t("config.simulation.differs")}</span>
                ) : null}
              </th>
              <td>{t("config.stage.prod")}</td>
              <td>{readable(type.prod, t)}</td>
              <td>{actions(type.prod, t)}</td>
              <td>{steps(type.prod, t)}</td>
            </tr>
            <tr>
              <td>{t("config.simulation.otherSide", { version: result.otherVersion })}</td>
              <td>{readable(type.other, t)}</td>
              <td>{actions(type.other, t)}</td>
              <td>{steps(type.other, t)}</td>
            </tr>
          </tbody>
        ))}
      </DataTable>
      {result.ticketProbe != null ? (
        <DataTable label={t("config.simulation.probe", { ticket: result.ticketProbe.ticketId })}>
          <thead>
            <tr>
              <th scope="col">{t("config.shadow.action")}</th>
              <th scope="col">{t("config.stage.prod")}</th>
              <th scope="col">
                {t("config.simulation.otherSide", { version: result.otherVersion })}
              </th>
            </tr>
          </thead>
          <tbody>
            {result.ticketProbe.decisions.map((decision) => (
              <tr
                key={decision.action}
                className={
                  decision.prodAllowed !== decision.otherAllowed ? styles.differs : undefined
                }
              >
                <td className={styles.mono}>{decision.action}</td>
                <td>
                  {t(decision.prodAllowed ? "config.decision.allowed" : "config.decision.denied", {
                    reason: decision.prodReason,
                  })}
                </td>
                <td>
                  {t(decision.otherAllowed ? "config.decision.allowed" : "config.decision.denied", {
                    reason: decision.otherReason,
                  })}
                </td>
              </tr>
            ))}
          </tbody>
        </DataTable>
      ) : null}
    </Window>
  );
}

/**
 * The directory is for staff; a platform admin may not read it, so the person field is
 * free text and the directory query is not retried.
 */
function SimulationForm({ domain, user }: { domain: ConfigDomainId; user: SessionUser }) {
  const t = useT();
  const formId = useId();
  const listId = `${formId}-people`;
  const countsOnly = simulatesCountsOnly(user.roles);
  const directory = useQuery({ ...directoryQueryOptions, retry: false });
  const versions = useQuery(versionsQueryOptions(domain));
  const simulate = useSimulateAccess();
  const [person, setPerson] = useState("");
  const [roles, setRoles] = useState<RoleValue[]>([]);
  const [target, setTarget] = useState("candidate");
  const [ticketId, setTicketId] = useState("");
  const [touched, setTouched] = useState(false);
  const personOk = USER_ID_RE.test(person.trim());
  const ticketOk = ticketId.trim() === "" || TICKET_ID_RE.test(ticketId.trim());
  const versionNumbers = (versions.data?.items ?? [])
    .filter((version) => version.compiledSha256 != null)
    .map((version) => version.version);

  const submit = (event: FormEvent) => {
    event.preventDefault();
    setTouched(true);
    if (!personOk || !ticketOk) return;
    const version = target === "candidate" || target === "prod" ? target : Number(target);
    simulate.mutate({
      userId: person.trim(),
      ...(roles.length > 0 ? { roles } : {}),
      version,
      ...(countsOnly || ticketId.trim() === "" ? {} : { ticketId: ticketId.trim() }),
    });
  };

  return (
    <>
      <Window
        id="config-simulation.form"
        title={t("config.simulation.form")}
        icon="key"
        initiallyActive
      >
        <form
          className={styles.form}
          noValidate
          onSubmit={submit}
          aria-label={t("config.simulation.form")}
        >
          <p className={styles.muted}>{t("config.simulation.audited")}</p>
          {countsOnly ? <p className={styles.notice}>{t("config.simulation.countsOnly")}</p> : null}
          <div className={styles.field}>
            <label htmlFor={`${formId}-person`} className={styles.label}>
              {t("config.simulation.person")}
            </label>
            <input
              id={`${formId}-person`}
              className={styles.input}
              list={directory.data !== undefined ? listId : undefined}
              value={person}
              required
              aria-required="true"
              aria-invalid={touched && !personOk}
              autoComplete="off"
              onChange={(event) => setPerson(event.target.value)}
            />
            {directory.data !== undefined ? (
              <datalist id={listId}>
                {directory.data.items.map((entry) => (
                  <option key={entry.id} value={entry.id}>
                    {entry.displayName}
                  </option>
                ))}
              </datalist>
            ) : null}
            {touched && !personOk ? (
              <p className={styles.fieldError} role="alert">
                {t("config.simulation.personInvalid")}
              </p>
            ) : null}
          </div>
          <fieldset className={styles.fieldset}>
            <legend>{t("config.simulation.roles")}</legend>
            <p className={styles.muted}>{t("config.simulation.roles.hint")}</p>
            <div className={styles.choices}>
              {ROLES.map((role) => (
                <label key={role} className={styles.choice}>
                  <input
                    type="checkbox"
                    checked={roles.includes(role)}
                    onChange={(event) =>
                      setRoles((current) =>
                        event.target.checked
                          ? [...current, role]
                          : current.filter((value) => value !== role),
                      )
                    }
                  />
                  <span>{t(`roles.role.${role}`)}</span>
                </label>
              ))}
            </div>
          </fieldset>
          <div className={styles.field}>
            <label htmlFor={`${formId}-version`} className={styles.label}>
              {t("config.simulation.version")}
            </label>
            <select
              id={`${formId}-version`}
              className={styles.select}
              value={target}
              onChange={(event) => setTarget(event.target.value)}
            >
              <option value="candidate">{t("config.simulation.version.candidate")}</option>
              <option value="prod">{t("config.simulation.version.prod")}</option>
              {versionNumbers.map((number) => (
                <option key={number} value={String(number)}>
                  {t("config.version.short", { version: number })}
                </option>
              ))}
            </select>
          </div>
          {!countsOnly ? (
            <div className={styles.field}>
              <label htmlFor={`${formId}-ticket`} className={styles.label}>
                {t("config.simulation.ticket")}
              </label>
              <p className={styles.muted}>{t("config.simulation.ticket.hint")}</p>
              <input
                id={`${formId}-ticket`}
                className={styles.input}
                value={ticketId}
                aria-invalid={touched && !ticketOk}
                autoComplete="off"
                onChange={(event) => setTicketId(event.target.value)}
              />
              {touched && !ticketOk ? (
                <p className={styles.fieldError} role="alert">
                  {t("config.simulation.ticketInvalid")}
                </p>
              ) : null}
            </div>
          ) : null}
          <div className={styles.toolbar}>
            <Button type="submit" variant="primary" disabled={simulate.isPending}>
              {simulate.isPending ? t("config.simulation.running") : t("config.simulation.run")}
            </Button>
          </div>
          {simulate.isError ? (
            simulate.error instanceof InvalidRequestError ? (
              <p className={styles.fieldError} role="alert">
                {t("config.error.invalid")}
              </p>
            ) : (
              <ErrorNotice error={simulate.error} />
            )
          ) : null}
        </form>
      </Window>
      {simulate.data !== undefined ? <Result result={simulate.data} /> : null}
    </>
  );
}

function Simulation({
  domain,
  user,
}: {
  domain: ConfigDomainId;
  access: Exclude<ConfigAccess, "none">;
  user: SessionUser;
}) {
  const t = useT();
  if (domain !== "rbac") {
    return (
      <p role="alert" className={styles.notice}>
        {t("config.error.notFound")}
      </p>
    );
  }
  return <SimulationForm domain={domain} user={user} />;
}

/**
 * /admin/access-config/$domain/simulation: "what would this person see and do" (ADR 0017
 * section 3). Choose a person, optionally a role set and the version to compare, and read
 * PROD and that version side by side per ticket type: readable work items by
 * classification, each action with its scope, and the approval steps they could fill.
 * A platform admin gets counts only and never probes a work item; anyone else may probe
 * one item they read under PROD themselves (404 otherwise, never an oracle). Every run is
 * audited (`access.simulated`), so it runs only on request and is never cached. Workstation
 * look (RD-025): a page header with the breadcrumb of the sidebar, the form and the result
 * as windows.
 */
export function SimulationPage() {
  const t = useT();
  const params: Record<string, unknown> = useParams({ strict: false });
  const domain = parseDomain(params.domain);
  return (
    <div className={styles.page}>
      <ConfigPageHeader
        trail={[
          ...(domain !== undefined ? [{ label: t(`config.domain.${domain}`) }] : []),
          { label: t("config.nav.simulation") },
        ]}
        title={t("config.simulation.title")}
        description={<p>{t("config.simulation.intro")}</p>}
      />
      <ConfigGate>
        {(access, user) =>
          domain !== undefined ? (
            <Simulation domain={domain} access={access} user={user} />
          ) : (
            <p role="alert" className={styles.notice}>
              {t("config.error.notFound")}
            </p>
          )
        }
      </ConfigGate>
    </div>
  );
}
