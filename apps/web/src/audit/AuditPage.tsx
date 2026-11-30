import { useInfiniteQuery, useQuery } from "@tanstack/react-query";
import { useNavigate, useSearch } from "@tanstack/react-router";
import { useId, useState, type FormEvent } from "react";

import { useT } from "../i18n";
import { bevelSunken } from "../styles/classes";
import { Button, buttonClassName, PageHeader, Window } from "../ui";
import {
  auditPeopleQueryOptions,
  auditRecordsQueryOptions,
  exportUrl,
  filtersAreValid,
} from "./api";
import styles from "./Audit.module.css";
import { AuditTable, ChainStatus, errorText, useIsAuditor } from "./parts";
import { AUDIT_PATH } from "./paths";
import {
  filterParams,
  filtersOf,
  hasFilters,
  OUTCOMES,
  validateAuditSearch,
  type AuditSearch,
} from "./search";

interface FormValues {
  actor: string;
  action: string;
  resource: string;
  outcome: string;
  from: string;
  to: string;
}

function formValues(search: AuditSearch): FormValues {
  return {
    actor: search.actor ?? "",
    action: search.action ?? "",
    resource: search.resource ?? "",
    outcome: search.outcome ?? "",
    from: search.from ?? "",
    to: search.to ?? "",
  };
}

type FormError = "range" | "invalid";

function Filters({ search }: { search: AuditSearch }) {
  const t = useT();
  const baseId = useId();
  const navigate = useNavigate();
  const people = useQuery(auditPeopleQueryOptions);
  const [values, setValues] = useState<FormValues>(() => formValues(search));
  const [error, setError] = useState<FormError | undefined>(undefined);
  const set = (key: keyof FormValues, value: string) =>
    setValues((current) => ({ ...current, [key]: value }));
  const id = (name: string) => `${baseId}-${name}`;
  const errorId = id("error");

  const onSubmit = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    const next = validateAuditSearch({ ...values });
    if (next.from !== undefined && next.to !== undefined && next.to < next.from) {
      setError("range");
      return;
    }
    if (!filtersAreValid(filtersOf(next))) {
      setError("invalid");
      return;
    }
    setError(undefined);
    void navigate({ to: AUDIT_PATH, search: filterParams(next) });
  };

  const onClear = () => {
    setValues(formValues({}));
    setError(undefined);
    void navigate({ to: AUDIT_PATH, search: {} });
  };

  const inputClass = `${bevelSunken} ${styles.input}`;
  const textField = (name: "actor" | "action" | "resource", hint?: string) => (
    <div className={styles.field}>
      <label htmlFor={id(name)} className={styles.label}>
        {t(`audit.filter.${name}`)}
      </label>
      <input
        id={id(name)}
        className={inputClass}
        type="text"
        maxLength={256}
        autoComplete="off"
        value={values[name]}
        {...(name === "actor" ? { list: id("people") } : {})}
        aria-describedby={hint === undefined ? undefined : id(`${name}-hint`)}
        onChange={(event) => set(name, event.target.value)}
      />
      {hint === undefined ? null : (
        <p id={id(`${name}-hint`)} className={styles.muted}>
          {hint}
        </p>
      )}
    </div>
  );

  return (
    <form
      className={styles.form}
      onSubmit={onSubmit}
      aria-label={t("audit.filter.title")}
      noValidate
    >
      <div className={styles.filters}>
        {textField("actor", t("audit.filter.actorHint"))}
        <datalist id={id("people")}>
          {(people.data?.items ?? []).map((person) => (
            <option key={person.id} value={person.id}>
              {person.displayName}
            </option>
          ))}
        </datalist>
        {textField("action", t("audit.filter.actionHint"))}
        {textField("resource", t("audit.filter.resourceHint"))}
        <div className={styles.field}>
          <label htmlFor={id("outcome")} className={styles.label}>
            {t("audit.filter.outcome")}
          </label>
          <select
            id={id("outcome")}
            className={inputClass}
            value={values.outcome}
            onChange={(event) => set("outcome", event.target.value)}
          >
            <option value="">{t("audit.filter.anyOutcome")}</option>
            {OUTCOMES.map((outcome) => (
              <option key={outcome} value={outcome}>
                {t(`audit.outcome.${outcome}`)}
              </option>
            ))}
          </select>
        </div>
        {(["from", "to"] as const).map((name) => (
          <div key={name} className={styles.field}>
            <label htmlFor={id(name)} className={styles.label}>
              {t(`audit.filter.${name}`)}
            </label>
            <input
              id={id(name)}
              className={inputClass}
              type="date"
              value={values[name]}
              aria-invalid={error === "range" ? true : undefined}
              aria-describedby={error === undefined ? undefined : errorId}
              onChange={(event) => set(name, event.target.value)}
            />
          </div>
        ))}
      </div>
      {error === undefined ? null : (
        <p id={errorId} role="alert" className={styles.fieldError}>
          {t(`audit.filter.error.${error}`)}
        </p>
      )}
      <div className={styles.actions}>
        <Button type="submit" variant="primary">
          {t("audit.filter.apply")}
        </Button>
        <Button onClick={onClear}>{t("audit.filter.clear")}</Button>
      </div>
    </form>
  );
}

/** The records window: the region "Records" the e2e finds the table in. */
function Results({ search }: { search: AuditSearch }) {
  const t = useT();
  const filters = filtersOf(search);
  const valid = filtersAreValid(filters);
  const records = useInfiniteQuery({ ...auditRecordsQueryOptions(filters), enabled: valid });
  const items = records.data?.pages.flatMap((page) => page.items) ?? [];
  const seqs = items.map((record) => record.seq);
  const first = seqs.length === 0 ? undefined : Math.min(...seqs);
  const last = seqs.length === 0 ? undefined : Math.max(...seqs);

  return (
    <Window
      id="audit.records"
      title={t("audit.records.title")}
      icon="history"
      note={t("audit.records.note")}
      initiallyActive
    >
      <div className={styles.section}>
        {!valid ? (
          <p role="alert" className={styles.notice}>
            {t("audit.filter.error.invalid")}
          </p>
        ) : records.isPending ? (
          <p role="status" className={styles.muted}>
            {t("common.loading")}
          </p>
        ) : records.isError ? (
          <div role="alert" className={styles.alert}>
            <p>{errorText(records.error, t)}</p>
            <Button size="small" onClick={() => void records.refetch()}>
              {t("common.retry")}
            </Button>
          </div>
        ) : items.length === 0 ? (
          <p role="status">
            {hasFilters(search) ? t("audit.records.noneFiltered") : t("audit.records.none")}
          </p>
        ) : (
          <>
            <p role="status" className={styles.muted}>
              {t("audit.records.count", { count: items.length })}
            </p>
            <AuditTable records={items} caption={t("audit.records.caption")} showResource />
            <div className={styles.actions}>
              {records.hasNextPage ? (
                <Button
                  disabled={records.isFetchingNextPage}
                  onClick={() => void records.fetchNextPage()}
                >
                  {records.isFetchingNextPage ? t("common.loading") : t("audit.records.older")}
                </Button>
              ) : (
                <span className={styles.muted}>{t("audit.records.end")}</span>
              )}
            </div>
            {first !== undefined && last !== undefined ? (
              <ExportLinks first={first} last={last} />
            ) : null}
          </>
        )}
      </div>
    </Window>
  );
}

/** Download links of the chain segment that holds the shown records (seq first to last). */
function ExportLinks({ first, last }: { first: number; last: number }) {
  const t = useT();
  const headingId = useId();
  return (
    <div className={styles.exportPanel} role="group" aria-labelledby={headingId}>
      <p id={headingId} className={styles.label}>
        {t("audit.export.title", { first: String(first), last: String(last) })}
      </p>
      <p className={styles.muted}>{t("audit.export.hint")}</p>
      <div className={styles.actions}>
        <a
          className={buttonClassName()}
          href={exportUrl("jsonl", first, last)}
          download={`audit-${String(first)}-${String(last)}.jsonl`}
        >
          {t("audit.export.jsonl")}
        </a>
        <a
          className={buttonClassName()}
          href={exportUrl("syslog", first, last)}
          download={`audit-${String(first)}-${String(last)}.log`}
        >
          {t("audit.export.syslog")}
        </a>
      </div>
    </div>
  );
}

/** A new search in the URL resets the form to it (back button, links). */
function formResetKey(search: AuditSearch): string {
  return JSON.stringify(filterParams(search));
}

/**
 * /audit: the hash-chained audit trail for auditors (NFR-06). The chain status from
 * `GET /audit/verify`, filters by person, action, resource, outcome and Zurich days (kept
 * in the URL), the records newest first with "Show older records", and an export of the
 * shown chain segment. Read only; the server records every search as a read of the log.
 * Workstation windows under a page header "Compliance › Audit trail" (RD-023).
 */
export function AuditPage() {
  const t = useT();
  const raw: Record<string, unknown> = useSearch({ strict: false });
  const search = validateAuditSearch(raw);
  const auditor = useIsAuditor();
  const title = t("audit.page.title");
  return (
    <div className={styles.page}>
      <PageHeader
        breadcrumbs={[{ label: t("shell.nav.compliance") }, { label: title }]}
        title={title}
        description={<p>{t("audit.page.intro")}</p>}
      />
      {auditor === undefined ? (
        <p role="status" className={styles.muted}>
          {t("common.loading")}
        </p>
      ) : !auditor ? (
        <p role="alert" className={styles.notice}>
          {t("audit.noAccess")}
        </p>
      ) : (
        <>
          <div className={styles.top}>
            <Window id="audit.chain" title={t("audit.chain.title")} icon="seal">
              <ChainStatus />
            </Window>
            <Window id="audit.filter" title={t("audit.filter.title")} icon="list">
              <Filters key={formResetKey(search)} search={search} />
            </Window>
          </div>
          <Results search={search} />
        </>
      )}
    </div>
  );
}
