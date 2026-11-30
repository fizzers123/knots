import { useQuery } from "@tanstack/react-query";
import { useId, useState } from "react";

import { MarkdownHtml } from "../activity/MarkdownHtml";
import { Dialog, NoteField } from "../flows/Dialog";
import flowStyles from "../flows/Flows.module.css";
import { useLocale, useT } from "../i18n";
import { Button, Chip } from "../ui";
import {
  lintQueryOptions,
  useDecideLintWaiver,
  useRequestLintWaiver,
  type LintFinding,
  type LintReport,
  type LintWaiver,
  type NotebookVersion,
} from "./api";
import styles from "./Capabilities.module.css";
import { utcTime } from "./format";
import { ErrorNotice, Loading, type CapabilityAccess } from "./parts";
import type { CapabilityName } from "./paths";
import { decideBlockersOf, WAIVER_TEXT_MAX, waiverTextValid } from "./waiver";

/** The longest a lint waiver lasts (`MAX_WAIVER_DAYS` of the contract). */
export const LINT_WAIVER_MAX_DAYS = 90;
const DAY_MS = 24 * 60 * 60 * 1000;

/** The expiry `days` days from `now`, as the API reads it (UTC, ISO 8601). */
export function expiryOf(days: number, now: Date): string {
  return new Date(now.getTime() + days * DAY_MS).toISOString();
}

export function expiryDaysValid(days: number): boolean {
  return Number.isInteger(days) && days >= 1 && days <= LINT_WAIVER_MAX_DAYS;
}

function where(finding: LintFinding): string {
  return `${finding.contentPath}:${finding.location}`;
}

interface Target {
  capability: CapabilityName;
  stem: string;
  file: string;
  version: NotebookVersion;
}

function RequestLintWaiverDialog({
  capability,
  stem,
  version,
  finding,
  onClose,
}: Target & { finding: LintFinding; onClose: () => void }) {
  const t = useT();
  const request = useRequestLintWaiver();
  const [reason, setReason] = useState("");
  const [days, setDays] = useState("30");
  const daysId = useId();
  const count = Number(days);
  const valid = waiverTextValid(reason) && expiryDaysValid(count);
  return (
    <Dialog
      title={t("capabilities.lint.requestTitle", { rule: finding.ruleId, where: where(finding) })}
      description={t("capabilities.lint.requestDescription")}
      submitLabel={t("capabilities.lint.requestAction")}
      pending={request.isPending}
      canSubmit={valid}
      onClose={onClose}
      onSubmit={() => {
        if (!valid) return;
        request.mutate(
          {
            capability,
            stem,
            version: version.version,
            body: {
              contentSha256: finding.contentSha256,
              ruleId: finding.ruleId,
              location: finding.location,
              reason: reason.trim(),
              expiresAt: expiryOf(count, new Date()),
            },
          },
          { onSuccess: onClose },
        );
      }}
    >
      <NoteField
        label={t("capabilities.waiver.reason")}
        hint={t("capabilities.lint.reasonHint")}
        value={reason}
        required
        maxLength={WAIVER_TEXT_MAX}
        onChange={setReason}
      />
      <div className={flowStyles.field}>
        <label htmlFor={daysId} className={flowStyles.label}>
          {t("capabilities.lint.expiryDays", { max: LINT_WAIVER_MAX_DAYS })}
        </label>
        <input
          id={daysId}
          type="number"
          inputMode="numeric"
          min={1}
          max={LINT_WAIVER_MAX_DAYS}
          step={1}
          required
          className={flowStyles.textarea}
          value={days}
          aria-invalid={!expiryDaysValid(count)}
          onChange={(event) => setDays(event.target.value)}
        />
      </div>
      {request.isError ? <ErrorNotice error={request.error} /> : null}
    </Dialog>
  );
}

function DecideLintWaiverDialog({
  capability,
  stem,
  version,
  waiver,
  decision,
  onClose,
}: Target & { waiver: LintWaiver; decision: "approve" | "reject"; onClose: () => void }) {
  const t = useT();
  const decide = useDecideLintWaiver();
  const [note, setNote] = useState("");
  return (
    <Dialog
      title={t(`capabilities.lint.${decision}Title`, {
        rule: waiver.ruleId,
        location: waiver.location,
      })}
      description={t("capabilities.waiver.decideDescription")}
      submitLabel={t(`capabilities.waiver.${decision}Action`)}
      pending={decide.isPending}
      canSubmit={waiverTextValid(note)}
      danger={decision === "approve"}
      onClose={onClose}
      onSubmit={() => {
        if (!waiverTextValid(note)) return;
        decide.mutate(
          {
            capability,
            stem,
            version: version.version,
            waiverId: waiver.id,
            body: { decision, note: note.trim() },
          },
          { onSuccess: onClose },
        );
      }}
    >
      <NoteField
        label={t("capabilities.waiver.note")}
        value={note}
        required
        maxLength={WAIVER_TEXT_MAX}
        onChange={setNote}
      />
      {decide.isError ? <ErrorNotice error={decide.error} /> : null}
    </Dialog>
  );
}

/** One request and its decision, as the version's history shows it. */
export function LintWaiverEntry({ waiver }: { waiver: LintWaiver }) {
  const t = useT();
  const locale = useLocale();
  const now = new Date();
  return (
    <li data-lint-waiver={waiver.id} data-status={waiver.status}>
      <p className={styles.small}>
        <Chip>{t(`capabilities.lint.status.${waiver.status}`)}</Chip>{" "}
        {t("capabilities.lint.requested", {
          rule: waiver.ruleId,
          location: waiver.location,
          who: waiver.requestedBy,
          when: utcTime(waiver.requestedAt, locale, now),
          until: utcTime(waiver.expiresAt, locale, now),
        })}
        {waiver.binding ? null : ` · ${t("capabilities.lint.notBinding")}`}
      </p>
      <MarkdownHtml html={waiver.reasonHtml} fallbackText={waiver.reason} />
      {waiver.decidedBy == null || waiver.decidedAt == null ? null : (
        <>
          <p className={styles.small}>
            {t(`capabilities.waiver.decided.${waiver.status}`, {
              who: waiver.decidedBy,
              when: utcTime(waiver.decidedAt, locale, now),
            })}
          </p>
          <MarkdownHtml
            html={waiver.decisionNoteHtml ?? ""}
            fallbackText={waiver.decisionNote ?? ""}
          />
        </>
      )}
    </li>
  );
}

function FindingEntry({
  finding,
  canRequest,
  onRequest,
}: {
  finding: LintFinding;
  canRequest: boolean;
  onRequest: () => void;
}) {
  const t = useT();
  return (
    <li data-rule={finding.ruleId} data-severity={finding.severity}>
      <p className={styles.small}>
        <Chip>{t(`capabilities.lint.severity.${finding.severity}`)}</Chip>{" "}
        <strong>{finding.ruleId}</strong> {finding.title} · <code>{where(finding)}</code>
        {finding.waiverId == null ? null : ` · ${t("capabilities.lint.waived")}`}
      </p>
      <p className={styles.small}>{t("capabilities.lint.message", { text: finding.message })}</p>
      <p className={styles.small}>{t("capabilities.lint.fix", { text: finding.fix })}</p>
      <p className={styles.small}>
        {t("capabilities.lint.example")} <code>{finding.example}</code>
      </p>
      {finding.severity === "blocking" && !finding.waivable ? (
        <p className={styles.small}>{t("capabilities.lint.notWaivable")}</p>
      ) : null}
      {canRequest ? (
        <Button onClick={onRequest}>{t("capabilities.lint.requestButton")}</Button>
      ) : null}
    </li>
  );
}

type Open =
  | { kind: "request"; finding: LintFinding }
  | { kind: "approve" | "reject"; waiver: LintWaiver }
  | undefined;

function openRequest(report: LintReport, finding: LintFinding): boolean {
  if (!report.canWaive || finding.severity !== "blocking" || !finding.waivable) return false;
  if (finding.waiverId != null) return false;
  return !(report.waivers ?? []).some(
    (w) =>
      w.status === "requested" &&
      w.binding &&
      w.ruleId === finding.ruleId &&
      w.location === finding.location &&
      w.contentSha256 === finding.contentSha256,
  );
}

/**
 * The content lint of a notebook's version (AN-071): every finding with what is wrong,
 * what to write instead and the path of a good example, as the sync stored it for the
 * version's content hash. A blocking finding refuses the promotion until a waiver lifts it:
 * a platform admin with the deploy right requests one for one rule at one location, with a
 * reason and an expiry of at most 90 days; another with the promotion right decides (never
 * the requester, the author or the deployer). The API decides; this page shows who could,
 * every refusal translated, and the version's history of the waivers. The reason and the
 * note are server-rendered Markdown, sanitised again in the browser (MarkdownHtml).
 *
 * The lint panel of a version: its findings with their fix, the history of its waivers,
 * and the steps the caller may take. Platform admins act; every reader sees the rest. */
export function LintPanel({
  capability,
  stem,
  file,
  version,
  access,
  userId,
}: Target & { access: CapabilityAccess; userId: string }) {
  const t = useT();
  const [open, setOpen] = useState<Open>(undefined);
  const lint = useQuery({
    ...lintQueryOptions(capability, stem, version.version),
    retry: false,
  });
  if (lint.isPending) return <Loading />;
  if (lint.isError) return <ErrorNotice error={lint.error} />;
  const report = lint.data;
  const findings = report.findings ?? [];
  const history = report.waivers ?? [];
  const pending = history.filter((waiver) => waiver.status === "requested" && waiver.binding);
  const target = { capability, stem, file, version };
  const heading = `lint-${String(version.version)}`;
  return (
    <section className={styles.gate} aria-labelledby={heading}>
      <h3 id={heading} className={styles.miniHeading}>
        {t("capabilities.lint.title")}
      </h3>
      <p className={styles.small}>
        {report.available
          ? t("capabilities.lint.counts", { blocking: report.blocking, warnings: report.warnings })
          : t("capabilities.lint.unavailable")}
      </p>
      {report.note === "bank_rules_unavailable" ? (
        <p className={styles.small}>{t("capabilities.lint.bankRulesUnavailable")}</p>
      ) : null}
      {findings.length === 0 ? null : (
        <ol className={styles.checks}>
          {findings.map((finding) => (
            <FindingEntry
              key={`${finding.contentSha256}:${finding.ruleId}:${finding.location}`}
              finding={finding}
              canRequest={access.manage && openRequest(report, finding)}
              onRequest={() => setOpen({ kind: "request", finding })}
            />
          ))}
        </ol>
      )}
      {history.length === 0 ? null : (
        <section aria-label={t("capabilities.lint.history")}>
          <h4 className={styles.miniHeading}>{t("capabilities.lint.history")}</h4>
          <ol className={styles.checks}>
            {history.map((waiver) => (
              <LintWaiverEntry key={waiver.id} waiver={waiver} />
            ))}
          </ol>
        </section>
      )}
      {access.manage
        ? pending.map((waiver) => {
            const blockers = decideBlockersOf(waiver.requestedBy, version, userId);
            return blockers.length === 0 ? (
              <div key={waiver.id} className={styles.toolbar}>
                <Button onClick={() => setOpen({ kind: "approve", waiver })}>
                  {t("capabilities.lint.approveButton", { rule: waiver.ruleId })}
                </Button>
                <Button onClick={() => setOpen({ kind: "reject", waiver })}>
                  {t("capabilities.lint.rejectButton", { rule: waiver.ruleId })}
                </Button>
              </div>
            ) : (
              <p key={waiver.id} className={styles.small} data-lint-blockers>
                {`${blockers.map((key) => t(key)).join(" ")} ${t("capabilities.waiver.whoCan")}`}
              </p>
            );
          })
        : null}
      {open?.kind === "request" ? (
        <RequestLintWaiverDialog
          {...target}
          finding={open.finding}
          onClose={() => setOpen(undefined)}
        />
      ) : null}
      {open !== undefined && open.kind !== "request" ? (
        <DecideLintWaiverDialog
          {...target}
          waiver={open.waiver}
          decision={open.kind}
          onClose={() => setOpen(undefined)}
        />
      ) : null}
    </section>
  );
}
