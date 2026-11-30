import { useQuery } from "@tanstack/react-query";
import { useState } from "react";

import { MarkdownHtml } from "../activity/MarkdownHtml";
import { Dialog, NoteField } from "../flows/Dialog";
import { useLocale, useT } from "../i18n";
import { Button, Chip } from "../ui";
import {
  shadowWaiversQueryOptions,
  useDecideShadowWaiver,
  useRequestShadowWaiver,
  type NotebookVersion,
  type ShadowWaiver,
  type ShadowWaivers,
} from "./api";
import styles from "./Capabilities.module.css";
import { utcTime } from "./format";
import { ErrorNotice, Loading, refusalKey, type CapabilityAccess } from "./parts";
import type { CapabilityName } from "./paths";

/** The kinds whose read or request shadow may be waived; never Act, never a flow kind. */
export const WAIVER_KINDS: ReadonlySet<string> = new Set(["bronze_intake", "bronze_requests"]);
export const WAIVER_TEXT_MIN = 20;
export const WAIVER_TEXT_MAX = 2000;

export function waiverTextValid(text: string): boolean {
  const trimmed = text.trim();
  return trimmed.length >= WAIVER_TEXT_MIN && trimmed.length <= WAIVER_TEXT_MAX;
}

/** Why `userId` may not decide `waiver`, as catalog keys (the API checks it again). */
export function decideBlockers(
  waiver: ShadowWaiver,
  version: NotebookVersion,
  userId: string,
): string[] {
  return decideBlockersOf(waiver.requestedBy, version, userId);
}

/** The same for any waiver of the version (the lint waivers of AN-071 too). */
export function decideBlockersOf(
  requestedBy: string,
  version: NotebookVersion,
  userId: string,
): string[] {
  const blockers: string[] = [];
  if (requestedBy === userId) blockers.push("capabilities.refusal.own_waiver_request");
  if (version.author === userId) blockers.push("capabilities.refusal.own_commit");
  if (version.deployedBy === userId) blockers.push("capabilities.refusal.own_deployment");
  return blockers;
}

interface Target {
  capability: CapabilityName;
  stem: string;
  file: string;
  version: NotebookVersion;
}

function RequestWaiverDialog({
  capability,
  stem,
  file,
  version,
  waivers,
  onClose,
}: Target & { waivers: ShadowWaivers; onClose: () => void }) {
  const t = useT();
  const request = useRequestShadowWaiver();
  const [reason, setReason] = useState("");
  const endpoints = waivers.eligibility.endpoints;
  const prodVersion = waivers.eligibility.prodVersion;
  return (
    <Dialog
      title={t("capabilities.waiver.requestTitle", { file, version: version.version })}
      description={t("capabilities.waiver.requestDescription")}
      submitLabel={t("capabilities.waiver.requestAction")}
      pending={request.isPending}
      canSubmit={waiverTextValid(reason)}
      onClose={onClose}
      onSubmit={() => {
        if (!waiverTextValid(reason) || endpoints == null || prodVersion == null) return;
        request.mutate(
          {
            capability,
            stem,
            version: version.version,
            body: {
              reason: reason.trim(),
              prodVersion,
              prodEndpointSha256: endpoints.prodSha256,
              candidateEndpointSha256: endpoints.candidateSha256,
            },
          },
          { onSuccess: onClose },
        );
      }}
    >
      <NoteField
        label={t("capabilities.waiver.reason")}
        hint={t("capabilities.waiver.reasonHint")}
        value={reason}
        required
        maxLength={WAIVER_TEXT_MAX}
        onChange={setReason}
      />
      {request.isError ? <ErrorNotice error={request.error} /> : null}
    </Dialog>
  );
}

function DecideWaiverDialog({
  capability,
  stem,
  file,
  version,
  waiver,
  decision,
  onClose,
}: Target & { waiver: ShadowWaiver; decision: "approve" | "reject"; onClose: () => void }) {
  const t = useT();
  const decide = useDecideShadowWaiver();
  const [note, setNote] = useState("");
  return (
    <Dialog
      title={t(`capabilities.waiver.${decision}Title`, { file, version: version.version })}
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
export function WaiverEntry({ waiver }: { waiver: ShadowWaiver }) {
  const t = useT();
  const locale = useLocale();
  const now = new Date();
  return (
    <li data-waiver={waiver.id} data-status={waiver.status}>
      <p className={styles.small}>
        <Chip>{t(`capabilities.waiver.status.${waiver.status}`)}</Chip>{" "}
        {t("capabilities.waiver.requested", {
          who: waiver.requestedBy,
          when: utcTime(waiver.requestedAt, locale, now),
          prod: waiver.prodVersion,
        })}
        {" · "}
        {t(
          waiver.endpoints.apiRootChanged && waiver.endpoints.instanceChanged
            ? "capabilities.waiver.changed.both"
            : waiver.endpoints.apiRootChanged
              ? "capabilities.waiver.changed.apiRoot"
              : "capabilities.waiver.changed.instance",
        )}
        {waiver.binding === false ? ` · ${t("capabilities.waiver.notBinding")}` : null}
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

export function WaiverHistory({ waivers }: { waivers: readonly ShadowWaiver[] }) {
  const t = useT();
  if (waivers.length === 0) return null;
  return (
    <section aria-label={t("capabilities.waiver.history")}>
      <h4 className={styles.miniHeading}>{t("capabilities.waiver.history")}</h4>
      <ol className={styles.checks}>
        {waivers.map((waiver) => (
          <WaiverEntry key={waiver.id} waiver={waiver} />
        ))}
      </ol>
    </section>
  );
}

type Open = { kind: "request" } | { kind: "approve" | "reject"; waiver: ShadowWaiver } | undefined;

/**
 * The audited waiver of a Bronze version's read shadow (AN-048, ADR 0018 K7 amendment of
 * 2026-11-20). Only a Bronze intake or requests version in TEST whose endpoint (instance
 * URL or API root) differs from PROD's; a platform admin requests it with a reason, a
 * second one with the promotion right decides (never the requester, the author or the
 * deployer). The API decides; this page only shows who could, and every refusal with its
 * translated reason. The reason and the note are server-rendered Markdown, sanitised
 * again in the browser (MarkdownHtml). The history below is the version's: every request
 * and decision, from the waiver records.
 *
 * The waiver panel of a Bronze version in TEST: its history and the steps the caller may
 * take. Platform admins act; every reader sees the history. */
export function ShadowWaiverPanel({
  capability,
  stem,
  file,
  version,
  access,
  userId,
}: Target & { access: CapabilityAccess; userId: string }) {
  const t = useT();
  const [open, setOpen] = useState<Open>(undefined);
  const waivers = useQuery({
    ...shadowWaiversQueryOptions(capability, stem, version.version),
    retry: false,
  });
  if (waivers.isPending) return <Loading />;
  if (waivers.isError) return <ErrorNotice error={waivers.error} />;
  const data = waivers.data;
  const history = data.waivers ?? [];
  const pending = history.find(
    (waiver) => waiver.status === "requested" && waiver.binding !== false,
  );
  const approved = history.some(
    (waiver) => waiver.status === "approved" && waiver.binding === true,
  );
  const eligibility = data.eligibility;
  const canRequest = access.manage && eligibility.applicable && pending === undefined && !approved;
  const blockers = pending === undefined ? [] : decideBlockers(pending, version, userId);
  const target = { capability, stem, file, version };
  const why = eligibility.refusal == null ? undefined : refusalKey(eligibility.refusal);
  return (
    <section className={styles.gate} aria-labelledby={`waiver-${String(version.version)}`}>
      <h3 id={`waiver-${String(version.version)}`} className={styles.miniHeading}>
        {t("capabilities.waiver.title")}
      </h3>
      <p className={styles.small}>
        {eligibility.applicable
          ? t("capabilities.waiver.applicable")
          : why === undefined
            ? t("capabilities.waiver.notApplicable")
            : t(why)}
      </p>
      <WaiverHistory waivers={history} />
      {access.manage ? (
        <div className={styles.toolbar}>
          {canRequest ? (
            <Button onClick={() => setOpen({ kind: "request" })}>
              {t("capabilities.waiver.requestButton")}
            </Button>
          ) : null}
          {pending !== undefined && blockers.length === 0 ? (
            <>
              <Button onClick={() => setOpen({ kind: "approve", waiver: pending })}>
                {t("capabilities.waiver.approveButton")}
              </Button>
              <Button onClick={() => setOpen({ kind: "reject", waiver: pending })}>
                {t("capabilities.waiver.rejectButton")}
              </Button>
            </>
          ) : null}
        </div>
      ) : null}
      {access.manage && pending !== undefined && blockers.length > 0 ? (
        <p className={styles.small} data-waiver-blockers>
          {`${blockers.map((key) => t(key)).join(" ")} ${t("capabilities.waiver.whoCan")}`}
        </p>
      ) : null}
      {open?.kind === "request" ? (
        <RequestWaiverDialog {...target} waivers={data} onClose={() => setOpen(undefined)} />
      ) : null}
      {open !== undefined && open.kind !== "request" ? (
        <DecideWaiverDialog
          {...target}
          waiver={open.waiver}
          decision={open.kind}
          onClose={() => setOpen(undefined)}
        />
      ) : null}
    </section>
  );
}
