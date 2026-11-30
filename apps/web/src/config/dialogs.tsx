import { useQueryClient } from "@tanstack/react-query";
import type { ConfigDomainId, RestorePrevious } from "@vibesoar/contracts-ts";
import { useId, useState } from "react";

import { Dialog, NoteField } from "../flows/Dialog";
import { useT } from "../i18n";
import {
  gateQueryOptions,
  PromotionRefusedError,
  useApproveOwner,
  useDeployToTest,
  useMarkDegraded,
  usePromoteToProd,
  type AccessImpact,
  type ConfigVersion,
  type PromotionGate,
  type ShadowEvaluation,
} from "./api";
import styles from "./Config.module.css";
import { justificationProblem } from "./justification";
import { emergencyPossible, shadowTotals } from "./lifecycle";
import { ErrorNotice, FullHash, GateChecklist, JustificationField, ShortSha } from "./parts";

const NOTE_MAX = 2000;

function HashFacts({ version, impact }: { version: ConfigVersion; impact?: AccessImpact }) {
  const t = useT();
  return (
    <dl className={styles.facts}>
      <dt>{t("config.version.commit")}</dt>
      <dd>
        <FullHash value={version.commitSha} />
      </dd>
      <dt>{t("config.version.compiledHash")}</dt>
      <dd>
        <FullHash value={version.compiledSha256} />
      </dd>
      {impact !== undefined ? (
        <>
          <dt>{t("config.impact.hash")}</dt>
          <dd>
            <FullHash value={impact.reportSha256} />
          </dd>
        </>
      ) : null}
    </dl>
  );
}

function Checkbox({
  label,
  checked,
  onChange,
}: {
  label: string;
  checked: boolean;
  onChange: (checked: boolean) => void;
}) {
  const id = useId();
  return (
    <div className={styles.checkboxField}>
      <input
        id={id}
        type="checkbox"
        checked={checked}
        required
        onChange={(event) => onChange(event.target.checked)}
      />
      <label htmlFor={id}>{label}</label>
    </div>
  );
}

interface VersionDialogProps {
  domain: ConfigDomainId;
  version: ConfigVersion;
  onClose: () => void;
}

/**
 * The life-cycle dialogs of one version (ADR 0017 section 2): deploy to TEST with the
 * justification, the owner approval bound to the hashes it saw, promotion with the gate
 * checklist, the confirmations and `restorePrevious`, and marking PROD degraded. Each body
 * is validated with its generated zod schema (and the justification rule) before it is
 * sent; exactly the commit and hashes the dialog showed are sent back (CF-T15).
 */
export function DeployDialog({ domain, version, onClose }: VersionDialogProps) {
  const t = useT();
  const deploy = useDeployToTest();
  const [justification, setJustification] = useState("");
  const [note, setNote] = useState("");
  const commitSha = version.commitSha ?? "";
  const ready = commitSha !== "" && justificationProblem(justification) === undefined;
  return (
    <Dialog
      title={t("config.deploy.title", { version: version.version })}
      description={
        <>
          <p>{t("config.deploy.body")}</p>
          <HashFacts version={version} />
        </>
      }
      submitLabel={t("config.deploy.action")}
      pending={deploy.isPending}
      canSubmit={ready}
      onClose={onClose}
      onSubmit={() =>
        deploy.mutate(
          {
            domain,
            version: version.version,
            body: {
              commitSha,
              justification: justification.trim(),
              ...(note.trim() === "" ? {} : { note: note.trim() }),
            },
          },
          { onSuccess: onClose },
        )
      }
    >
      <JustificationField
        label={t("config.justification.label")}
        value={justification}
        onChange={setJustification}
        touched={justification !== ""}
      />
      <NoteField
        label={t("config.deploy.note")}
        hint={t("config.audited")}
        value={note}
        required={false}
        maxLength={NOTE_MAX}
        onChange={setNote}
      />
      {deploy.isError ? <ErrorNotice error={deploy.error} /> : null}
    </Dialog>
  );
}

/** The review binds to the report shown: a new report (after a refusal) unticks it. */
export function OwnerApproveDialog({
  domain,
  version,
  impact,
  onClose,
}: VersionDialogProps & { impact: AccessImpact }) {
  const t = useT();
  const approve = useApproveOwner();
  const [note, setNote] = useState("");
  const [reviewedHash, setReviewedHash] = useState<string | undefined>(undefined);
  const reviewed = reviewedHash === impact.reportSha256;
  const setReviewed = (checked: boolean) =>
    setReviewedHash(checked ? impact.reportSha256 : undefined);
  const gainers = [
    ...new Set(
      (impact.people ?? []).filter((p) => (p.gained ?? []).length > 0).map((p) => p.userId),
    ),
  ];
  return (
    <Dialog
      title={t("config.owner.title", { version: version.version })}
      description={
        <>
          <p>{t("config.owner.body")}</p>
          <p>
            {t("config.owner.gainers", {
              count: impact.totals.peopleGaining,
              people: gainers.join(", "),
            })}
          </p>
          <HashFacts version={version} impact={impact} />
        </>
      }
      submitLabel={t("config.owner.action")}
      pending={approve.isPending}
      canSubmit={reviewed && note.trim() !== ""}
      onClose={onClose}
      onSubmit={() =>
        approve.mutate(
          {
            domain,
            version: version.version,
            body: {
              compiledSha256: version.compiledSha256 ?? "",
              impactSha256: impact.reportSha256,
              note: note.trim(),
            },
          },
          { onSuccess: onClose },
        )
      }
    >
      <Checkbox label={t("config.owner.reviewed")} checked={reviewed} onChange={setReviewed} />
      <NoteField
        label={t("config.owner.note")}
        hint={t("config.audited")}
        value={note}
        required
        maxLength={NOTE_MAX}
        onChange={setNote}
      />
      {approve.isError ? <ErrorNotice error={approve.error} /> : null}
    </Dialog>
  );
}

/** When the gate refuses, the checklist shows its checks as the server evaluated them. */
export function PromoteDialog({
  domain,
  version,
  gate,
  impact,
  reviewedShadow,
  onClose,
}: VersionDialogProps & {
  gate: PromotionGate;
  impact: AccessImpact;
  /** The completed shadow evaluations against PROD that the page showed. */
  reviewedShadow: readonly ShadowEvaluation[];
}) {
  const t = useT();
  const queryClient = useQueryClient();
  const promote = usePromoteToProd();
  const restoreName = useId();
  const [hashes, setHashes] = useState(false);
  const [impactReviewedHash, setImpactReviewedHash] = useState<string | undefined>(undefined);
  const impactReviewed = impactReviewedHash === impact.reportSha256;
  const setImpactReviewed = (checked: boolean) =>
    setImpactReviewedHash(checked ? impact.reportSha256 : undefined);
  const [shadowReviewed, setShadowReviewed] = useState(false);
  const [emergency, setEmergency] = useState(false);
  const [restore, setRestore] = useState<RestorePrevious | undefined>(undefined);
  const [justification, setJustification] = useState("");
  const [note, setNote] = useState("");
  const totals = shadowTotals(reviewedShadow);
  const canEmergency = emergencyPossible(impact);
  const needsShadow = !(canEmergency && emergency);
  const ready =
    hashes &&
    impactReviewed &&
    (!needsShadow || shadowReviewed) &&
    restore !== undefined &&
    justificationProblem(justification) === undefined &&
    note.trim() !== "" &&
    version.commitSha != null &&
    version.compiledSha256 != null;
  return (
    <Dialog
      title={t("config.promote.title", { version: version.version })}
      description={
        <>
          <p>{t("config.promote.body")}</p>
          <HashFacts version={version} impact={impact} />
          <p>
            {t("config.promote.impact", {
              gaining: impact.totals.peopleGaining,
              losing: impact.totals.peopleLosing,
            })}
          </p>
          <p>
            {t("config.promote.shadow", {
              count: reviewedShadow.length,
              decisions: totals.decisions,
              same: totals.same,
              allowed: totals.newlyAllowed,
              denied: totals.newlyDenied,
            })}
          </p>
          <GateChecklist gate={gate} />
        </>
      }
      submitLabel={t("config.promote.action")}
      pending={promote.isPending}
      canSubmit={ready}
      onClose={onClose}
      onSubmit={() =>
        promote.mutate(
          {
            domain,
            version: version.version,
            body: {
              commitSha: version.commitSha ?? "",
              compiledSha256: version.compiledSha256 ?? "",
              impactSha256: impact.reportSha256,
              reviewedShadowEvaluationIds: needsShadow ? reviewedShadow.map((e) => e.id) : [],
              justification: justification.trim(),
              restorePrevious: restore ?? "blocked",
              emergency: canEmergency && emergency,
              note: note.trim(),
            },
          },
          {
            onSuccess: onClose,
            onError: (error) => {
              if (error instanceof PromotionRefusedError) {
                queryClient.setQueryData(
                  gateQueryOptions(domain, version.version).queryKey,
                  error.gate,
                );
              }
            },
          },
        )
      }
    >
      <Checkbox label={t("config.promote.confirmHashes")} checked={hashes} onChange={setHashes} />
      <Checkbox
        label={t("config.promote.confirmImpact")}
        checked={impactReviewed}
        onChange={setImpactReviewed}
      />
      {canEmergency ? (
        <Checkbox
          label={t("config.promote.emergency")}
          checked={emergency}
          onChange={setEmergency}
        />
      ) : null}
      {needsShadow ? (
        <Checkbox
          label={t("config.promote.confirmShadow", { count: reviewedShadow.length })}
          checked={shadowReviewed}
          onChange={setShadowReviewed}
        />
      ) : null}
      <fieldset className={styles.fieldset}>
        <legend>{t("config.promote.restore")}</legend>
        <p className={styles.muted}>{t("config.promote.restore.hint")}</p>
        <div className={styles.choices}>
          {(["allowed", "blocked"] as const).map((value) => (
            <label key={value} className={styles.choice}>
              <input
                type="radio"
                name={restoreName}
                value={value}
                checked={restore === value}
                required
                onChange={() => setRestore(value)}
              />
              <span>{t(`config.promote.restore.${value}`)}</span>
            </label>
          ))}
        </div>
      </fieldset>
      <JustificationField
        label={t("config.justification.label")}
        value={justification}
        onChange={setJustification}
        touched={justification !== ""}
      />
      <NoteField
        label={t("config.promote.note")}
        hint={t("config.audited")}
        value={note}
        required
        maxLength={NOTE_MAX}
        onChange={setNote}
      />
      {promote.isError ? <ErrorNotice error={promote.error} /> : null}
    </Dialog>
  );
}

export function DegradeDialog({ domain, version, onClose }: VersionDialogProps) {
  const t = useT();
  const degrade = useMarkDegraded();
  const [reason, setReason] = useState("");
  return (
    <Dialog
      title={t("config.degrade.title", { version: version.version })}
      description={
        <>
          <p>{t("config.degrade.body")}</p>
          <p>
            {t("config.version.commit")} <ShortSha sha={version.commitSha} />
          </p>
        </>
      }
      submitLabel={t("config.degrade.action")}
      pending={degrade.isPending}
      canSubmit={reason.trim() !== ""}
      danger
      onClose={onClose}
      onSubmit={() =>
        degrade.mutate(
          { domain, version: version.version, body: { reason: reason.trim() } },
          { onSuccess: onClose },
        )
      }
    >
      <NoteField
        label={t("config.degrade.reason")}
        hint={t("config.degrade.reason.hint")}
        value={reason}
        required
        maxLength={NOTE_MAX}
        onChange={setReason}
      />
      {degrade.isError ? <ErrorNotice error={degrade.error} /> : null}
    </Dialog>
  );
}
