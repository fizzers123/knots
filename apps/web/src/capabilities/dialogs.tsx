import { useState } from "react";

import { cleanJustification, justificationProblem, NOTE_MAX } from "../connectors/justification";
import { CheckboxField, JustificationField } from "../connectors/fields";
import { Dialog, NoteField } from "../flows/Dialog";
import { useT } from "../i18n";
import {
  NotebookPromotionRefusedError,
  useApproveNotebookOwner,
  useDeployNotebook,
  useMarkNotebookDegraded,
  usePromoteNotebook,
  useResumeSource,
  useRollbackNotebook,
  useStopSource,
  type NotebookGate,
  type NotebookVersion,
} from "./api";
import { ErrorNotice } from "./parts";
import type { CapabilityName } from "./paths";

/**
 * The confirmations of the notebook life cycle (NB-015, BD-001): every step names what
 * it acts on again (commit, hashes, versions), so a stale page changes nothing, and every
 * step but the degrade carries a justification. The API decides; a refusal is shown with
 * its translated reason, never the raw code alone.
 */
interface Target {
  capability: CapabilityName;
  stem: string;
  file: string;
}

interface VersionDialogProps extends Target {
  version: NotebookVersion;
  onClose: () => void;
}

export function DeployDialog({ capability, stem, file, version, onClose }: VersionDialogProps) {
  const t = useT();
  const deploy = useDeployNotebook();
  const [justification, setJustification] = useState("");
  const [note, setNote] = useState("");
  const [touched, setTouched] = useState(false);
  const valid = justificationProblem(justification) === undefined;
  return (
    <Dialog
      title={t("capabilities.deploy.title", { file, version: version.version })}
      description={t("capabilities.deploy.description")}
      submitLabel={t("capabilities.deploy.action")}
      pending={deploy.isPending}
      onClose={onClose}
      onSubmit={() => {
        setTouched(true);
        if (!valid) return;
        deploy.mutate(
          {
            capability,
            stem,
            version: version.version,
            body: {
              commitSha: version.commitSha,
              notebookSha256: version.notebookSha256,
              justification: cleanJustification(justification),
              note: note.trim(),
            },
          },
          { onSuccess: onClose },
        );
      }}
    >
      <JustificationField value={justification} onChange={setJustification} touched={touched} />
      <NoteField
        label={t("capabilities.dialog.noteOptional")}
        value={note}
        required={false}
        maxLength={NOTE_MAX}
        onChange={setNote}
      />
      {deploy.isError ? <ErrorNotice error={deploy.error} /> : null}
    </Dialog>
  );
}

export function OwnerApproveDialog({
  capability,
  stem,
  file,
  version,
  onClose,
}: VersionDialogProps) {
  const t = useT();
  const approve = useApproveNotebookOwner();
  const [justification, setJustification] = useState("");
  const [note, setNote] = useState("");
  const [reviewed, setReviewed] = useState(false);
  const [touched, setTouched] = useState(false);
  const valid = justificationProblem(justification) === undefined && reviewed;
  return (
    <Dialog
      title={t("capabilities.owner.title", { file, version: version.version })}
      description={t("capabilities.owner.description")}
      submitLabel={t("capabilities.owner.action")}
      pending={approve.isPending}
      canSubmit={reviewed}
      onClose={onClose}
      onSubmit={() => {
        setTouched(true);
        if (!valid) return;
        approve.mutate(
          {
            capability,
            stem,
            version: version.version,
            body: {
              notebookSha256: version.notebookSha256,
              ...(version.requestsSha256 == null ? {} : { requestsSha256: version.requestsSha256 }),
              ...(version.codeSha256 == null ? {} : { codeSha256: version.codeSha256 }),
              justification: cleanJustification(justification),
              note: note.trim(),
            },
          },
          { onSuccess: onClose },
        );
      }}
    >
      <JustificationField value={justification} onChange={setJustification} touched={touched} />
      <NoteField
        label={t("capabilities.dialog.noteOptional")}
        value={note}
        required={false}
        maxLength={NOTE_MAX}
        onChange={setNote}
      />
      <CheckboxField
        label={t("capabilities.owner.confirm")}
        checked={reviewed}
        onChange={setReviewed}
      />
      {approve.isError ? <ErrorNotice error={approve.error} /> : null}
    </Dialog>
  );
}

export function PromoteDialog({
  capability,
  stem,
  file,
  version,
  gate,
  onClose,
  onRefused,
}: VersionDialogProps & {
  gate: NotebookGate | undefined;
  onRefused: (gate: NotebookGate) => void;
}) {
  const t = useT();
  const promote = usePromoteNotebook();
  const [justification, setJustification] = useState("");
  const [note, setNote] = useState("");
  const [reviewed, setReviewed] = useState(false);
  const [missing, setMissing] = useState(false);
  const [touched, setTouched] = useState(false);
  const shadow = gate?.checks.find((check) => check.name === "shadow");
  const equivalence = gate?.checks.find((check) => check.name === "equivalence");
  const asksMissing = gate?.shadowKind === "read" && (shadow?.shadowMissing ?? 0) > 0;
  const valid =
    justificationProblem(justification) === undefined &&
    note.trim() !== "" &&
    reviewed &&
    (!asksMissing || missing);
  return (
    <Dialog
      title={t("capabilities.promote.title", { file, version: version.version })}
      description={t("capabilities.promote.description")}
      submitLabel={t("capabilities.promote.action")}
      pending={promote.isPending}
      canSubmit={reviewed && note.trim() !== "" && (!asksMissing || missing)}
      onClose={onClose}
      onSubmit={() => {
        setTouched(true);
        if (!valid || version.testSha256 == null) return;
        promote.mutate(
          {
            capability,
            stem,
            version: version.version,
            body: {
              commitSha: version.commitSha,
              notebookSha256: version.notebookSha256,
              testSha256: version.testSha256,
              ...(version.requestsSha256 == null ? {} : { requestsSha256: version.requestsSha256 }),
              reviewedShadowRunIds: shadow?.shadowRunIds ?? [],
              missingConfirmed: missing,
              ...(equivalence?.equivalenceRunId == null
                ? {}
                : { equivalenceRunId: equivalence.equivalenceRunId }),
              justification: cleanJustification(justification),
              restorePrevious: "allowed",
              note: note.trim(),
            },
          },
          {
            onSuccess: onClose,
            onError: (error) => {
              if (error instanceof NotebookPromotionRefusedError) onRefused(error.gate);
            },
          },
        );
      }}
    >
      <JustificationField value={justification} onChange={setJustification} touched={touched} />
      <NoteField
        label={t("capabilities.promote.note")}
        value={note}
        required
        maxLength={NOTE_MAX}
        onChange={setNote}
      />
      {asksMissing ? (
        <CheckboxField
          label={t("capabilities.promote.missing", { count: shadow?.shadowMissing ?? 0 })}
          checked={missing}
          onChange={setMissing}
        />
      ) : null}
      <CheckboxField
        label={t("capabilities.promote.confirm")}
        checked={reviewed}
        onChange={setReviewed}
      />
      {promote.isError ? <ErrorNotice error={promote.error} /> : null}
    </Dialog>
  );
}

export function DegradeDialog({ capability, stem, file, version, onClose }: VersionDialogProps) {
  const t = useT();
  const degrade = useMarkNotebookDegraded();
  const [reason, setReason] = useState("");
  return (
    <Dialog
      title={t("capabilities.degrade.title", { file, version: version.version })}
      description={t("capabilities.degrade.description")}
      submitLabel={t("capabilities.degrade.action")}
      pending={degrade.isPending}
      canSubmit={reason.trim() !== ""}
      danger
      onClose={onClose}
      onSubmit={() =>
        degrade.mutate(
          { capability, stem, version: version.version, body: { reason: reason.trim() } },
          { onSuccess: onClose },
        )
      }
    >
      <NoteField
        label={t("capabilities.degrade.reason")}
        value={reason}
        required
        maxLength={NOTE_MAX}
        onChange={setReason}
      />
      {degrade.isError ? <ErrorNotice error={degrade.error} /> : null}
    </Dialog>
  );
}

export function RollbackDialog({
  capability,
  stem,
  file,
  from,
  to,
  onClose,
}: Target & { from: number; to: number; onClose: () => void }) {
  const t = useT();
  const rollback = useRollbackNotebook();
  const [justification, setJustification] = useState("");
  const [touched, setTouched] = useState(false);
  return (
    <Dialog
      title={t("capabilities.rollback.title", { file, to })}
      description={t("capabilities.rollback.description", { from, to })}
      submitLabel={t("capabilities.rollback.action", { version: to })}
      pending={rollback.isPending}
      danger
      onClose={onClose}
      onSubmit={() => {
        setTouched(true);
        if (justificationProblem(justification) !== undefined) return;
        rollback.mutate(
          {
            capability,
            stem,
            body: {
              fromVersion: from,
              toVersion: to,
              justification: cleanJustification(justification),
            },
          },
          { onSuccess: onClose },
        );
      }}
    >
      <JustificationField value={justification} onChange={setJustification} touched={touched} />
      {rollback.isError ? <ErrorNotice error={rollback.error} /> : null}
    </Dialog>
  );
}

export function StopDialog({
  capability,
  sourceId,
  onClose,
}: {
  capability: CapabilityName;
  sourceId: string;
  onClose: () => void;
}) {
  const t = useT();
  const stop = useStopSource();
  const [justification, setJustification] = useState("");
  const [touched, setTouched] = useState(false);
  return (
    <Dialog
      title={t("capabilities.stop.title", { source: sourceId })}
      description={t("capabilities.stop.description")}
      submitLabel={t("capabilities.stop.action")}
      pending={stop.isPending}
      danger
      onClose={onClose}
      onSubmit={() => {
        setTouched(true);
        if (justificationProblem(justification) !== undefined) return;
        stop.mutate(
          { capability, sourceId, body: { justification: cleanJustification(justification) } },
          { onSuccess: onClose },
        );
      }}
    >
      <JustificationField value={justification} onChange={setJustification} touched={touched} />
      {stop.isError ? <ErrorNotice error={stop.error} /> : null}
    </Dialog>
  );
}

export function ResumeDialog({
  capability,
  sourceId,
  activationId,
  onClose,
}: {
  capability: CapabilityName;
  sourceId: string;
  activationId: string;
  onClose: () => void;
}) {
  const t = useT();
  const resume = useResumeSource();
  const [justification, setJustification] = useState("");
  const [touched, setTouched] = useState(false);
  return (
    <Dialog
      title={t("capabilities.resume.title", { source: sourceId })}
      description={t("capabilities.resume.description")}
      submitLabel={t("capabilities.resume.action")}
      pending={resume.isPending}
      onClose={onClose}
      onSubmit={() => {
        setTouched(true);
        if (justificationProblem(justification) !== undefined) return;
        resume.mutate(
          {
            capability,
            sourceId,
            body: {
              stopActivationId: activationId,
              justification: cleanJustification(justification),
            },
          },
          { onSuccess: onClose },
        );
      }}
    >
      <JustificationField value={justification} onChange={setJustification} touched={touched} />
      {resume.isError ? <ErrorNotice error={resume.error} /> : null}
    </Dialog>
  );
}
