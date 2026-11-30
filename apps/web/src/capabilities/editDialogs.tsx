import { useQuery } from "@tanstack/react-query";
import { useState } from "react";

import { cleanJustification, justificationProblem, NOTE_MAX } from "../connectors/justification";
import { CheckboxField, JustificationField } from "../connectors/fields";
import { Dialog, NoteField } from "../flows/Dialog";
import { useT } from "../i18n";
import styles from "./Capabilities.module.css";
import {
  draftsQueryOptions,
  isStale,
  ownDraft,
  useDiscardDraft,
  useSubmitDraft,
  type NotebookDraft,
} from "./drafts";
import { ErrorNotice } from "./parts";
import type { NotebookAddress } from "./paths";

/**
 * The edit page's confirmations (NB-076, ADR 0022 E3, BD-001). Each names the draft's
 * head commit and content hash again; the dialogs read the draft afresh when they open,
 * because the person may have saved in the editor since the page read it. A stale draft
 * is refused by the API (`stale_draft`) and the dialog then shows the current files.
 */
interface DraftDialogProps {
  address: NotebookAddress;
  userId: string;
  /** The draft as the page shows it; replaced by the fresh read once it arrives. */
  draft: NotebookDraft;
  onClose: () => void;
  onDone: (result: NotebookDraft) => void;
}

/** The caller's draft, read again when a dialog opens. */
function useCurrentDraft({ address, userId, draft }: DraftDialogProps): NotebookDraft {
  const fresh = useQuery({
    ...draftsQueryOptions(address.capability, address.stem),
    refetchOnMount: "always",
  });
  return (fresh.data === undefined ? undefined : ownDraft(fresh.data, userId)) ?? draft;
}

export function ChangedFiles({ draft, label }: { draft: NotebookDraft; label: string }) {
  const t = useT();
  const paths = draft.changedPaths ?? [];
  if (paths.length === 0) return <p className={styles.small}>{t("capabilities.edit.noChanges")}</p>;
  return (
    <ul className={styles.changedFiles} aria-label={label}>
      {paths.map((path) => (
        <li key={path} className={styles.mono}>
          {path}
        </li>
      ))}
    </ul>
  );
}

/** The first call: an open draft becomes one commit and its versions are registered. */
export function SubmitDraftDialog(props: DraftDialogProps) {
  const t = useT();
  const { address, onClose, onDone } = props;
  const current = useCurrentDraft(props);
  const submit = useSubmitDraft();
  const [justification, setJustification] = useState("");
  const [note, setNote] = useState("");
  const [assisted, setAssisted] = useState(current.assistant?.enabled === true);
  const [touched, setTouched] = useState(false);
  return (
    <Dialog
      title={t("capabilities.editSubmit.title", {
        capability: t(`capability.${address.capability}`),
      })}
      description={t("capabilities.editSubmit.description")}
      submitLabel={t("capabilities.editSubmit.action")}
      pending={submit.isPending}
      onClose={onClose}
      onSubmit={() => {
        setTouched(true);
        if (justificationProblem(justification) !== undefined) return;
        submit.mutate(
          {
            ...address,
            body: {
              headCommitSha: current.headCommitSha,
              contentSha256: current.contentSha256,
              justification: cleanJustification(justification),
              assistedBy: assisted ? ["claude"] : [],
              note: note.trim(),
            },
          },
          { onSuccess: onDone },
        );
      }}
    >
      {submit.isError && isStale(submit.error) ? (
        <p role="alert" className={styles.notice}>
          {t("capabilities.editSubmit.stale")}
        </p>
      ) : null}
      <p className={styles.small}>{t("capabilities.editSubmit.files")}</p>
      <ChangedFiles draft={current} label={t("capabilities.edit.changedList")} />
      <JustificationField value={justification} onChange={setJustification} touched={touched} />
      <NoteField
        label={t("capabilities.dialog.noteOptional")}
        value={note}
        required={false}
        maxLength={NOTE_MAX}
        onChange={setNote}
      />
      <CheckboxField
        label={t("capabilities.editSubmit.assisted")}
        checked={assisted}
        onChange={setAssisted}
      />
      {submit.isError && !isStale(submit.error) ? <ErrorNotice error={submit.error} /> : null}
    </Dialog>
  );
}

/** The second call: the submitted draft's version of this notebook goes to TEST. */
export function DeployDraftDialog(props: DraftDialogProps & { file: string; version: number }) {
  const t = useT();
  const { address, draft, file, version, onClose, onDone } = props;
  const submit = useSubmitDraft();
  const [justification, setJustification] = useState("");
  const [note, setNote] = useState("");
  const [touched, setTouched] = useState(false);
  return (
    <Dialog
      title={t("capabilities.editDeploy.title", { file, version })}
      description={t("capabilities.editDeploy.description")}
      submitLabel={t("capabilities.editDeploy.action")}
      pending={submit.isPending}
      onClose={onClose}
      onSubmit={() => {
        setTouched(true);
        if (justificationProblem(justification) !== undefined) return;
        submit.mutate(
          {
            ...address,
            body: {
              headCommitSha: draft.headCommitSha,
              contentSha256: draft.contentSha256,
              justification: cleanJustification(justification),
              note: note.trim(),
            },
          },
          { onSuccess: onDone },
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
      {submit.isError ? <ErrorNotice error={submit.error} /> : null}
    </Dialog>
  );
}

export function DiscardDraftDialog(props: DraftDialogProps) {
  const t = useT();
  const { address, onClose, onDone } = props;
  const current = useCurrentDraft(props);
  const discard = useDiscardDraft();
  return (
    <Dialog
      title={t("capabilities.editDiscard.title", { branch: current.branch })}
      description={
        current.state === "open"
          ? t("capabilities.editDiscard.open")
          : t("capabilities.editDiscard.submitted")
      }
      submitLabel={t("capabilities.editDiscard.action")}
      pending={discard.isPending}
      danger
      onClose={onClose}
      onSubmit={() =>
        discard.mutate(
          {
            ...address,
            body: { headCommitSha: current.headCommitSha, contentSha256: current.contentSha256 },
          },
          { onSuccess: onDone },
        )
      }
    >
      {current.state === "open" ? (
        <ChangedFiles draft={current} label={t("capabilities.edit.changedList")} />
      ) : null}
      {discard.isError ? (
        isStale(discard.error) ? (
          <p role="alert" className={styles.notice}>
            {t("capabilities.editSubmit.stale")}
          </p>
        ) : (
          <ErrorNotice error={discard.error} />
        )
      ) : null}
    </Dialog>
  );
}
