import { useQuery } from "@tanstack/react-query";
import { useParams } from "@tanstack/react-router";
import { useState } from "react";

import type { SessionUser } from "../findings/sharedApi";
import { useT } from "../i18n";
import { Button, Chip, InAppLink, PageHeader, Window, buttonClassName } from "../ui";
import { notebookQueryOptions, type Notebook } from "./api";
import styles from "./Capabilities.module.css";
import {
  draftsQueryOptions,
  editorState,
  editorStatusQueryOptions,
  editorUrl,
  ownDraft,
  SUBMITTED_REFRESH_MS,
  useOpenDraft,
  versionOfNotebook,
  type AssistantStatus,
  type EditorState,
  type NotebookDraft,
} from "./drafts";
import {
  ChangedFiles,
  DeployDraftDialog,
  DiscardDraftDialog,
  SubmitDraftDialog,
} from "./editDialogs";
import { shortSha } from "./format";
import { kindOfStem } from "./legacy";
import { AccessGate, ErrorNotice, Loading, type CapabilityAccess } from "./parts";
import {
  capabilityHref,
  capabilityOf,
  capabilityRoutePaths,
  editHref,
  fileName,
  notebookHref,
  stemOf,
  type NotebookAddress,
} from "./paths";

type Translate = ReturnType<typeof useT>;

function crumbs(t: Translate, address: NotebookAddress) {
  return [
    { label: t("shell.nav.platform") },
    { label: t("capabilities.title"), href: capabilityRoutePaths.list },
    { label: t(`capability.${address.capability}`), href: capabilityHref(address.capability) },
    { label: address.stem, mono: true, href: notebookHref(address) },
    { label: t("capabilities.edit.crumb"), href: editHref(address) },
  ];
}

function changedLabel(t: Translate, draft: NotebookDraft): string {
  return t("capabilities.edit.changed", { count: (draft.changedPaths ?? []).length });
}

function AssistantChip({ assistant }: { assistant: AssistantStatus | undefined }) {
  const t = useT();
  return assistant?.enabled === true ? (
    <Chip tone="info">{t("capabilities.edit.assistant.on")}</Chip>
  ) : (
    <Chip>{t("capabilities.edit.assistant.off")}</Chip>
  );
}

/** Why Claude is off, or how to use it when it is on (ADR 0022 E5). */
export function AssistantLine({ assistant }: { assistant: AssistantStatus | undefined }) {
  const t = useT();
  if (assistant?.enabled === true) {
    return (
      <p className={styles.small} data-assistant="on">
        {t("capabilities.edit.assistant.onBody")}
        {assistant.organisationRestricted === true
          ? ` ${t("capabilities.edit.assistant.organisation")}`
          : null}
      </p>
    );
  }
  const reason = assistant?.offReason;
  return (
    <p className={styles.small} role="note" data-assistant="off">
      {t(
        reason == null
          ? "capabilities.edit.assistant.offReason.unknown"
          : `capabilities.edit.assistant.offReason.${reason}`,
      )}
    </p>
  );
}

/** "draft · draft/admin1/detection-2026-11-07 · based on commit 9e1d7b0 · 2 files changed". */
function DraftLine({ draft }: { draft: NotebookDraft }) {
  const t = useT();
  const assisted = draft.assistedBy ?? [];
  return (
    <>
      <Chip shape="box" mono dashed>
        {t(`capabilities.edit.chip.${draft.state}`)}
      </Chip>
      <span className={styles.mono}>{draft.branch}</span>
      <span className={styles.small}>
        {draft.state === "open"
          ? t("capabilities.edit.basedOn", { commit: shortSha(draft.headCommitSha) })
          : t("capabilities.edit.submittedAs", { commit: shortSha(draft.headCommitSha) })}
        {" · "}
        {changedLabel(t, draft)}
      </span>
      {draft.state === "open" ? <AssistantChip assistant={draft.assistant} /> : null}
      {assisted.map((assistant) => (
        <Chip key={assistant} tone="info" title={t("capabilities.version.assistedTitle")}>
          {t(`capabilities.version.assisted.${assistant}`)}
        </Chip>
      ))}
    </>
  );
}

function SealBanner() {
  const t = useT();
  return (
    <div className={styles.banner} role="note">
      <span className={styles.bannerIcon} aria-hidden="true">
        ⊡
      </span>
      <div>
        <p className={styles.bannerTitle}>{t("capabilities.edit.seal.title")}</p>
        <p>{t("capabilities.edit.seal.body")}</p>
      </div>
    </div>
  );
}

/** The capability's drafts, read only: branch, person, state and how much changed. */
function DraftsList({ drafts, title }: { drafts: readonly NotebookDraft[]; title: string }) {
  const t = useT();
  return (
    <Window id="notebook.drafts" title={title} icon="list">
      {drafts.length === 0 ? (
        <p className={styles.muted}>{t("capabilities.edit.noDrafts")}</p>
      ) : (
        <ul className={styles.draftList}>
          {drafts.map((draft) => (
            <li key={draft.branch}>
              {t("capabilities.edit.draftOf", {
                branch: draft.branch,
                user: draft.userId,
                state: t(`capabilities.edit.chip.${draft.state}`),
                changed: changedLabel(t, draft),
              })}
            </li>
          ))}
        </ul>
      )}
    </Window>
  );
}

const WINDOW_NOTE = "capabilities.edit.windowNote";

/** The editor is off on this installation, and the one-line how-to (FT-001). */
export function EditorOffNote() {
  const t = useT();
  return (
    <div className={styles.banner} role="note" data-editor="off">
      <span className={styles.bannerIcon} aria-hidden="true">
        ⊘
      </span>
      <div>
        <p className={styles.bannerTitle}>{t("capabilities.edit.editorOff.title")}</p>
        <p>{t("capabilities.edit.editorOff.body")}</p>
        <p className={styles.small}>{t("capabilities.edit.editorOff.howTo")}</p>
      </div>
    </div>
  );
}

/** No draft yet, or a draft whose editor folder is gone: open or reopen it. */
function OpenDraftWindow({
  address,
  reopen,
  editor,
}: {
  address: NotebookAddress;
  reopen: boolean;
  editor: EditorState;
}) {
  const t = useT();
  const open = useOpenDraft();
  return (
    <Window
      id="notebook.editor"
      title={t("capabilities.edit.window")}
      icon="code"
      note={t(WINDOW_NOTE)}
      initiallyActive
    >
      {editor === "off" ? <EditorOffNote /> : null}
      {reopen ? (
        <p className={styles.notice}>{t("capabilities.edit.noFolder")}</p>
      ) : (
        <div>
          <p className={styles.bannerTitle}>
            {t("capabilities.edit.none.title", {
              capability: t(`capability.${address.capability}`),
            })}
          </p>
          <p className={styles.small}>{t("capabilities.edit.none.body")}</p>
        </div>
      )}
      <div className={styles.toolbar}>
        <Button variant="primary" disabled={open.isPending} onClick={() => open.mutate(address)}>
          {reopen ? t("capabilities.edit.reopen") : t("capabilities.edit.open")}
        </Button>
      </div>
      {open.isError ? <ErrorNotice error={open.error} /> : null}
    </Window>
  );
}

/** The editor itself: the same-origin frame of the caller's own open draft. */
function EditorWindow({
  draft,
  url,
  onRefresh,
  refreshing,
}: {
  draft: NotebookDraft;
  url: string;
  onRefresh: () => void;
  refreshing: boolean;
}) {
  const t = useT();
  return (
    <Window
      id="notebook.editor"
      title={t("capabilities.edit.window")}
      icon="code"
      note={t(WINDOW_NOTE)}
      initiallyActive
      flush
      actions={
        <>
          <details
            className={styles.changedDetails}
            aria-label={t("capabilities.edit.changedList")}
          >
            <summary>{changedLabel(t, draft)}</summary>
            <ChangedFiles draft={draft} label={t("capabilities.edit.changedList")} />
          </details>
          <Button size="small" disabled={refreshing} onClick={onRefresh}>
            {t("capabilities.edit.refresh")}
          </Button>
          <AssistantLine assistant={draft.assistant} />
        </>
      }
    >
      <iframe
        className={styles.editorFrame}
        src={url}
        title={t("capabilities.edit.frameTitle", { branch: draft.branch })}
        referrerPolicy="same-origin"
        allow="clipboard-read 'self'; clipboard-write 'self'"
      />
    </Window>
  );
}

/** An open draft while the editor is off, or when the API could not say whether it runs. */
function NoEditorWindow({ editor, error }: { editor: "off" | "error"; error: unknown }) {
  const t = useT();
  return (
    <Window
      id="notebook.editor"
      title={t("capabilities.edit.window")}
      icon="code"
      note={t(WINDOW_NOTE)}
      initiallyActive
    >
      {editor === "off" ? <EditorOffNote /> : <ErrorNotice error={error} />}
    </Window>
  );
}

function testState(status: string | undefined): string {
  if (status === "draft" || status === undefined) return "capabilities.edit.test.running";
  if (status === "validated") return "capabilities.edit.test.passed";
  if (status === "invalid") return "capabilities.edit.test.failed";
  return "capabilities.edit.test.other";
}

/** A submitted draft: its versions are registered and their tests run (first call done). */
function SubmittedWindow({
  address,
  draft,
  notebook,
}: {
  address: NotebookAddress;
  draft: NotebookDraft;
  notebook: Notebook | undefined;
}) {
  const t = useT();
  const mine = versionOfNotebook(draft, address);
  const status = notebook?.versions?.find((v) => v.version === mine?.version)?.status;
  const others = (draft.versions ?? []).filter((ref) => ref !== mine);
  return (
    <Window
      id="notebook.submitted"
      title={t("capabilities.edit.submitted.title")}
      icon="history"
      initiallyActive
    >
      <p className={styles.small}>{t("capabilities.edit.submitted.body")}</p>
      {mine === undefined ? (
        <p className={styles.notice}>{t("capabilities.edit.submitted.unchanged")}</p>
      ) : (
        <p role="status" data-test-state={status ?? "draft"}>
          <InAppLink
            href={notebookHref(address, { view: "version", version: mine.version })}
            className={styles.link}
          >
            {t("capabilities.edit.submitted.version", { version: mine.version })}
          </InAppLink>
          {" · "}
          <strong>
            {t(testState(status), {
              status: status === undefined ? "" : t(`capabilities.status.${status}`),
            })}
          </strong>
        </p>
      )}
      {others.length === 0 ? null : (
        <>
          <p className={styles.small}>{t("capabilities.edit.submitted.others")}</p>
          <ul className={styles.draftList}>
            {others.map((ref) => (
              <li key={`${ref.notebookId}@${String(ref.version)}`} className={styles.mono}>
                {`${ref.notebookId} ${t("capabilities.version.other", { version: ref.version })}`}
              </li>
            ))}
          </ul>
        </>
      )}
    </Window>
  );
}

type DialogKind = "submit" | "deploy" | "discard";

const DEPLOY_WHY = "edit-deploy-why";

function Editing({
  address,
  user,
  drafts,
  refetch,
  refreshing,
}: {
  address: NotebookAddress;
  user: SessionUser;
  drafts: readonly NotebookDraft[];
  refetch: () => void;
  refreshing: boolean;
}) {
  const t = useT();
  const file = fileName(address.stem);
  const [dialog, setDialog] = useState<DialogKind | null>(null);
  const [done, setDone] = useState<NotebookDraft | undefined>(undefined);
  const mine = ownDraft(drafts, user.id);
  const others = drafts.filter((draft) => draft !== mine);
  const url = mine === undefined ? undefined : editorUrl(mine);
  const editorQuery = useQuery({ ...editorStatusQueryOptions, retry: false });
  const editor = editorState(editorQuery);
  const submittedVersion =
    mine?.state === "submitted" ? versionOfNotebook(mine, address) : undefined;
  const notebook = useQuery({
    ...notebookQueryOptions(address.capability, address.stem),
    enabled: submittedVersion !== undefined,
    refetchInterval: (query) => {
      const version = query.state.data?.versions?.find(
        (v) => v.version === submittedVersion?.version,
      );
      return version === undefined || version.status === "draft" ? SUBMITTED_REFRESH_MS : false;
    },
  });
  const status = notebook.data?.versions?.find(
    (v) => v.version === submittedVersion?.version,
  )?.status;
  const deployable = status === "validated";
  const close = () => setDialog(null);
  const finish = (result: NotebookDraft) => {
    setDialog(null);
    if (result.state === "in_test" || result.state === "discarded") setDone(result);
    else setDone(undefined);
  };
  const capability = t(`capability.${address.capability}`);
  const deployed = done?.state === "in_test" ? versionOfNotebook(done, address) : undefined;

  const actions =
    mine === undefined ? undefined : (
      <>
        {url === undefined || editor !== "on" ? null : (
          <a className={buttonClassName()} href={url} target="_blank" rel="noopener noreferrer">
            {t("capabilities.edit.ownTab")}
          </a>
        )}
        <Button onClick={() => setDialog("discard")}>{t("capabilities.edit.discard")}</Button>
        {mine.state === "open" ? (
          <Button variant="primary" onClick={() => setDialog("submit")}>
            {t("capabilities.edit.submit")}
          </Button>
        ) : submittedVersion !== undefined ? (
          <Button
            variant="primary"
            disabled={!deployable}
            aria-describedby={deployable ? undefined : DEPLOY_WHY}
            onClick={() => setDialog("deploy")}
          >
            {t("capabilities.edit.deploy")}
          </Button>
        ) : null}
      </>
    );

  return (
    <>
      <PageHeader
        breadcrumbs={crumbs(t, address)}
        chips={mine === undefined ? undefined : <DraftLine draft={mine} />}
        title={t("capabilities.edit.heading", { file })}
        actions={actions}
        description={t("capabilities.edit.intro", { capability })}
      />
      {done?.state === "discarded" ? (
        <p role="status" className={styles.notice}>
          {t("capabilities.edit.discarded", { branch: done.branch })}
        </p>
      ) : null}
      {done?.state === "in_test" ? (
        <p role="status" className={styles.notice}>
          {deployed === undefined
            ? null
            : `${t("capabilities.edit.inTest", { file, version: deployed.version })} `}
          <InAppLink href={notebookHref(address)} className={styles.link}>
            {t("capabilities.edit.openNotebook")}
          </InAppLink>
        </p>
      ) : null}
      <SealBanner />
      {mine === undefined ? (
        <OpenDraftWindow address={address} reopen={false} editor={editor} />
      ) : mine.state === "submitted" ? (
        <>
          <SubmittedWindow address={address} draft={mine} notebook={notebook.data} />
          {submittedVersion !== undefined && !deployable ? (
            <p id={DEPLOY_WHY} className={styles.small}>
              {t("capabilities.edit.deployWhy")}
            </p>
          ) : null}
        </>
      ) : url === undefined ? (
        <OpenDraftWindow address={address} reopen editor={editor} />
      ) : editor === "pending" ? (
        <Loading />
      ) : editor !== "on" ? (
        <NoEditorWindow editor={editor} error={editorQuery.error} />
      ) : (
        <>
          <EditorWindow draft={mine} url={url} onRefresh={refetch} refreshing={refreshing} />
          <p className={styles.smallScreenOnly}>{t("capabilities.edit.smallScreen")}</p>
        </>
      )}
      {others.length === 0 ? null : (
        <DraftsList drafts={others} title={t("capabilities.edit.otherDrafts", { capability })} />
      )}
      <p className={styles.footnote}>{t("capabilities.edit.footnote")}</p>
      {mine !== undefined && dialog === "submit" ? (
        <SubmitDraftDialog
          address={address}
          userId={user.id}
          draft={mine}
          onClose={close}
          onDone={finish}
        />
      ) : null}
      {mine !== undefined && dialog === "deploy" && submittedVersion !== undefined ? (
        <DeployDraftDialog
          address={address}
          userId={user.id}
          draft={mine}
          file={file}
          version={submittedVersion.version}
          onClose={close}
          onDone={finish}
        />
      ) : null}
      {mine !== undefined && dialog === "discard" ? (
        <DiscardDraftDialog
          address={address}
          userId={user.id}
          draft={mine}
          onClose={close}
          onDone={finish}
        />
      ) : null}
    </>
  );
}

function Edit({
  address,
  access,
  user,
}: {
  address: NotebookAddress;
  access: CapabilityAccess;
  user: SessionUser;
}) {
  const t = useT();
  const drafts = useQuery({
    ...draftsQueryOptions(address.capability, address.stem),
    retry: false,
  });
  const capability = t(`capability.${address.capability}`);
  const header = (
    <PageHeader
      breadcrumbs={crumbs(t, address)}
      title={t("capabilities.edit.heading", { file: fileName(address.stem) })}
    />
  );
  if (kindOfStem(address.stem) === undefined) {
    return (
      <>
        {header}
        <p role="alert" className={styles.notice}>
          {t("capabilities.error.notFound")}
        </p>
      </>
    );
  }
  if (drafts.isPending) {
    return (
      <>
        {header}
        <Loading />
      </>
    );
  }
  if (drafts.isError) {
    return (
      <>
        {header}
        <ErrorNotice error={drafts.error} />
      </>
    );
  }
  if (!access.manage) {
    return (
      <>
        {header}
        <p role="alert" className={styles.notice}>
          {t("capabilities.edit.forbidden")}
        </p>
        <DraftsList drafts={drafts.data} title={t("capabilities.edit.drafts", { capability })} />
      </>
    );
  }
  return (
    <Editing
      address={address}
      user={user}
      drafts={drafts.data}
      refetch={() => void drafts.refetch()}
      refreshing={drafts.isFetching}
    />
  );
}

/**
 * The edit page of a notebook (NB-076, ADR 0022 E2 and E3, mockup screen 8): the editor
 * (code-server, NB-073) in a same-origin frame inside one window, which opens over the page
 * like every window (□), or in its own tab. The draft line says which draft, what it is
 * based on and what changed. Submitting, deploying and discarding stay here, in KNOTS: the
 * editor never calls the life cycle. Only platform admins edit (they may author notebooks);
 * SOC leads and internal audit see the capability's drafts read only. The editor is off by
 * default (`KNOTS_EDITOR`): the API says so (FT-001), and the page then shows how to turn it
 * on in place of a frame that would only answer 502; drafts still open, submit and discard.
 */
export function EditPage() {
  const t = useT();
  const params: Record<string, unknown> = useParams({ strict: false });
  const capability = capabilityOf(params.capability);
  const stem = stemOf(params.stem);
  return (
    <div className={styles.page}>
      <AccessGate>
        {(access, user) =>
          capability === undefined || stem === undefined ? (
            <>
              <PageHeader title={t("capabilities.title")} />
              <p role="alert" className={styles.notice}>
                {t("capabilities.error.notFound")}
              </p>
            </>
          ) : (
            <Edit address={{ capability, stem }} access={access} user={user} />
          )
        }
      </AccessGate>
    </div>
  );
}
