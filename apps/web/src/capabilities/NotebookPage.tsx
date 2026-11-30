import { useQuery } from "@tanstack/react-query";
import { useParams, useSearch } from "@tanstack/react-router";
import { useState, type ReactNode } from "react";

import { ActionPage } from "../connectors/ActionPage";
import { ConnectorPage } from "../connectors/ConnectorPage";
import { EvidencePage } from "../connectors/EvidencePage";
import { VersionPage as ConnectorVersionPage } from "../connectors/VersionPage";
import { DiffPage } from "../flows/DiffPage";
import { FlowPage } from "../flows/FlowPage";
import { VersionPage as FlowVersionPage } from "../flows/VersionPage";
import type { SessionUser } from "../findings/sharedApi";
import { useT } from "../i18n";
import { ApiError } from "../shell/api";
import {
  Button,
  Chip,
  InAppLink,
  Layer,
  PageHeader,
  Warning,
  Window,
  buttonClassName,
} from "../ui";
import {
  capabilityQueryOptions,
  notebookQueryOptions,
  notebookVersionQueryOptions,
  type Notebook,
  type NotebookVersion,
} from "./api";
import styles from "./Capabilities.module.css";
import { actEntryOf } from "./CapabilityPage";
import { OwnerApproveDialog } from "./dialogs";
import { EmbedProvider, useEmbeddedTitle } from "./embed";
import { kindOfStem, useLegacyLookup, type Kind, type LegacyBinding } from "./legacy";
import {
  AccessGate,
  ErrorNotice,
  Loading,
  NotebookLink,
  VersionChips,
  type CapabilityAccess,
} from "./parts";
import {
  capabilityHref,
  capabilityOf,
  capabilityRoutePaths,
  editHref,
  fileName,
  notebookHref,
  stemOf,
  type CapabilityName,
  type NotebookAddress,
  type NotebookSearch,
} from "./paths";
import { newestFirst, VersionsWindow } from "./versions";
import { DiffView, EvidenceView } from "./views";
import {
  ActKindWindow,
  BronzeWindow,
  CellsWindow,
  KernelWindow,
  RequestsWindow,
  SourceWindow,
  TestsWindow,
  versionLabel,
} from "./windows";

const LAYER_OF: Readonly<Record<Kind, "bronze" | "silver" | "gold" | null>> = {
  bronze_intake: "bronze",
  bronze_requests: "bronze",
  silver: "silver",
  gold: "gold",
  decide: "gold",
  enrich: "gold",
  act: null,
};

const LONG_LIVED: ReadonlySet<Kind> = new Set(["bronze_intake", "bronze_requests", "gold"]);

function KindChip({ kind }: { kind: Kind }) {
  const t = useT();
  const layer = LAYER_OF[kind];
  const label = t(`capabilities.kind.${kind}`);
  return layer === null ? <Chip>{label}</Chip> : <Layer layer={layer} label={label} />;
}

function crumbs(t: (key: string) => string, address: NotebookAddress) {
  return [
    { label: t("shell.nav.platform") },
    { label: t("capabilities.title"), href: capabilityRoutePaths.list },
    { label: t(`capability.${address.capability}`), href: capabilityHref(address.capability) },
    { label: address.stem, mono: true, href: notebookHref(address) },
  ];
}

/** The twin of a Bronze notebook: the requests notebook of an intake and back. */
function twinOf(stem: string): string | undefined {
  const kind = kindOfStem(stem);
  if (kind === "bronze_intake") return `${stem}-requests`;
  if (kind === "bronze_requests") return stem.slice(0, -"-requests".length);
  return undefined;
}

function SealBanner({ kind }: { kind: Kind }) {
  const t = useT();
  if (kind !== "bronze_intake" && kind !== "bronze_requests") return null;
  return (
    <div className={styles.banner} role="note">
      <span className={styles.bannerIcon} aria-hidden="true">
        ⊡
      </span>
      <div>
        <p className={styles.bannerTitle}>{t("capabilities.seal.title")}</p>
        <p>
          {kind === "bronze_intake"
            ? t("capabilities.seal.intake")
            : t("capabilities.seal.requests")}
        </p>
      </div>
    </div>
  );
}

function LegacyLink({ binding, address }: { binding: LegacyBinding; address: NotebookAddress }) {
  const t = useT();
  return (
    <InAppLink
      href={notebookHref(address, {
        ...(binding.flow === undefined ? {} : { flow: binding.flow }),
        ...(binding.connector === undefined ? {} : { connector: binding.connector }),
        ...(binding.action === undefined ? {} : { action: binding.action }),
      })}
      className={styles.link}
    >
      {binding.flow === undefined
        ? t("capabilities.legacy.openConnector", { id: binding.connector ?? "" })
        : t("capabilities.legacy.openFlow", { id: binding.flow })}
    </InAppLink>
  );
}

function legacyBody(binding: LegacyBinding, search: NotebookSearch): ReactNode {
  const version = search.version;
  if (binding.flow !== undefined) {
    if (search.view === "diff") return <DiffPage flowId={binding.flow} />;
    if (version !== undefined) return <FlowVersionPage flowId={binding.flow} version={version} />;
    return <FlowPage flowId={binding.flow} />;
  }
  const connector = binding.connector ?? "";
  if (search.view === "action" && binding.action !== undefined) {
    return <ActionPage connectorId={connector} actionId={binding.action} />;
  }
  if (search.view === "evidence" && version !== undefined) {
    return <EvidencePage connectorId={connector} version={version} />;
  }
  if (version !== undefined)
    return <ConnectorVersionPage connectorId={connector} version={version} />;
  if (binding.action !== undefined) {
    return <ActionPage connectorId={connector} actionId={binding.action} />;
  }
  return <ConnectorPage connectorId={connector} />;
}

function LegacyNotebook({
  address,
  kind,
  binding,
  search,
  native,
}: {
  address: NotebookAddress;
  kind: Kind;
  binding: LegacyBinding;
  search: NotebookSearch;
  native: Notebook | undefined;
}) {
  const t = useT();
  const deep =
    search.version !== undefined || search.view !== undefined || binding.action !== undefined;
  const { title, value } = useEmbeddedTitle(fileName(address.stem), false);
  const continues =
    binding.flow === undefined
      ? t("capabilities.legacy.continuesConnector", { id: binding.connector ?? "" })
      : t("capabilities.legacy.continuesFlow", { id: binding.flow });
  return (
    <>
      <PageHeader
        breadcrumbs={crumbs(t, address)}
        chips={
          <>
            <KindChip kind={kind} />
            <span className={styles.small}>{continues}</span>
          </>
        }
        title={title}
        actions={
          native === undefined ? undefined : (
            <InAppLink href={notebookHref(address)} className={buttonClassName()}>
              {t("capabilities.legacy.openNative")}
            </InAppLink>
          )
        }
        description={t("capabilities.legacy.intro")}
      />
      <SealBanner kind={kind} />
      <EmbedProvider value={value}>
        {deep ? (
          <div className={styles.legacy}>{legacyBody(binding, search)}</div>
        ) : (
          <Window
            id="notebook.legacy"
            title={continues}
            icon="history"
            note={t("capabilities.legacy.note")}
            initiallyActive
          >
            <div className={styles.legacy}>{legacyBody(binding, search)}</div>
          </Window>
        )}
      </EmbedProvider>
    </>
  );
}

function selectedVersion(
  notebook: Notebook,
  wanted: number | undefined,
): NotebookVersion | undefined {
  const versions = newestFirst(notebook);
  if (wanted !== undefined) return versions.find((v) => v.version === wanted);
  return (
    versions.find((v) => v.environment === "PROD") ??
    versions.find((v) => v.environment === "TEST") ??
    versions[0]
  );
}

function NativeHeader({
  address,
  notebook,
  kind,
  search,
  binding,
  emits,
  access,
}: {
  address: NotebookAddress;
  notebook: Notebook;
  kind: Kind;
  search: NotebookSearch;
  binding: LegacyBinding | undefined;
  emits: ReactNode;
  access: CapabilityAccess;
}) {
  const t = useT();
  const file = fileName(address.stem);
  const twin = twinOf(address.stem);
  const title =
    search.view === "evidence" && search.version !== undefined
      ? t("capabilities.evidence.heading", { file, version: search.version })
      : search.view === "diff"
        ? t("capabilities.diff.heading", { file })
        : search.version !== undefined
          ? t("capabilities.version.heading", { file, version: search.version })
          : file;
  return (
    <PageHeader
      breadcrumbs={crumbs(t, address)}
      chips={
        <>
          <KindChip kind={kind} />
          <VersionChips prod={notebook.prodVersion} test={notebook.testVersion} />
          {notebook.stopped === true ? <Warning>{t("capabilities.stopped")}</Warning> : null}
          {notebook.versions?.some((v) => v.status === "degraded") === true ? (
            <Warning>{t("capabilities.status.degraded")}</Warning>
          ) : null}
          {notebook.sourceId == null ? null : <Chip mono>{notebook.sourceId}</Chip>}
          {twin === undefined ? null : (
            <span className={styles.small}>
              {t(
                kind === "bronze_intake"
                  ? "capabilities.twin.requests"
                  : "capabilities.twin.intake",
              )}{" "}
              <NotebookLink id={`${address.capability}/${twin}`} />
            </span>
          )}
        </>
      }
      title={title}
      actions={
        <>
          {notebook.prodVersion != null && notebook.testVersion != null ? (
            <InAppLink
              href={notebookHref(address, {
                view: "diff",
                from: notebook.prodVersion,
                to: notebook.testVersion,
              })}
              className={buttonClassName()}
            >
              {t("capabilities.diff.prodTest")}
            </InAppLink>
          ) : null}
          {access.manage ? (
            <InAppLink href={editHref(address)} className={buttonClassName("primary")}>
              {t("capabilities.edit.button")}
            </InAppLink>
          ) : null}
        </>
      }
      description={
        <>
          <span className={styles.mono}>{notebook.path}</span>
          {notebook.description === undefined || notebook.description === "" ? null : (
            <> · {notebook.description}</>
          )}
          {emits}
          {binding === undefined ? null : (
            <>
              {" · "}
              <LegacyLink binding={binding} address={address} />
            </>
          )}
        </>
      }
    />
  );
}

function NativeNotebook({
  address,
  notebook,
  kind,
  search,
  access,
  user,
}: {
  address: NotebookAddress;
  notebook: Notebook;
  kind: Kind;
  search: NotebookSearch;
  access: CapabilityAccess;
  user: SessionUser;
}) {
  const t = useT();
  const { capability, stem } = address;
  const selected = selectedVersion(notebook, search.version);
  const detail = useQuery({
    ...notebookVersionQueryOptions(capability, stem, selected?.version ?? 1),
    enabled: selected !== undefined && search.view !== "evidence" && search.view !== "diff",
    retry: false,
  });
  const page = useQuery({ ...capabilityQueryOptions(capability), enabled: kind === "act" });
  const act = actEntryOf(page.data, notebook.id);
  const binding: LegacyBinding | undefined =
    notebook.legacyFlowId != null
      ? { flow: notebook.legacyFlowId }
      : notebook.legacyConnectorId != null
        ? {
            connector: notebook.legacyConnectorId,
            ...(notebook.actionId == null ? {} : { action: notebook.actionId }),
          }
        : undefined;
  const meta = detail.data?.meta;
  const outputs = meta?.outputs ?? [];
  const inputs = (meta?.inputs ?? []).map((input) => input.dataset);
  const emits =
    outputs.length + inputs.length === 0 ? null : (
      <>
        {inputs.length === 0 ? null : (
          <> · {t("capabilities.page.reads", { datasets: inputs.join(", ") })}</>
        )}
        {outputs.length === 0 ? null : (
          <> · {t("capabilities.page.emits", { datasets: outputs.join(", ") })}</>
        )}
      </>
    );
  const header = (
    <NativeHeader
      address={address}
      notebook={notebook}
      kind={kind}
      search={search}
      binding={binding}
      emits={emits}
      access={access}
    />
  );
  if (search.view === "evidence" && search.version !== undefined) {
    return (
      <>
        {header}
        {access.evidence ? (
          <EvidenceView capability={capability} stem={stem} version={search.version} />
        ) : (
          <p role="alert" className={styles.notice}>
            {t("capabilities.evidence.forbidden")}
          </p>
        )}
      </>
    );
  }
  if (search.view === "diff") {
    return (
      <>
        {header}
        <DiffView
          capability={capability}
          stem={stem}
          notebook={notebook}
          from={search.from}
          to={search.to}
        />
      </>
    );
  }
  return (
    <>
      {header}
      <SealBanner kind={kind} />
      <div className={styles.notebookGrid}>
        <div className={styles.mainColumn}>
          {selected === undefined ? (
            <p className={styles.muted}>{t("capabilities.versions.none")}</p>
          ) : detail.isPending ? (
            <Loading />
          ) : detail.isError ? (
            <ErrorNotice error={detail.error} />
          ) : (
            <>
              <RequestsWindow meta={detail.data.meta} />
              <CellsWindow detail={detail.data} label={versionLabel(t, detail.data.version)} />
              <TestsWindow detail={detail.data} />
            </>
          )}
          {act === undefined ? null : <ActKindWindow entry={act} />}
        </div>
        <div className={styles.sideColumn}>
          <VersionsWindow
            capability={capability}
            stem={stem}
            notebook={notebook}
            access={access}
            userId={user.id}
          />
          {LONG_LIVED.has(kind) ? <KernelWindow capability={capability} stem={stem} /> : null}
          {kind === "bronze_intake" && notebook.sourceId != null ? (
            <BronzeWindow sourceId={notebook.sourceId} />
          ) : null}
          {(kind === "bronze_intake" || kind === "bronze_requests" || kind === "act") &&
          notebook.sourceId != null ? (
            <SourceWindow
              capability={capability}
              notebook={notebook}
              access={access}
              userId={user.id}
            />
          ) : null}
        </div>
      </div>
    </>
  );
}

/** An approver of the owner team reviews one version under owner approval (ADR 0018 K5). */
function OwnerReview({ address, search }: { address: NotebookAddress; search: NotebookSearch }) {
  const t = useT();
  const [open, setOpen] = useState(false);
  const version = search.version;
  const detail = useQuery({
    ...notebookVersionQueryOptions(address.capability, address.stem, version ?? 1),
    enabled: version !== undefined,
    retry: false,
  });
  const file = fileName(address.stem);
  return (
    <>
      <PageHeader
        breadcrumbs={crumbs(t, address)}
        title={version === undefined ? file : t("capabilities.version.heading", { file, version })}
        description={t("capabilities.owner.reviewOnly")}
      />
      {version === undefined ? (
        <p role="alert" className={styles.notice}>
          {t("capabilities.forbidden")}
        </p>
      ) : detail.isPending ? (
        <Loading />
      ) : detail.isError ? (
        <ErrorNotice error={detail.error} />
      ) : (
        <>
          <div className={styles.toolbar}>
            {detail.data.version.status === "in_test" ? (
              <Button variant="primary" onClick={() => setOpen(true)}>
                {t("capabilities.owner.button")}
              </Button>
            ) : null}
          </div>
          <RequestsWindow meta={detail.data.meta} />
          <CellsWindow detail={detail.data} label={versionLabel(t, detail.data.version)} />
          <TestsWindow detail={detail.data} />
          {open ? (
            <OwnerApproveDialog
              capability={address.capability}
              stem={address.stem}
              file={file}
              version={detail.data.version}
              onClose={() => setOpen(false)}
            />
          ) : null}
        </>
      )}
    </>
  );
}

/** The flow kinds keep a moved flow's history in the notebook's list (ND13). */
const FLOW_KINDS: ReadonlySet<Kind> = new Set<Kind>(["silver", "gold", "decide", "enrich"]);

/**
 * Whether `number` is a version of the notebook itself (registered from `capabilities/`),
 * not of the flow or connector it continues. A flow kind's history has no manifest hash;
 * a request notebook's chain holds only its own versions (NB-015).
 */
function ownVersion(notebook: Notebook, kind: Kind, number: number | undefined): boolean {
  if (number === undefined) return false;
  const found = notebook.versions?.find((v) => v.version === number);
  if (found === undefined) return false;
  return !FLOW_KINDS.has(kind) || found.manifestSha256 != null;
}

/**
 * After the cut-over (NB-060) a version, a diff or the evidence of the notebook's own
 * versions opens on the notebook page even from an old URL (`?flow=`, `?connector=`): the
 * flow and connector pages read `flows/` and `connectors/` and cannot show or promote
 * them. The flow or connector overview and its actions keep the old page.
 */
function opensNative(notebook: Notebook, kind: Kind, search: NotebookSearch): boolean {
  if (search.view === "action") return false;
  if (search.view === "diff") {
    return ownVersion(notebook, kind, search.from) && ownVersion(notebook, kind, search.to);
  }
  return ownVersion(notebook, kind, search.version);
}

function notFound(error: unknown): boolean {
  return error instanceof ApiError && error.status === 404;
}

function Detail({
  address,
  search,
  access,
  user,
}: {
  address: NotebookAddress;
  search: NotebookSearch;
  access: CapabilityAccess;
  user: SessionUser;
}) {
  const t = useT();
  const kind = kindOfStem(address.stem);
  const reviewer = !access.read && access.approveOwner;
  const given: LegacyBinding | undefined =
    search.flow !== undefined
      ? { flow: search.flow }
      : search.connector !== undefined
        ? {
            connector: search.connector,
            ...(search.action === undefined ? {} : { action: search.action }),
          }
        : undefined;
  const native = useQuery({
    ...notebookQueryOptions(address.capability, address.stem),
    enabled: kind !== undefined && access.read,
    retry: false,
  });
  const lookup = useLegacyLookup(
    address,
    kind !== undefined && given === undefined && native.isError && notFound(native.error),
  );
  if (kind === undefined) {
    return (
      <>
        <PageHeader breadcrumbs={crumbs(t, address)} title={fileName(address.stem)} />
        <p role="alert" className={styles.notice}>
          {t("capabilities.error.notFound")}
        </p>
      </>
    );
  }
  if (reviewer && given === undefined) return <OwnerReview address={address} search={search} />;
  if (given !== undefined && native.data !== undefined && opensNative(native.data, kind, search)) {
    return (
      <NativeNotebook
        address={address}
        notebook={native.data}
        kind={kind}
        search={search}
        access={access}
        user={user}
      />
    );
  }
  if (given !== undefined && access.read && native.isPending) return <Loading />;
  const binding = given ?? lookup.binding;
  if (binding !== undefined) {
    return (
      <LegacyNotebook
        address={address}
        kind={kind}
        binding={binding}
        search={search}
        native={native.data}
      />
    );
  }
  if (native.data !== undefined) {
    return (
      <NativeNotebook
        address={address}
        notebook={native.data}
        kind={kind}
        search={search}
        access={access}
        user={user}
      />
    );
  }
  if ((native.isPending && access.read) || lookup.pending) return <Loading />;
  return (
    <>
      <PageHeader breadcrumbs={crumbs(t, address)} title={fileName(address.stem)} />
      {native.isError && !notFound(native.error) ? (
        <ErrorNotice error={native.error} />
      ) : (
        <p role="alert" className={styles.notice}>
          {t("capabilities.notebook.noVersions")}
        </p>
      )}
    </>
  );
}

/**
 * One notebook (NB-070, ADR 0021 sections 3 to 8, mockup screen 7): its layer, declared
 * requests, cells read only, versions with their gates, tests, kernel, source stop and
 * evidence. Until the cut-over (NB-060) a notebook may continue a flow or a connector
 * definition (ND13); its life cycle is then still theirs, and the page shows it inside
 * itself, with the names reviewers and the e2e specs know ("Promotion checklist",
 * "Deploy to TEST", "Scenario tests").
 */
export function NotebookPage() {
  const t = useT();
  const params: Record<string, unknown> = useParams({ strict: false });
  const search: NotebookSearch = useSearch({ strict: false });
  const capability: CapabilityName | undefined = capabilityOf(params.capability);
  const stem = stemOf(params.stem);
  return (
    <div className={styles.page}>
      <AccessGate allow={(access) => access.approveOwner}>
        {(access, user) =>
          capability === undefined || stem === undefined ? (
            <>
              <PageHeader title={t("capabilities.title")} />
              <p role="alert" className={styles.notice}>
                {t("capabilities.error.notFound")}
              </p>
            </>
          ) : (
            <Detail address={{ capability, stem }} search={search} access={access} user={user} />
          )
        }
      </AccessGate>
    </div>
  );
}
