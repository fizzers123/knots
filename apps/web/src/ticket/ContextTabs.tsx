import type { ReactNode } from "react";

import { useT } from "../i18n";
import { visuallyHidden } from "../styles/classes";
import { Button, Tabs, Window, type TabItem } from "../ui";
import type { Tone } from "./format";
import type { JsonRecord } from "./json";
import { AccessPanel } from "./panels/AccessPanel";
import { EmailPanel } from "./panels/EmailPanel";
import { EndpointPanel } from "./panels/EndpointPanel";
import { IdentityPanel } from "./panels/IdentityPanel";
import { NetworkPanel } from "./panels/NetworkPanel";
import { OverviewPanel } from "./panels/OverviewPanel";
import { SandboxPanel } from "./panels/SandboxPanel";
import { VulnerabilitiesPanel } from "./panels/VulnerabilitiesPanel";
import { effectiveStatus, SectionFrame } from "./SectionFrame";
import { SlotBoundary } from "./slots";
import styles from "./TicketPage.module.css";
import { sectionCount } from "./tabs";
import {
  isTabId,
  type ConnectorStatus,
  type ContextSection,
  type SectionKind,
  type TabId,
  type Ticket,
} from "./types";

/** The DOM ids stay `ticket-tab-<tab>` and `ticket-panel-<tab>` (keys, links, tests). */
export const TAB_ID_PREFIX = "ticket";

/**
 * The stable id of the Context window's title heading (the kit's `titleId`), which other
 * features' tests look up (`src/inventory`).
 */
const CONTEXT_ANCHOR_ID = "ticket-context-heading";

const PANELS: Readonly<Record<SectionKind, (props: { data: JsonRecord }) => ReactNode>> = {
  endpoint: EndpointPanel,
  network: NetworkPanel,
  email: EmailPanel,
  sandbox: SandboxPanel,
  identity_risk: IdentityPanel,
  vulnerabilities: VulnerabilitiesPanel,
  access: AccessPanel,
};

const STATUS_MARK: Readonly<Record<string, { tone: Tone; key: string } | undefined>> = {
  degraded: { tone: "warning", key: "ticket.sectionStatus.degraded" },
  pending: { tone: "info", key: "ticket.sectionStatus.pending" },
  masked: { tone: "neutral", key: "ticket.cid.label" },
};

export interface ContextTabsProps {
  ticket: Ticket;
  sections: readonly ContextSection[] | undefined;
  connectors: readonly ConnectorStatus[] | undefined;
  /** The context request itself failed (every section is unknown). */
  failed: boolean;
  onRetry: () => void;
  /** The tabs this work item shows (`visibleTabs`); overview is always first. */
  tabs: readonly TabId[];
  selected: TabId;
  onSelect: (tab: TabId) => void;
}

/**
 * The "Context" window: the kit's WAI-ARIA tabs for the context sections (arrow keys,
 * Home and End move between tabs, selection follows focus, Tab moves into the panel).
 * Each section renders inside its own frame and error boundary, so one bad section never
 * breaks the others (NFR-12). A work item with only its details gets a "Details" window,
 * without a tab list. The count and the status mark of a tab keep the page's own words
 * ("(2 items)", "Degraded").
 */
export function ContextTabs(props: ContextTabsProps) {
  const { ticket, sections, connectors, failed, onRetry, tabs, onSelect } = props;
  const selected = tabs.includes(props.selected) ? props.selected : "overview";
  const t = useT();

  function statusOf(tab: TabId) {
    if (tab === "overview") return undefined;
    const section = sections?.find((s) => s.kind === tab);
    return section === undefined ? undefined : effectiveStatus(section, connectors);
  }

  const overview = (
    <OverviewPanel
      ticket={ticket}
      sections={sections}
      connectors={connectors}
      onOpenTab={(kind) => {
        onSelect(kind);
        document.getElementById(`${TAB_ID_PREFIX}-tab-${kind}`)?.focus();
      }}
    />
  );

  const onlyTheOverview = tabs.length === 1;
  if (onlyTheOverview) {
    return (
      <Window
        id="ticket.details"
        title={t("ticket.context.details")}
        icon="context"
        titleId={CONTEXT_ANCHOR_ID}
        initiallyActive
      >
        <div id={`${TAB_ID_PREFIX}-panel-overview`} className={styles.details}>
          <SlotBoundary fallback={<SectionBroken />}>{overview}</SlotBoundary>
        </div>
      </Window>
    );
  }

  const items: TabItem[] = tabs.map((tab, index) => {
    const mark = STATUS_MARK[statusOf(tab) ?? ""];
    const count =
      tab === "overview" ? undefined : sectionCount(sections?.find((s) => s.kind === tab));
    return {
      id: tab,
      label: t(`ticket.tab.${tab}`),
      ...(index < 9 ? { keyShortcuts: String(index + 1) } : {}),
      mark: (
        <>
          {count === undefined || count === 0 ? null : (
            <>
              {" "}
              <span className={styles.tabCount} aria-hidden="true">
                {count}
              </span>
              <span className={visuallyHidden}>{t("ticket.tab.count", { count })}</span>
            </>
          )}
          {mark === undefined ? null : (
            <span className={styles.tabMark} data-tone={mark.tone}>
              <span className={visuallyHidden}>{t(mark.key)}</span>
            </span>
          )}
        </>
      ),
      panel: (
        <div className={styles.panel}>
          <SlotBoundary fallback={<SectionBroken />}>
            {tab === "overview" ? (
              overview
            ) : failed ? (
              <ContextFailed onRetry={onRetry} />
            ) : sections === undefined ? (
              <p role="status" className={styles.muted}>
                {t("common.loading")}
              </p>
            ) : (
              <SectionPanel
                kind={tab}
                section={sections.find((s) => s.kind === tab)}
                connectors={connectors}
              />
            )}
          </SlotBoundary>
        </div>
      ),
    };
  });

  return (
    <Window
      id="ticket.context"
      title={t("ticket.context.title")}
      icon="context"
      note={t("ticket.context.keys", { last: Math.min(tabs.length, 9) })}
      titleId={CONTEXT_ANCHOR_ID}
      flush
      initiallyActive
    >
      <Tabs
        label={t("ticket.context.title")}
        inWindow
        idPrefix={TAB_ID_PREFIX}
        selected={selected}
        onSelect={(id) => {
          if (isTabId(id)) onSelect(id);
        }}
        tabs={items}
      />
    </Window>
  );
}

function SectionPanel({
  kind,
  section,
  connectors,
}: {
  kind: SectionKind;
  section: ContextSection | undefined;
  connectors: readonly ConnectorStatus[] | undefined;
}) {
  const Panel = PANELS[kind];
  return (
    <SectionFrame section={section} connectors={connectors}>
      <Panel data={section?.data ?? {}} />
    </SectionFrame>
  );
}

function ContextFailed({ onRetry }: { onRetry: () => void }) {
  const t = useT();
  return (
    <div className={styles.degraded} role="alert">
      <p>{t("ticket.context.error")}</p>
      <Button variant="primary" onClick={onRetry}>
        {t("common.retry")}
      </Button>
    </div>
  );
}

function SectionBroken() {
  const t = useT();
  return (
    <div className={styles.degraded} role="note">
      <p>{t("ticket.section.broken")}</p>
    </div>
  );
}
