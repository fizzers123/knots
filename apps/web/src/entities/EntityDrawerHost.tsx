import { Link, useNavigate, useRouterState } from "@tanstack/react-router";
import {
  useEffect,
  useId,
  useLayoutEffect,
  useRef,
  type KeyboardEvent,
  type Ref,
  type RefObject,
} from "react";

import { MAIN_ID } from "../shell/Layout";
import { routePaths } from "../shell/paths";
import { useT } from "../i18n";
import {
  bevelRaised,
  bevelWell,
  mono,
  titlebar,
  titlebarActive,
  windowFace,
} from "../styles/classes";
import { WindowIcon } from "../ui";
import { entityKeyOf, readHostState, withDrawer, type SearchRecord } from "./drawerState";
import styles from "./EntityDrawer.module.css";
import { EntityPanel } from "./EntityPanel";
import { overlayTarget, registerDrawerHost } from "./navigation";
import { useEntityName } from "./queries";
import { WorkItemPeek } from "./WorkItemPeek";

const ENTITY_PAGE_PREFIX = routePaths.entity.replace("$entityId", "");

export function useLocationSearch(): SearchRecord {
  const search: unknown = useRouterState({ select: (state) => state.location.search });
  return typeof search === "object" && search !== null ? (search as SearchRecord) : {};
}

/**
 * Remembers what opened the drawer and returns focus there when it closes. Layout
 * effects run before the panel moves focus to its title, so the opener is still active.
 */
function useReturnFocusToOpener(open: boolean, drawerRef: RefObject<HTMLElement | null>): void {
  const openerRef = useRef<HTMLElement | null>(null);
  const wasOpen = useRef(false);
  useLayoutEffect(() => {
    if (open && !wasOpen.current) {
      const active = document.activeElement;
      openerRef.current =
        active instanceof HTMLElement &&
        active !== document.body &&
        !drawerRef.current?.contains(active)
          ? active
          : null;
    } else if (!open && wasOpen.current) {
      const opener = openerRef.current;
      openerRef.current = null;
      if (opener?.isConnected === true) opener.focus();
      else document.getElementById(MAIN_ID)?.focus();
    }
    wasOpen.current = open;
  }, [open, drawerRef]);
}

/**
 * The overlay drawer. Mounted once inside the app frame, it shows the entity named by
 * `?entity=`, or the work item named by `?peek=` in the side peek (RD-011), on top of
 * whatever page is open, so the page, its tab and its scroll position stay. Escape (or the
 * close button) closes it and returns focus to what opened it; Back closes it too, because
 * opening it was a navigation. On the entity page no trail return shows, because the
 * entity page shows its own back link for the trail.
 */
export function EntityDrawerHost() {
  const navigate = useNavigate();
  const titleId = useId();
  const drawerRef = useRef<HTMLElement>(null);
  const state = readHostState(useLocationSearch());
  const { trail } = state;
  const open = state.kind !== "closed";
  const onEntityPage = useRouterState({
    select: (state) => state.location.pathname.startsWith(ENTITY_PAGE_PREFIX),
  });

  useEffect(() => registerDrawerHost(), []);
  useReturnFocusToOpener(open, drawerRef);

  if (state.kind === "closed") {
    return trail.length > 0 && !onEntityPage ? <TrailReturn trail={trail} /> : null;
  }

  const close = () => {
    void navigate({
      to: ".",
      search: (previous: SearchRecord) => withDrawer(previous, undefined),
      resetScroll: false,
    });
  };
  const onKeyDown = (event: KeyboardEvent<HTMLElement>) => {
    if (event.key === "Escape" && !event.defaultPrevented) {
      event.preventDefault();
      close();
    }
  };

  if (state.kind === "peek") {
    return (
      <PeekWindow
        windowRef={drawerRef}
        ticketId={state.ticketId}
        trail={trail}
        titleId={titleId}
        onClose={close}
        onKeyDown={onKeyDown}
      />
    );
  }
  const { entityId } = state;

  return (
    <aside
      ref={drawerRef}
      className={styles.drawer}
      aria-labelledby={titleId}
      onKeyDown={onKeyDown}
    >
      <EntityPanel
        entityId={entityId}
        mode="overlay"
        trail={trail}
        headingLevel={2}
        titleId={titleId}
        onClose={close}
      />
    </aside>
  );
}

interface PeekWindowProps {
  ticketId: string;
  trail: readonly string[];
  titleId: string;
  onClose: () => void;
  onKeyDown: (event: KeyboardEvent<HTMLElement>) => void;
  windowRef: Ref<HTMLElement>;
}

/**
 * The side peek as a Workstation window docked to the right: the green title bar of the
 * active window, then the work item in the well. A plain key typed in the peek stays in
 * the peek: the page underneath must not act on it (the ticket page's `a` assigns).
 */
function PeekWindow({ ticketId, trail, titleId, onClose, onKeyDown, windowRef }: PeekWindowProps) {
  const t = useT();
  const keepKeysInPeek = (event: KeyboardEvent<HTMLElement>) => {
    onKeyDown(event);
    const plain = !event.ctrlKey && !event.metaKey && !event.altKey && event.key.length === 1;
    if (plain) event.stopPropagation();
  };
  return (
    <aside
      ref={windowRef}
      className={`${windowFace} ${bevelRaised} ${styles.drawer} ${styles.peek}`}
      aria-labelledby={titleId}
      data-peek={ticketId}
      onKeyDown={keepKeysInPeek}
    >
      <div className={`${titlebar} ${titlebarActive} ${styles.peekBar}`}>
        <WindowIcon kind="list" className={styles.peekIcon} />
        <span className={styles.peekBarTitle}>{t("entities.peek.window")}</span>
        <span className={`${mono} ${styles.peekBarNote}`}>{ticketId}</span>
        <button
          type="button"
          className={styles.peekClose}
          onClick={onClose}
          aria-label={t("entities.peek.close")}
        >
          <svg aria-hidden="true" focusable="false" viewBox="0 0 16 16" width="10" height="10">
            <path d="M3 3l10 10M13 3L3 13" stroke="currentColor" strokeWidth="2" />
          </svg>
        </button>
      </div>
      <div className={`${bevelWell} ${styles.peekWell}`}>
        <WorkItemPeek ticketId={ticketId} trail={trail} titleId={titleId} />
      </div>
    </aside>
  );
}

/**
 * A page reached from the graph with a back stack but no open drawer (the provenance's
 * request ticket link): "Back to Rule #88 …" reopens the last entity of the trail over
 * this page, with the rest of the trail behind it.
 */
function TrailReturn({ trail }: { trail: readonly string[] }) {
  const t = useT();
  const previous = trail[trail.length - 1] ?? "";
  const name = useEntityName(previous) ?? entityKeyOf(previous);
  return (
    <nav className={styles.trailReturn} aria-label={t("entities.drawer.trail")}>
      <Link {...overlayTarget(previous, trail.slice(0, -1))} className={styles.trailLink}>
        <svg aria-hidden="true" viewBox="0 0 16 16" width="16" height="16">
          <path d="M10 3L5 8l5 5" stroke="currentColor" strokeWidth="2" fill="none" />
        </svg>
        {t("entities.drawer.back", { name })}
      </Link>
    </nav>
  );
}
