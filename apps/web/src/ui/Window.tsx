import {
  useCallback,
  useEffect,
  useId,
  useLayoutEffect,
  useRef,
  useSyncExternalStore,
  type KeyboardEvent,
  type ReactNode,
} from "react";

import { useT } from "../i18n";
import { bevelRaised, bevelWell, titlebar, titlebarActive, windowFace } from "../styles/classes";
import { ControlGlyph, WindowIcon, type WindowIconKind } from "./icons";
import styles from "./Window.module.css";
import { useWindowGroup } from "./windowGroup";
import { useWindowFlags } from "./windowState";

export type WindowControl = "collapse" | "open";

export interface WindowProps {
  /**
   * Stable id, the key of the remembered state: lower case, dots and dashes, for example
   * `home.reporting-clocks`. Never put a work item id or any record value in it (NFR-07).
   */
  id: string;
  /** The window title, already translated. Also names the section and the controls. */
  title: string;
  /** The title heading's id, when a caller needs a stable one (`ticket-context-heading`). */
  titleId?: string;
  /**
   * The id of another element that names the section instead of the title, for example a
   * wizard's current step heading inside the window. The controls keep the title's name.
   */
  labelledBy?: string;
  icon: WindowIconKind;
  /** A short note at the right of the title bar ("sorted by SLA deadline"). */
  note?: ReactNode;
  /** The controls shown; `collapse` and `open` by default. Pass `[]` for none. */
  controls?: readonly WindowControl[];
  /** Adds the `×` control. Only Home's side windows may be hidden (ADR 0020 U2). */
  hideable?: boolean;
  /** Called after the window was hidden, to move focus (e.g. to "Show hidden windows"). */
  onHide?: () => void;
  /** Buttons for the window: in a toolbar row at the top of the well (default) or the bar. */
  actions?: ReactNode;
  actionsPlacement?: "toolbar" | "titlebar";
  /** The title's heading level; 2 by default, 3 for a window inside a window. */
  headingLevel?: 2 | 3 | 4;
  /** Starts as the page's active window when no other window is active yet. */
  initiallyActive?: boolean;
  /** No padding in the well, for content that brings its own (a strip, a full-bleed table). */
  flush?: boolean;
  className?: string;
  children?: ReactNode;
}

const DEFAULT_CONTROLS: readonly WindowControl[] = ["collapse", "open"];

/** Where "over the main area" is: the closest `main`, else the viewport. */
function measureArea(section: HTMLElement): void {
  const main = section.parentElement?.closest("main");
  const rect = main?.getBoundingClientRect();
  const top = Math.max(rect?.top ?? 0, 0);
  const left = Math.max(rect?.left ?? 0, 0);
  const bottom = Math.min(rect?.bottom ?? window.innerHeight, window.innerHeight);
  const right = Math.min(rect?.right ?? window.innerWidth, window.innerWidth);
  section.style.setProperty("--ui-area-top", `${String(top)}px`);
  section.style.setProperty("--ui-area-left", `${String(left)}px`);
  section.style.setProperty("--ui-area-width", `${String(Math.max(right - left, 0))}px`);
  section.style.setProperty("--ui-area-height", `${String(Math.max(bottom - top, 0))}px`);
}

/**
 * A Workstation window (ADR 0020 U1, U2): a bevelled frame, a 22 px title bar with the
 * icon of its kind, a bold title, an optional note and the window controls, and the content
 * in a sunken well. It renders a `section` labelled by its title.
 *
 * - Active: the window that holds focus or was clicked last has the solid green bar; one
 *   per page (windowGroup.tsx).
 * - `_` collapses the window to its title bar (aria-expanded on the control).
 * - `□` opens it over the main area (aria-pressed); focus stays on the control, now
 *   "Restore …"; Escape restores and keeps focus there.
 * - `×` hides it, only when the caller passes `hideable` (Home's side windows only).
 * Collapsed and hidden are remembered per window id (windowState.ts); open-over-the-page
 * is not.
 */
export function Window({
  id,
  title,
  titleId: titleIdProp,
  labelledBy,
  icon,
  note,
  controls = DEFAULT_CONTROLS,
  hideable = false,
  onHide,
  actions,
  actionsPlacement = "toolbar",
  headingLevel = 2,
  initiallyActive = false,
  flush = false,
  className,
  children,
}: WindowProps) {
  const t = useT();
  const key = useId();
  const titleId = titleIdProp ?? `${key}-title`;
  const bodyId = `${key}-body`;
  const sectionRef = useRef<HTMLElement>(null);
  const openRef = useRef<HTMLButtonElement>(null);

  const group = useWindowGroup();
  const active = useSyncExternalStore(
    group.subscribe,
    () => group.active() === key,
    () => false,
  );
  const maximized = useSyncExternalStore(
    group.subscribe,
    () => group.maximized() === key,
    () => false,
  );
  const [flags, setFlags] = useWindowFlags(id);

  const canCollapse = controls.includes("collapse");
  const canOpen = controls.includes("open");
  const collapsed = canCollapse && flags.collapsed && !maximized;
  const hidden = hideable && flags.hidden;

  useEffect(() => {
    if (initiallyActive && group.active() === null) group.activate(key);
    return () => group.release(key);
  }, [group, key, initiallyActive]);

  useLayoutEffect(() => {
    const section = sectionRef.current;
    if (!maximized || section === null) return;
    measureArea(section);
    const onResize = () => measureArea(section);
    window.addEventListener("resize", onResize);
    return () => window.removeEventListener("resize", onResize);
  }, [maximized]);

  const activate = useCallback(() => group.activate(key), [group, key]);

  const setOpen = (open: boolean) => {
    group.setMaximized(open ? key : null);
    group.activate(key);
    openRef.current?.focus();
  };

  const onKeyDown = (event: KeyboardEvent<HTMLElement>) => {
    if (event.key !== "Escape" || !maximized || event.defaultPrevented) return;
    event.preventDefault();
    event.stopPropagation();
    setOpen(false);
  };

  if (hidden) return null;

  const Heading = `h${String(headingLevel)}` as "h2" | "h3" | "h4";
  const sectionClass = [windowFace, bevelRaised, styles.window, className]
    .filter(Boolean)
    .join(" ");

  return (
    <section
      ref={sectionRef}
      className={sectionClass}
      aria-labelledby={labelledBy ?? titleId}
      data-window-id={id}
      data-active={active}
      data-maximized={maximized}
      onFocus={activate}
      onPointerDown={activate}
      onKeyDown={onKeyDown}
    >
      <div
        className={
          active ? `${titlebar} ${titlebarActive} ${styles.bar}` : `${titlebar} ${styles.bar}`
        }
      >
        <WindowIcon kind={icon} className={styles.icon} />
        <Heading id={titleId} className={styles.title}>
          {title}
        </Heading>
        {note === undefined ? null : <span className={styles.note}>{note}</span>}
        {actions !== undefined && actionsPlacement === "titlebar" ? (
          <div className={styles.barActions}>{actions}</div>
        ) : null}
        {canCollapse || canOpen || hideable ? (
          <div className={styles.controls}>
            {canCollapse ? (
              <button
                type="button"
                className={styles.control}
                aria-label={t(collapsed ? "ui.window.expand" : "ui.window.collapse", { title })}
                aria-expanded={!collapsed}
                aria-controls={bodyId}
                onClick={() => setFlags({ collapsed: !collapsed })}
              >
                <ControlGlyph kind="collapse" />
              </button>
            ) : null}
            {canOpen ? (
              <button
                ref={openRef}
                type="button"
                className={styles.control}
                aria-label={t(maximized ? "ui.window.restore" : "ui.window.open", { title })}
                aria-pressed={maximized}
                onClick={() => {
                  if (!maximized && flags.collapsed) setFlags({ collapsed: false });
                  setOpen(!maximized);
                }}
              >
                <ControlGlyph kind={maximized ? "restore" : "open"} />
              </button>
            ) : null}
            {hideable ? (
              <button
                type="button"
                className={styles.control}
                aria-label={t("ui.window.hide", { title })}
                onClick={() => {
                  if (maximized) group.setMaximized(null);
                  setFlags({ hidden: true });
                  onHide?.();
                }}
              >
                <ControlGlyph kind="hide" />
              </button>
            ) : null}
          </div>
        ) : null}
      </div>
      <div
        id={bodyId}
        className={
          flush ? `${bevelWell} ${styles.body} ${styles.flush}` : `${bevelWell} ${styles.body}`
        }
        hidden={collapsed}
      >
        {actions !== undefined && actionsPlacement === "toolbar" ? (
          <div className={styles.toolbar}>{actions}</div>
        ) : null}
        {children}
      </div>
    </section>
  );
}
