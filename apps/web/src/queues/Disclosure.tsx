import {
  useEffect,
  useId,
  useLayoutEffect,
  useRef,
  useState,
  type FocusEvent,
  type KeyboardEvent,
  type MouseEvent as ReactMouseEvent,
  type ReactNode,
} from "react";

import { bevelRaised } from "../styles/classes";
import { buttonClassName } from "../ui";
import styles from "./QueuePage.module.css";

export interface DisclosureProps {
  label: string;
  /** Short state shown next to the label, for example "2 selected". */
  summary?: string;
  align?: "start" | "end";
  /**
   * A compact button: `label` becomes its accessible name and `icon` its visible content
   * (the row actions' "⋯").
   */
  icon?: ReactNode;
  /**
   * The panel floats over the page (fixed, next to the button) instead of below it in the
   * flow: for the row menus, whose table scrolls sideways and would cut the panel off.
   */
  floating?: boolean;
  /**
   * The panel's content. A click on an element marked `data-closes-menu` (a menu item)
   * closes the panel and returns focus to the button.
   */
  children: ReactNode;
}

const GAP_PX = 4;

/**
 * Places a floating panel under its button, aligned to the button's end, or above the
 * button when there is no room below.
 */
export function placePanel(panel: HTMLElement, button: HTMLElement): void {
  const anchor = button.getBoundingClientRect();
  const height = panel.offsetHeight;
  const below = anchor.bottom + GAP_PX;
  const fitsBelow = below + height <= window.innerHeight || anchor.top - GAP_PX - height < 0;
  panel.style.position = "fixed";
  panel.style.left = "auto";
  panel.style.right = `${String(Math.max(window.innerWidth - anchor.right, 0))}px`;
  panel.style.top = fitsBelow ? `${String(below)}px` : `${String(anchor.top - GAP_PX - height)}px`;
}

/**
 * A button that shows and hides a panel of controls (WAI-ARIA disclosure). Escape closes it
 * and returns focus to the button; a click or focus outside closes it too.
 */
export function Disclosure({
  label,
  summary,
  align = "start",
  icon,
  floating = false,
  children,
}: DisclosureProps) {
  const [open, setOpen] = useState(false);
  const panelId = useId();
  const rootRef = useRef<HTMLDivElement>(null);
  const buttonRef = useRef<HTMLButtonElement>(null);
  const panelRef = useRef<HTMLDivElement>(null);

  useLayoutEffect(() => {
    const panel = panelRef.current;
    const button = buttonRef.current;
    if (!open || !floating || panel === null || button === null) return undefined;
    const followButtonOnScroll = () => placePanel(panel, button);
    followButtonOnScroll();
    window.addEventListener("scroll", followButtonOnScroll, true);
    window.addEventListener("resize", followButtonOnScroll);
    return () => {
      window.removeEventListener("scroll", followButtonOnScroll, true);
      window.removeEventListener("resize", followButtonOnScroll);
    };
  }, [open, floating]);

  useEffect(() => {
    if (!open) return undefined;
    const onPointer = (event: MouseEvent) => {
      if (event.target instanceof Node && rootRef.current?.contains(event.target) !== true) {
        setOpen(false);
      }
    };
    document.addEventListener("mousedown", onPointer);
    return () => document.removeEventListener("mousedown", onPointer);
  }, [open]);

  const onKeyDown = (event: KeyboardEvent<HTMLDivElement>) => {
    if (event.key === "Escape" && open) {
      event.preventDefault();
      event.stopPropagation();
      setOpen(false);
      buttonRef.current?.focus();
    }
  };
  const onPanelClick = (event: ReactMouseEvent<HTMLDivElement>) => {
    if (event.target instanceof Element && event.target.closest("[data-closes-menu]") !== null) {
      setOpen(false);
      buttonRef.current?.focus();
    }
  };
  const onBlur = (event: FocusEvent<HTMLDivElement>) => {
    const next = event.relatedTarget;
    if (next instanceof Node && rootRef.current?.contains(next) !== true) setOpen(false);
  };

  return (
    <div ref={rootRef} className={styles.disclosure} onKeyDown={onKeyDown} onBlur={onBlur}>
      <button
        ref={buttonRef}
        type="button"
        className={buttonClassName(
          "default",
          "small",
          icon === undefined ? styles.disclosureButton : styles.iconButton,
        )}
        aria-expanded={open}
        aria-controls={panelId}
        {...(icon === undefined ? {} : { "aria-label": label })}
        data-active={summary !== undefined}
        onClick={() => setOpen((current) => !current)}
      >
        {icon ?? label}
        {summary !== undefined && (
          <>
            {" "}
            <span className={styles.disclosureSummary}>{summary}</span>
          </>
        )}
      </button>
      <div
        ref={panelRef}
        id={panelId}
        className={`${bevelRaised} ${styles.disclosurePanel}`}
        data-align={align}
        role="group"
        aria-label={label}
        hidden={!open}
        onClick={onPanelClick}
      >
        {children}
      </div>
    </div>
  );
}
