import { useQuery } from "@tanstack/react-query";
import { useEffect, useId, useRef, useState, type MouseEvent } from "react";

import { useT } from "../i18n";
import { ApiError } from "../shell/api";
import { ActionCatalog } from "./ActionCatalog";
import { ActionRunner } from "./ActionRunner";
import styles from "./Actions.module.css";
import { Heading, type HeadingLevel, nextLevel } from "./Heading";
import { needsApproval } from "./policy";
import type { ActionDefinition, ActionParams, Capability } from "./queries";
import { actionCatalogQueryOptions } from "./queries";
import { FourEyesBadge, RiskBadge } from "./RiskBadge";
import { RunList } from "./RunList";
import { Sheet } from "./Sheet";

/** An action suggested by the work item's context, with why and what it would target. */
export interface SuggestedAction {
  actionId: string;
  /** Translated text: why the action is suggested. */
  reason: string;
  /** Params to prefill; falls back to `presetParams[actionId]`. */
  preset?: ActionParams;
  /** How many targets the suggestion names. */
  targetCount?: number;
}

export interface ActionPanelProps {
  /** The ticket the runs belong to; it is the justification of every run. */
  ticketId: string;
  /** Prefilled params per action id, for example `{ "endpoint.isolate": { deviceIds: [...] } }`. */
  presetParams?: Readonly<Record<string, ActionParams>>;
  /** Show only actions of these capabilities. All by default. */
  capabilities?: readonly Capability[];
  /** Level of the panel's heading, so it fits the page outline. Default 2. */
  headingLevel?: HeadingLevel;
  /** Show the ticket's recent runs below the buttons. Default true. */
  showRuns?: boolean;
  /**
   * Suggested actions, shown first as buttons. Undefined: no suggestion list (only
   * "All actions…"); an empty list says that nothing is suggested.
   */
  suggestions?: readonly SuggestedAction[];
  /** Show the panel's own heading ("Actions"). Off inside a titled card. Default true. */
  showHeading?: boolean;
}

type Open =
  | { kind: "catalog" }
  | { kind: "runner"; action: ActionDefinition; preset: ActionParams; reason?: string };

/**
 * Action panel for the ticket page: suggested actions as buttons with their reason and
 * risk, the whole catalog behind "All actions…", and one runner at a time in a side
 * sheet (dry run, confirmation, approval request). No button here executes anything:
 * every button opens the runner with its parameters to review.
 */
export function ActionPanel({
  ticketId,
  presetParams = {},
  capabilities,
  headingLevel = 2,
  showRuns = true,
  suggestions,
  showHeading = true,
}: ActionPanelProps) {
  const t = useT();
  const baseId = useId();
  const catalog = useQuery(actionCatalogQueryOptions);
  const [open, setOpen] = useState<Open | null>(null);
  const sheetOpener = useRef<HTMLElement | null>(null);
  const allButton = useRef<HTMLButtonElement>(null);

  const actions = (catalog.data ?? []).filter(
    (action) => capabilities === undefined || capabilities.includes(action.capability),
  );
  const byId = new Map(actions.map((action) => [action.id, action]));
  const suggested = (suggestions ?? []).flatMap((suggestion) => {
    const action = byId.get(suggestion.actionId);
    return action === undefined ? [] : [{ suggestion, action }];
  });
  const forbidden =
    catalog.error instanceof ApiError &&
    (catalog.error.status === 403 || catalog.error.status === 404);

  function remember(event: MouseEvent<HTMLElement>) {
    sheetOpener.current = event.currentTarget;
  }

  const returnFocus = useRef(false);
  useEffect(
    function focusTheOpenerOnceTheSheetUnmounted() {
      if (open === null && returnFocus.current) {
        returnFocus.current = false;
        sheetOpener.current?.focus();
      }
    },
    [open],
  );

  function close() {
    returnFocus.current = true;
    setOpen(null);
  }

  function openRunner(action: ActionDefinition, preset?: ActionParams, reason?: string) {
    setOpen({
      kind: "runner",
      action,
      preset: preset ?? presetParams[action.id] ?? {},
      ...(reason === undefined ? {} : { reason }),
    });
  }

  const headingId = `actions-panel-${ticketId}`;
  const hintId = `${baseId}-hint`;
  const runnerTitleId = `${baseId}-runner-title`;
  const catalogTitleId = `${baseId}-catalog-title`;
  const runnerId = `${baseId}-runner`;
  const labelling = showHeading
    ? { "aria-labelledby": headingId }
    : { "aria-label": t("actions.panel.title") };

  return (
    <section className={styles.panel} {...labelling}>
      {showHeading ? (
        <Heading level={headingLevel} id={headingId} className={styles.panelTitle}>
          {t("actions.panel.title")}
        </Heading>
      ) : null}
      <p id={hintId} hidden>
        {t("actions.panel.openRunner")}
      </p>
      {catalog.isPending ? (
        <p className={styles.muted}>{t("actions.panel.loading")}</p>
      ) : forbidden ? (
        <p className={styles.muted}>{t("actions.panel.notForRole")}</p>
      ) : catalog.isError ? (
        <p className={styles.error} role="alert">
          {t("actions.panel.error")}{" "}
          <button
            type="button"
            className={styles.linkButton}
            onClick={() => void catalog.refetch()}
          >
            {t("common.retry")}
          </button>
        </p>
      ) : actions.length === 0 ? (
        <p className={styles.muted}>{t("actions.panel.empty")}</p>
      ) : (
        <>
          {suggestions === undefined ? null : suggested.length === 0 ? (
            <p className={styles.muted}>{t("actions.panel.noSuggestions")}</p>
          ) : (
            <ul className={styles.suggestions} aria-label={t("actions.panel.suggested")}>
              {suggested.map(({ suggestion, action }) => (
                <li key={action.id}>
                  <button
                    type="button"
                    className={styles.suggestion}
                    aria-haspopup="dialog"
                    aria-describedby={hintId}
                    aria-expanded={open?.kind === "runner" && open.action.id === action.id}
                    {...(open?.kind === "runner" && open.action.id === action.id
                      ? { "aria-controls": runnerId }
                      : {})}
                    onClick={(event) => {
                      remember(event);
                      openRunner(action, suggestion.preset, suggestion.reason);
                    }}
                  >
                    <span className={styles.suggestionHead}>
                      <span className={styles.actionTitle}>{action.title}</span>
                      <RiskBadge riskClass={action.riskClass} />
                      {needsApproval(action, suggestion.targetCount ?? 0) ? (
                        <FourEyesBadge />
                      ) : null}
                    </span>
                    <span className={styles.suggestionReason}>
                      {suggestion.reason}
                      {suggestion.targetCount === undefined || suggestion.targetCount === 0
                        ? null
                        : ` · ${t("actions.suggestion.targets", { count: suggestion.targetCount })}`}
                    </span>
                  </button>
                </li>
              ))}
            </ul>
          )}
          <div>
            <button
              type="button"
              ref={allButton}
              className={styles.secondary}
              aria-haspopup="dialog"
              aria-expanded={open?.kind === "catalog"}
              onClick={(event) => {
                remember(event);
                setOpen({ kind: "catalog" });
              }}
            >
              {t("actions.panel.all")}
            </button>
          </div>
        </>
      )}

      {open?.kind === "catalog" ? (
        <Sheet
          labelledBy={catalogTitleId}
          title={t("actions.panel.title")}
          icon="list"
          onClose={close}
        >
          <ActionCatalog
            actions={actions}
            titleId={catalogTitleId}
            onSelect={(action) => {
              sheetOpener.current = allButton.current;
              openRunner(action);
            }}
          />
        </Sheet>
      ) : null}
      {open?.kind === "runner" ? (
        <Sheet labelledBy={runnerTitleId} title={open.action.title} icon="steps" onClose={close}>
          <ActionRunner
            key={open.action.id}
            id={runnerId}
            titleId={runnerTitleId}
            action={open.action}
            ticketId={ticketId}
            preset={open.preset}
            reason={open.reason}
            headingLevel={2}
            onClose={close}
          />
        </Sheet>
      ) : null}
      {showRuns ? (
        <RunList
          ticketId={ticketId}
          actions={catalog.data ?? []}
          headingLevel={nextLevel(headingLevel)}
        />
      ) : null}
    </section>
  );
}
