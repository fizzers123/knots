import { useQuery } from "@tanstack/react-query";
import { Link } from "@tanstack/react-router";

import { meQueryOptions } from "../actions/queries";
import { formatDateTime } from "../actions/format";
import { useLocale, useT } from "../i18n";
import { Chip, type ChipTone } from "../ui";
import { errorKeys, type RefusalCode } from "./api";
import { suppressionPath } from "./paths";
import type { Me } from "./scope";
import styles from "./Suppressions.module.css";

const STATE_TONES: Readonly<Record<string, ChipTone>> = {
  requested: "info",
  active: "accent",
  suspended: "warning",
  expired: "neutral",
  ended: "neutral",
  rejected: "danger",
  withdrawn: "neutral",
  lapsed: "neutral",
};

/**
 * Small parts shared by the suppression views: the state chip, refusals in plain words,
 * dates in the bank's time zone, and the caller.
 */
export function StateChip({ state }: { state: string }) {
  const t = useT();
  return <Chip tone={STATE_TONES[state] ?? "neutral"}>{t(`suppressions.state.${state}`)}</Chip>;
}

export function When({ iso }: { iso: string }) {
  const locale = useLocale();
  return <time dateTime={iso}>{formatDateTime(iso, locale)}</time>;
}

export function useWhen(): (iso: string) => string {
  const locale = useLocale();
  return (iso) => formatDateTime(iso, locale);
}

export function SuppressionLink({ id }: { id: string }) {
  return (
    <Link to={suppressionPath} params={{ suppressionId: id }} className={styles.code}>
      {id}
    </Link>
  );
}

/** Each refusal code in the bank's words; an unknown code is named, never guessed. */
export function RefusalList({ codes, label }: { codes: readonly RefusalCode[]; label: string }) {
  const t = useT();
  if (codes.length === 0) return null;
  return (
    <ul className={styles.refusals} aria-label={label} data-testid="suppression-refusals">
      {codes.map((code) => (
        <li key={code} data-reason={code}>
          {t(`suppressions.refusal.${code}`)}
        </li>
      ))}
    </ul>
  );
}

/** A failed call: its refusals, or what went wrong in general. */
export function CallError({ error }: { error: unknown }) {
  const t = useT();
  const { codes, key } = errorKeys(error);
  return (
    <div role="alert" className={styles.error}>
      {key === undefined ? null : <p>{t(key)}</p>}
      <RefusalList codes={codes} label={t("suppressions.preview.refusals")} />
    </div>
  );
}

/** The caller (`GET /me`), shared with the rest of the app. */
export function useMe(): { me: Me | undefined; loaded: boolean } {
  const me = useQuery(meQueryOptions);
  return {
    me: me.data === undefined ? undefined : { id: me.data.user.id, roles: me.data.user.roles },
    loaded: me.isSuccess || me.isError,
  };
}
