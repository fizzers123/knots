import { useLocale, useT } from "../i18n";
import { Chip, type ChipTone } from "../ui";
import styles from "./Cti.module.css";
import type { CtiIndicator, IndicatorState, Tlp } from "./model";
import { pastValidity } from "./model";

const TLP_TONE: Readonly<Record<Tlp, ChipTone>> = {
  clear: "neutral",
  green: "success",
  amber: "warning",
  amber_strict: "warning",
  red: "danger",
};

const STATE_TONE: Readonly<Record<IndicatorState, ChipTone>> = {
  active: "danger",
  revoked: "neutral",
  expired: "neutral",
  pending: "info",
  not_matchable: "neutral",
};

/** Small presentation pieces shared by the CTI views. Every value is text, never HTML. */
export function TlpChip({ tlp }: { tlp: Tlp | undefined }) {
  const t = useT();
  if (tlp === undefined) return <Chip>{t("cti.tlp.none")}</Chip>;
  return (
    <Chip tone={TLP_TONE[tlp]} shape="box" mono>
      {t(`cti.tlp.${tlp}`)}
    </Chip>
  );
}

export function StateChip({ state }: { state: IndicatorState }) {
  const t = useT();
  return <Chip tone={STATE_TONE[state]}>{t(`cti.state.${state}`)}</Chip>;
}

export function formatTime(iso: string, locale: string): string {
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return iso;
  return new Intl.DateTimeFormat(locale, {
    year: "numeric",
    month: "short",
    day: "numeric",
    hour: "2-digit",
    minute: "2-digit",
    hourCycle: "h23",
    timeZone: "Europe/Zurich",
  }).format(date);
}

export function Time({ iso }: { iso: string }) {
  const locale = useLocale();
  return <time dateTime={iso}>{formatTime(iso, locale)}</time>;
}

/** Producer, confidence, TLP, validity, state, types and collection of one indicator. */
export function IndicatorFacts({ indicator, now }: { indicator: CtiIndicator; now: number }) {
  const t = useT();
  const locale = useLocale();
  const unknown = <span className={styles.muted}>{t("cti.unknown")}</span>;
  const from =
    indicator.validFrom === undefined ? undefined : formatTime(indicator.validFrom, locale);
  const until =
    indicator.validUntil === undefined ? undefined : formatTime(indicator.validUntil, locale);
  const past = indicator.active && pastValidity(indicator, now);
  return (
    <dl className={styles.facts}>
      <dt>{t("cti.field.state")}</dt>
      <dd>
        <StateChip state={past ? "expired" : indicator.state} />
        {past ? <span className={styles.muted}> {t("cti.validity.pastUntil")}</span> : null}
      </dd>
      <dt>{t("cti.field.producer")}</dt>
      <dd>{indicator.producer ?? unknown}</dd>
      <dt>{t("cti.field.confidence")}</dt>
      <dd>
        {indicator.confidence === undefined
          ? unknown
          : t("cti.confidence", { confidence: indicator.confidence })}
      </dd>
      <dt>{t("cti.field.tlp")}</dt>
      <dd>
        <TlpChip tlp={indicator.tlp} />
      </dd>
      <dt>{t("cti.field.validity")}</dt>
      <dd>
        {from === undefined
          ? unknown
          : until === undefined
            ? t("cti.validity.from", { from })
            : t("cti.validity.range", { from, until })}
      </dd>
      {indicator.indicatorTypes.length > 0 ? (
        <>
          <dt>{t("cti.field.types")}</dt>
          <dd>{indicator.indicatorTypes.join(", ")}</dd>
        </>
      ) : null}
      {indicator.collectionId !== undefined ? (
        <>
          <dt>{t("cti.field.collection")}</dt>
          <dd className={styles.id}>{indicator.collectionId}</dd>
        </>
      ) : null}
      <dt>{t("cti.field.stixId")}</dt>
      <dd className={styles.id}>{indicator.stixId}</dd>
    </dl>
  );
}
