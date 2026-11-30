import { useMemo } from "react";

import { useLocale } from "../i18n";

/** Formats an ISO timestamp as a short local date and time for the current locale. */
export function useFormatTime(): (iso: string) => string {
  const locale = useLocale();
  return useMemo(() => {
    const format = new Intl.DateTimeFormat(locale, { dateStyle: "short", timeStyle: "short" });
    return (iso: string) => format.format(new Date(iso));
  }, [locale]);
}
