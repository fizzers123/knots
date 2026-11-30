import { createContext, useContext, useEffect, useMemo, type ReactNode } from "react";

import { appCatalogs } from "./registry";
import { createTranslator } from "./translate";
import { DEFAULT_LOCALE, type Catalogs, type Locale, type Translate } from "./types";

interface I18nValue {
  locale: Locale;
  t: Translate;
}

const I18nContext = createContext<I18nValue | null>(null);

export interface I18nProviderProps {
  children: ReactNode;
  locale?: Locale;
  catalogs?: Catalogs;
  /** Defaults to true in tests, so a string that bypasses the catalog fails loudly. */
  strict?: boolean;
}

export function I18nProvider({
  children,
  locale = DEFAULT_LOCALE,
  catalogs,
  strict = import.meta.env.MODE === "test",
}: I18nProviderProps) {
  const value = useMemo<I18nValue>(
    () => ({ locale, t: createTranslator(catalogs ?? appCatalogs(), locale, { strict }) }),
    [catalogs, locale, strict],
  );
  useEffect(() => {
    document.documentElement.lang = locale;
  }, [locale]);
  return <I18nContext.Provider value={value}>{children}</I18nContext.Provider>;
}

function useI18n(): I18nValue {
  const value = useContext(I18nContext);
  if (value === null) {
    throw new Error("useT() needs an <I18nProvider> above it");
  }
  return value;
}

/** The translate function for the current locale. */
export function useT(): Translate {
  return useI18n().t;
}

export function useLocale(): Locale {
  return useI18n().locale;
}
