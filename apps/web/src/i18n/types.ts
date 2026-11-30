/** Locales the catalog is prepared for (NFR-14). The demo ships English only. */
export const LOCALES = ["en", "de", "fr", "it"] as const;
export type Locale = (typeof LOCALES)[number];
export const DEFAULT_LOCALE: Locale = "en";

/** Message key to message text. Placeholders look like `{name}`. */
export type Catalog = Readonly<Record<string, string>>;

/** All catalogs, one per locale. English is complete, the others may be partial. */
export type Catalogs = Readonly<Record<Locale, Catalog>>;

/**
 * What a feature folder exports as `messages` from `src/<feature>/messages.ts`.
 * Every key starts with `<feature>.`; other locales may only use keys that exist in `en`.
 */
export interface FeatureMessages {
  readonly en: Catalog;
  readonly de?: Catalog;
  readonly fr?: Catalog;
  readonly it?: Catalog;
}

export type MessageParams = Readonly<Record<string, string | number>>;

export type Translate = (key: string, params?: MessageParams) => string;
