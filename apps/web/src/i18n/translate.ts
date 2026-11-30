import {
  DEFAULT_LOCALE,
  type Catalogs,
  type Locale,
  type MessageParams,
  type Translate,
} from "./types";

export class MissingMessageError extends Error {
  override name = "MissingMessageError";
}

export interface TranslatorOptions {
  /** Throw on a missing key or placeholder instead of falling back. On in tests. */
  strict?: boolean;
}

/**
 * Creates `t(key, params)`. Lookup order: the locale, then English. With a numeric
 * `count` param, `<key>.<plural category>` and `<key>.other` are tried first.
 * Placeholders `{name}` are replaced by params; numbers use the locale's format.
 * Missing keys return the key itself (and throw in strict mode), so a gap in a
 * translation never breaks the page.
 */
export function createTranslator(
  catalogs: Catalogs,
  locale: Locale,
  options: TranslatorOptions = {},
): Translate {
  const plurals = new Intl.PluralRules(locale);
  const numbers = new Intl.NumberFormat(locale);
  const lookup = (key: string): string | undefined =>
    catalogs[locale][key] ?? catalogs[DEFAULT_LOCALE][key];

  return (key, params) => {
    let text: string | undefined;
    const count = params?.count;
    if (typeof count === "number") {
      text = lookup(`${key}.${plurals.select(count)}`) ?? lookup(`${key}.other`);
    }
    text ??= lookup(key);
    if (text === undefined) {
      if (options.strict === true) {
        throw new MissingMessageError(`Missing i18n key "${key}"`);
      }
      return key;
    }
    return interpolate(text, params, numbers, options.strict === true, key);
  };
}

function interpolate(
  text: string,
  params: MessageParams | undefined,
  numbers: Intl.NumberFormat,
  strict: boolean,
  key: string,
): string {
  return text.replace(/\{(\w+)\}/g, (placeholder, name: string) => {
    const value = params?.[name];
    if (value === undefined) {
      if (strict) {
        throw new MissingMessageError(`Missing param "${name}" for i18n key "${key}"`);
      }
      return placeholder;
    }
    return typeof value === "number" ? numbers.format(value) : value;
  });
}
