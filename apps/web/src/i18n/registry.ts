import { en } from "./catalog/en";
import { LOCALES, type Catalog, type Catalogs, type Locale } from "./types";

export class I18nRegistryError extends Error {
  override name = "I18nRegistryError";
}

/** Folders that are not features and must not contribute messages. */
const RESERVED = new Set(["shell", "i18n", "styles"]);

export const CORE_CATALOGS: Catalogs = { en, de: {}, fr: {}, it: {} };

/** `../queues/messages.ts` becomes `queues`. */
export function featureNameFromPath(path: string): string {
  const match = /(?:^|\/)([a-z][a-z0-9-]*)\/messages\.ts$/.exec(path);
  if (match?.[1] === undefined) {
    throw new I18nRegistryError(`Cannot derive a feature name from ${path}`);
  }
  return match[1];
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function readCatalog(value: unknown, where: string): Record<string, string> {
  if (!isRecord(value)) {
    throw new I18nRegistryError(`${where} must be an object of strings`);
  }
  const out: Record<string, string> = {};
  for (const [key, text] of Object.entries(value)) {
    if (typeof text !== "string") {
      throw new I18nRegistryError(`${where}: "${key}" must be a string`);
    }
    out[key] = text;
  }
  return out;
}

/**
 * Validates and merges feature messages. `modules` maps a glob path to the module
 * namespace. Throws `I18nRegistryError` on a malformed module, a key outside the
 * feature's namespace, a translation without an English source, or a duplicate key.
 */
export function buildCatalogs(
  core: Catalogs,
  modules: Readonly<Record<string, unknown>>,
): Catalogs {
  const merged: Record<Locale, Record<string, string>> = {
    en: { ...core.en },
    de: { ...core.de },
    fr: { ...core.fr },
    it: { ...core.it },
  };
  for (const path of Object.keys(modules).sort()) {
    const feature = featureNameFromPath(path);
    if (RESERVED.has(feature)) {
      throw new I18nRegistryError(`${path}: "${feature}" is not a feature folder`);
    }
    const module = modules[path];
    if (!isRecord(module) || !isRecord(module.messages)) {
      throw new I18nRegistryError(`${path} must export \`messages\` (FeatureMessages)`);
    }
    const messages = module.messages;
    for (const name of Object.keys(messages)) {
      if (!(LOCALES as readonly string[]).includes(name)) {
        throw new I18nRegistryError(`${path}: unknown locale "${name}"`);
      }
    }
    const english = readCatalog(messages.en, `${path} en`);
    for (const locale of LOCALES) {
      const catalog = locale === "en" ? english : readCatalog(messages[locale] ?? {}, path);
      for (const [key, text] of Object.entries(catalog)) {
        if (!key.startsWith(`${feature}.`)) {
          throw new I18nRegistryError(`${path}: key "${key}" must start with "${feature}."`);
        }
        if (locale !== "en" && !(key in english)) {
          throw new I18nRegistryError(`${path}: ${locale} key "${key}" has no English source`);
        }
        if (key in merged[locale]) {
          throw new I18nRegistryError(`${path}: duplicate key "${key}"`);
        }
        merged[locale][key] = text;
      }
    }
  }
  return merged;
}

/** Every `src/<feature>/messages.ts`, discovered at build time. */
export const featureMessageModules: Readonly<Record<string, unknown>> = import.meta.glob(
  "../*/messages.ts",
  { eager: true },
);

let cached: Catalogs | undefined;

/**
 * The core catalog merged with the `messages` export of every src/<feature>/messages.ts.
 * Feature issues add strings there and never edit the core catalog.
 */
export function appCatalogs(): Catalogs {
  cached ??= buildCatalogs(CORE_CATALOGS, featureMessageModules);
  return cached;
}

export type { Catalog };
