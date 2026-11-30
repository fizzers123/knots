import type { Translate } from "../i18n";
import { messages } from "./messages";
import { humanize, type ParamField } from "./params";

/** Only keys of this feature's catalog are tried, so a missing key never shows as a key. */
const KNOWN: ReadonlySet<string> = new Set(Object.keys(messages.en));

function known(t: Translate, ...keys: string[]): string | undefined {
  const key = keys.find((candidate) => KNOWN.has(candidate));
  return key === undefined ? undefined : t(key);
}

/**
 * A readable label for an action parameter (NFR-14). Lookup order:
 * actions.param.<actionId>.<name>  ->  actions.paramName.<name>  ->  the schema's own
 * title  ->  the name, humanised ("messageIds" -> "Message IDs").
 */
export function paramLabel(t: Translate, actionId: string, field: ParamField): string {
  return (
    known(t, `actions.param.${actionId}.${field.name}`, `actions.paramName.${field.name}`) ??
    field.title ??
    humanize(field.name)
  );
}

/** Help: actions.param.<actionId>.<name>.help -> actions.paramHelp.<name> -> description. */
export function paramHelp(t: Translate, actionId: string, field: ParamField): string | undefined {
  return (
    known(t, `actions.param.${actionId}.${field.name}.help`, `actions.paramHelp.${field.name}`) ??
    field.description
  );
}

/** Enum values: actions.paramValue.<name>.<value> -> the value itself. */
export function optionLabel(t: Translate, field: ParamField, value: string): string {
  return known(t, `actions.paramValue.${field.name}.${value}`) ?? value;
}
