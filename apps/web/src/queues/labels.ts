import type { Translate } from "../i18n";
import { messages } from "./messages";

/**
 * The catalog label for an API value. An unknown value falls back to the raw value, so a new
 * state from the API never breaks the list.
 */
function label(t: Translate, prefix: string, value: string): string {
  const key = `queues.${prefix}.${value}`;
  return Object.hasOwn(messages.en, key) ? t(key) : value;
}

export const typeLabel = (t: Translate, type: string) => label(t, "type", type);
export const priorityLabel = (t: Translate, priority: string) => label(t, "priority", priority);
export const stateLabel = (t: Translate, state: string) => label(t, "state", state);
export const classificationLabel = (t: Translate, classification: string) =>
  label(t, "classification", classification);

/** Date and time in the bank's time zone (the shared formatter of the shell). */
export { useDateTimeFormat } from "../shell/format";
