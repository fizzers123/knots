import { useCallback } from "react";

import { useLocale } from "../i18n";

export type DateStyle = "date" | "dateTime";

export function useFormatDateTime(): (value: string, style: DateStyle) => string {
  const locale = useLocale();
  return useCallback(
    (value, style) => {
      const date = new Date(value);
      if (Number.isNaN(date.getTime())) return value;
      return new Intl.DateTimeFormat(
        locale,
        style === "date" ? { dateStyle: "long" } : { dateStyle: "long", timeStyle: "short" },
      ).format(date);
    },
    [locale],
  );
}

/** States of the portal's work item types with a plain-language label. */
const KNOWN_STATES = new Set([
  "new",
  "triage",
  "converted",
  "open",
  "waiting_for_approval",
  "approved",
  "rejected",
  "implemented",
  "in_progress",
  "resolved",
  "closed",
]);

/** Catalog key of a state; an unknown state reads "In progress". */
export function stateKey(state: string): string {
  return KNOWN_STATES.has(state) ? `portal.state.${state}` : "portal.state.other";
}

const KNOWN_TYPES = new Set(["security_report", "access_request", "firewall_request"]);

export function typeKey(type: string): string {
  return KNOWN_TYPES.has(type) ? `portal.type.${type}` : "portal.type.other";
}
