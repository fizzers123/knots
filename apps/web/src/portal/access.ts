import { schemas, type PortalAccessRequestCreate } from "@vibesoar/contracts-ts";

import type { Entitlement } from "./api";
import {
  addDays,
  checkFreeText,
  daysBetween,
  endOfDayIso,
  isDate,
  localDate,
  startOfDayIso,
  type FieldErrors,
} from "./form";

/** Bounds of the API (`vibesoar_api.portal.service`). */
export const START_MAX_AHEAD_DAYS = 180;
export const ACCESS_MAX_DAYS = 730;
export const PRIVILEGED_MAX_DAYS = 365;

const USER_ID_RE = /^[a-z][a-z0-9_.-]{1,63}$/;

export const ACCESS_STEPS = ["person", "entitlement", "period", "justification", "review"] as const;
export type AccessStep = (typeof ACCESS_STEPS)[number];

/** Without anybody reporting to the caller the request can only be for them: no "For whom". */
export const ACCESS_STEPS_SELF: readonly AccessStep[] = ACCESS_STEPS.filter(
  (step) => step !== "person",
);

/** Nobody reports to the caller: the request is for them, and "For whom" is skipped. */
export function accessSteps(reportCount: number): readonly AccessStep[] {
  return reportCount === 0 ? ACCESS_STEPS_SELF : ACCESS_STEPS;
}

export type AccessField =
  "forWhom" | "reportUserId" | "entitlement" | "startDate" | "endDate" | "justification";

export const ACCESS_FIELD_STEP: Readonly<Record<AccessField, AccessStep>> = {
  forWhom: "person",
  reportUserId: "person",
  entitlement: "entitlement",
  startDate: "period",
  endDate: "period",
  justification: "justification",
};

export const ACCESS_SERVER_FIELDS: Readonly<Record<string, AccessField>> = {
  forUserId: "reportUserId",
  entitlementId: "entitlement",
  startsAt: "startDate",
  endsAt: "endDate",
  justification: "justification",
};

export type ForWhom = "self" | "report";

export interface AccessValues {
  forWhom: ForWhom | "";
  /** The user ID of a person the caller manages; the server decides. */
  reportUserId: string;
  entitlement: Entitlement | null;
  startDate: string;
  /** "" means until revoked (not allowed for high and critical entitlements). */
  endDate: string;
  justification: string;
}

export function emptyAccess(now: Date, forWhom: ForWhom | "" = ""): AccessValues {
  return {
    forWhom,
    reportUserId: "",
    entitlement: null,
    startDate: localDate(now),
    endDate: "",
    justification: "",
  };
}

/** High and critical entitlements need an end within a year. */
export function isPrivileged(entitlement: Entitlement | null): boolean {
  return entitlement?.riskClass === "high" || entitlement?.riskClass === "critical";
}

export function forUserId(values: AccessValues, selfId: string): string {
  return values.forWhom === "self" ? selfId : values.reportUserId.trim().toLowerCase();
}

/** From the start of the first day to the end of the last one. */
function inclusiveDayCount(firstDay: string, lastDay: string): number {
  return daysBetween(firstDay, lastDay) + 1;
}

export function validateAccessStep(
  step: AccessStep,
  values: AccessValues,
  selfId: string,
  now: Date,
): FieldErrors<AccessField> {
  const errors: FieldErrors<AccessField> = {};
  const all = step === "review";
  if (step === "person" || all) {
    if (values.forWhom === "") errors.forWhom = { key: "portal.error.forWhomRequired" };
    else if (values.forWhom === "report") {
      const id = forUserId(values, selfId);
      if (id === "") errors.reportUserId = { key: "portal.error.userIdRequired" };
      else if (!USER_ID_RE.test(id)) errors.reportUserId = { key: "portal.error.userIdInvalid" };
      else if (id === selfId) errors.reportUserId = { key: "portal.error.userIdSelf" };
    }
  }
  if (step === "entitlement" || all) {
    if (values.entitlement === null)
      errors.entitlement = { key: "portal.error.entitlementRequired" };
  }
  if (step === "period" || all) {
    const today = localDate(now);
    if (!isDate(values.startDate)) errors.startDate = { key: "portal.error.dateRequired" };
    else if (values.startDate < today) errors.startDate = { key: "portal.error.startPast" };
    else if (values.startDate > localDate(addDays(now, START_MAX_AHEAD_DAYS))) {
      errors.startDate = {
        key: "portal.error.tooFarAhead",
        params: { days: START_MAX_AHEAD_DAYS },
      };
    }
    const privileged = isPrivileged(values.entitlement);
    if (values.endDate === "") {
      if (privileged) errors.endDate = { key: "portal.error.endRequired" };
    } else if (!isDate(values.endDate)) {
      errors.endDate = { key: "portal.error.dateInvalid" };
    } else if (errors.startDate === undefined) {
      const days = privileged ? PRIVILEGED_MAX_DAYS : ACCESS_MAX_DAYS;
      if (values.endDate < values.startDate)
        errors.endDate = { key: "portal.error.endBeforeStart" };
      else if (inclusiveDayCount(values.startDate, values.endDate) > days) {
        errors.endDate = { key: "portal.error.periodTooLong", params: { days } };
      }
    }
  }
  if (step === "justification" || all) {
    const text = checkFreeText(values.justification);
    if (text !== undefined) errors.justification = text;
  }
  return errors;
}

export function accessBody(
  values: AccessValues,
  selfId: string,
): PortalAccessRequestCreate | undefined {
  if (values.entitlement === null) return undefined;
  const body: PortalAccessRequestCreate = {
    forUserId: forUserId(values, selfId),
    entitlementId: values.entitlement.id,
    startsAt: startOfDayIso(values.startDate),
    ...(values.endDate === "" ? {} : { endsAt: endOfDayIso(values.endDate) }),
    justification: values.justification,
  };
  return schemas.CreateAccessRequestBody.safeParse(body).success ? body : undefined;
}
