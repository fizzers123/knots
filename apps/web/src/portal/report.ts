import {
  AffectedItem,
  schemas,
  SecurityReportCategory,
  type SecurityReportCreate,
} from "@vibesoar/contracts-ts";

import {
  checkFreeText,
  isDate,
  isTime,
  localDate,
  localDateTimeIso,
  type FieldErrors,
} from "./form";

export type ReportCategory = (typeof SecurityReportCategory)[keyof typeof SecurityReportCategory];
export type Affected = (typeof AffectedItem)[keyof typeof AffectedItem];

export const CATEGORIES: readonly ReportCategory[] = Object.values(SecurityReportCategory);
export const AFFECTED: readonly Affected[] = Object.values(AffectedItem);
/** The API accepts reports of the last 365 days. */
export const REPORT_MAX_AGE_DAYS = 365;

const REPORT_MAX_AGE_MS = REPORT_MAX_AGE_DAYS * 24 * 60 * 60 * 1000;

export const REPORT_STEPS = ["what", "affected", "description", "review"] as const;
export type ReportStep = (typeof REPORT_STEPS)[number];

export type ReportField = "category" | "occurredDate" | "occurredTime" | "affected" | "description";

export const REPORT_FIELD_STEP: Readonly<Record<ReportField, ReportStep>> = {
  category: "what",
  occurredDate: "what",
  occurredTime: "what",
  affected: "affected",
  description: "description",
};

/** Request fields of the API mapped to the form field that sets them. */
export const REPORT_SERVER_FIELDS: Readonly<Record<string, ReportField>> = {
  category: "category",
  occurredAt: "occurredDate",
  affected: "affected",
  description: "description",
};

export interface ReportValues {
  category: ReportCategory | "";
  /** `yyyy-mm-dd` */
  occurredDate: string;
  /** `hh:mm`, or "" if not known */
  occurredTime: string;
  affected: readonly Affected[];
  description: string;
}

/**
 * `/portal/report?category=<category>`: a preset tile ("Report phishing") chooses the
 * category, so the form starts at step 2 with today's date. Anything else is ignored;
 * other search params (the entity drawer's `?entity=`) pass through.
 */
export interface ReportSearch {
  category?: ReportCategory;
  [param: string]: unknown;
}

export function validateReportSearch(search: Record<string, unknown>): ReportSearch {
  const { category, ...rest } = search;
  const preset = CATEGORIES.find((candidate) => candidate === category);
  return preset === undefined ? rest : { ...rest, category: preset };
}

/** The category the "Report phishing" tile presets. */
export const PHISHING_PRESET: ReportCategory = "phishing_mail";

export function emptyReport(now: Date, category: ReportCategory | "" = ""): ReportValues {
  return {
    category,
    occurredDate: localDate(now),
    occurredTime: "",
    affected: [],
    description: "",
  };
}

function occurredAt(values: ReportValues): string {
  return localDateTimeIso(
    values.occurredDate,
    values.occurredTime === "" ? "00:00" : values.occurredTime,
  );
}

export function validateReportStep(
  step: ReportStep,
  values: ReportValues,
  now: Date,
): FieldErrors<ReportField> {
  const errors: FieldErrors<ReportField> = {};
  if (step === "what" || step === "review") {
    if (values.category === "") errors.category = { key: "portal.error.categoryRequired" };
    if (!isDate(values.occurredDate)) {
      errors.occurredDate = { key: "portal.error.dateRequired" };
    } else if (values.occurredTime !== "" && !isTime(values.occurredTime)) {
      errors.occurredTime = { key: "portal.error.timeInvalid" };
    } else if (new Date(occurredAt(values)) > now) {
      errors.occurredDate = { key: "portal.error.inFuture" };
    } else if (now.getTime() - new Date(occurredAt(values)).getTime() > REPORT_MAX_AGE_MS) {
      errors.occurredDate = { key: "portal.error.tooOld", params: { days: REPORT_MAX_AGE_DAYS } };
    }
  }
  if (step === "affected" || step === "review") {
    if (values.affected.length === 0) errors.affected = { key: "portal.error.affectedRequired" };
    else if (values.affected.includes("nothing_known") && values.affected.length > 1) {
      errors.affected = { key: "portal.error.affectedNothingKnown" };
    }
  }
  if (step === "description" || step === "review") {
    const text = checkFreeText(values.description);
    if (text !== undefined) errors.description = text;
  }
  return errors;
}

/** The ticked items, in catalog order whatever order the boxes were ticked in. */
function affectedInCatalogOrder(values: ReportValues): Affected[] {
  return AFFECTED.filter((item) => values.affected.includes(item));
}

/** The request body, or `undefined` if the contract would reject it. */
export function reportBody(values: ReportValues): SecurityReportCreate | undefined {
  if (values.category === "") return undefined;
  const body: SecurityReportCreate = {
    category: values.category,
    occurredAt: occurredAt(values),
    affected: affectedInCatalogOrder(values),
    description: values.description,
  };
  return schemas.CreateSecurityReportBody.safeParse(body).success ? body : undefined;
}
