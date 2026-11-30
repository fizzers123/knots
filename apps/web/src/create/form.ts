import { schemas, type TicketCreate } from "@vibesoar/contracts-ts";

import { ApiError } from "../shell/api";
import { DUE_DATE_TYPES, EXCEPTION_MAX_MONTHS, type TicketTypeName } from "./creatable";

export type Priority = TicketCreate["priority"];
export type ClassificationName = NonNullable<TicketCreate["classification"]>;

/** Bounds of `TicketCreate` (the generated client documents them as JSDoc only). */
export const TITLE_MAX = 300;
export const DESCRIPTION_MAX = 20_000;

export interface FormValues {
  title: string;
  descriptionMd: string;
  priority: Priority | "";
  classification: ClassificationName;
  assignmentGroupId: string;
  /** `yyyy-mm-dd` from a date input, or "" */
  dueDate: string;
  serviceIds: readonly string[];
}

export type Field = "title" | "descriptionMd" | "priority" | "assignmentGroupId" | "dueAt";

export interface FieldError {
  key: string;
  params?: Readonly<Record<string, string | number>>;
}

export type FieldErrors = Partial<Record<Field, FieldError>>;

export type Validation = { ok: true; body: TicketCreate } | { ok: false; errors: FieldErrors };

export const EMPTY_VALUES: FormValues = {
  title: "",
  descriptionMd: "",
  priority: "",
  classification: "internal",
  assignmentGroupId: "",
  dueDate: "",
  serviceIds: [],
};

/** `yyyy-mm-dd` of a local date. */
export function localDate(date: Date): string {
  const pad = (n: number) => String(n).padStart(2, "0");
  return `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())}`;
}

/** The latest expiry an exception may have: today plus `EXCEPTION_MAX_MONTHS`. */
export function latestExpiry(now: Date): string {
  const limit = new Date(now);
  limit.setMonth(limit.getMonth() + EXCEPTION_MAX_MONTHS);
  return localDate(limit);
}

/** The end of the chosen day in local time, as an ISO timestamp. */
function endOfDay(date: string): string {
  return new Date(`${date}T23:59:59`).toISOString();
}

const FIELDS: readonly Field[] = [
  "title",
  "descriptionMd",
  "priority",
  "assignmentGroupId",
  "dueAt",
];

function isField(value: unknown): value is Field {
  return typeof value === "string" && (FIELDS as readonly string[]).includes(value);
}

/**
 * Values, validation and the request body of the creation form. The body is checked
 * with the contract's zod schema for `createTicket` before it is sent (NFR-11); the
 * server validates it again and decides whether the caller may create it, so the
 * contract has the final word on every value the form produces. A security exception
 * needs an expiry: without one it is not a time-limited risk acceptance.
 */
export function validate(type: TicketTypeName, values: FormValues, now: Date): Validation {
  const errors: FieldErrors = {};
  const title = values.title.trim();
  if (title === "") errors.title = { key: "create.error.titleRequired" };
  else if (title.length > TITLE_MAX) {
    errors.title = { key: "create.error.titleTooLong", params: { max: TITLE_MAX } };
  }
  if (values.descriptionMd.length > DESCRIPTION_MAX) {
    errors.descriptionMd = {
      key: "create.error.descriptionTooLong",
      params: { max: DESCRIPTION_MAX },
    };
  }
  if (values.priority === "") errors.priority = { key: "create.error.priorityRequired" };
  if (values.assignmentGroupId === "") {
    errors.assignmentGroupId = { key: "create.error.teamRequired" };
  }

  const withDue = DUE_DATE_TYPES.has(type);
  if (withDue && values.dueDate !== "") {
    if (values.dueDate < localDate(now)) errors.dueAt = { key: "create.error.duePast" };
    else if (type === "security_exception" && values.dueDate > latestExpiry(now)) {
      errors.dueAt = {
        key: "create.error.expiryTooLate",
        params: { months: EXCEPTION_MAX_MONTHS },
      };
    }
  } else if (type === "security_exception") {
    errors.dueAt = { key: "create.error.dueRequired" };
  }

  const body: TicketCreate = {
    type,
    title,
    priority: values.priority === "" ? "medium" : values.priority,
    classification: values.classification,
    assignmentGroupId: values.assignmentGroupId,
    ...(values.descriptionMd.trim() === "" ? {} : { descriptionMd: values.descriptionMd }),
    ...(withDue && values.dueDate !== "" ? { dueAt: endOfDay(values.dueDate) } : {}),
    ...(values.serviceIds.length === 0 ? {} : { serviceIds: [...values.serviceIds] }),
  };
  const parsed = schemas.CreateTicketBody.safeParse(body);
  if (!parsed.success) {
    for (const issue of parsed.error.issues) {
      const field = issue.path[0];
      if (isField(field) && errors[field] === undefined) {
        errors[field] = { key: "create.error.invalid" };
      }
    }
    if (Object.keys(errors).length === 0) errors.title = { key: "create.error.invalid" };
  }
  return Object.keys(errors).length === 0 ? { ok: true, body } : { ok: false, errors };
}

/** Catalog key for a failed `createTicket`. Never shows the server's message itself. */
export function submitErrorKey(error: unknown): string {
  if (!(error instanceof ApiError) || error.kind !== "http") return "create.error.failed";
  if (error.code === "step_up_required" || error.code === "mfa_required") {
    return "create.error.stepUp";
  }
  if (error.status === 403) return "create.error.forbidden";
  if (error.status === 400 || error.status === 422) return "create.error.rejected";
  if (error.status === 429) return "create.error.rateLimited";
  return "create.error.failed";
}
