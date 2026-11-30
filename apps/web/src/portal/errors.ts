import type { Translate } from "../i18n";
import { ApiError } from "../shell/api";
import { PortalError } from "./api";
import type { FieldError, FieldErrors } from "./form";

/**
 * `details.reason` of a 422 mapped to its catalog key. A failed portal call maps to
 * catalog messages; the server's message is never shown: only the status, the error code
 * and `details.reason` / `details.fields` decide which catalog text the requester reads
 * (KN-015 README lists the reasons).
 */
const REASON_KEYS: Readonly<Record<string, string>> = {
  not_in_catalog: "portal.error.notInCatalog",
  not_requestable_for: "portal.error.notRequestableFor",
  already_requested: "portal.error.alreadyRequested",
  not_in_inventory: "portal.error.notInInventory",
  no_line_manager: "portal.error.noLineManager",
  no_service_owner: "portal.error.noServiceOwner",
  possible_client_data: "portal.error.possibleClientData",
  empty: "portal.error.textEmpty",
  too_many_lines: "portal.error.tooManyLinesServer",
  in_future: "portal.error.inFuture",
  too_old: "portal.error.tooOldServer",
  in_past: "portal.error.inPastServer",
  too_far_ahead: "portal.error.tooFarAheadServer",
  end_required: "portal.error.endRequired",
  too_long: "portal.error.tooLongServer",
};

/** Reasons whose text depends on the field (`field.reason`). */
const FIELD_REASON_KEYS: Readonly<Record<string, string>> = {
  "startsAt.in_past": "portal.error.startPast",
  "temporaryUntil.in_past": "portal.error.expiryPast",
  "endsAt.too_long": "portal.error.periodTooLongServer",
  "temporaryUntil.too_long": "portal.error.temporaryTooLongServer",
  "justification.too_long": "portal.error.textTooLongServer",
  "description.too_long": "portal.error.textTooLongServer",
};

export interface SubmitErrors<F extends string> {
  /** Errors that belong to a form field. */
  fields: FieldErrors<F>;
  /** An error about the whole request (rate limit, size, permission, outage). */
  general: FieldError | undefined;
}

function generalError(error: unknown): FieldError {
  if (!(error instanceof ApiError) || error.kind !== "http") return { key: "portal.error.failed" };
  if (error.code === "mfa_required" || error.code === "step_up_required") {
    return { key: "portal.error.stepUp" };
  }
  switch (error.status) {
    case 401:
      return { key: "portal.error.sessionExpired" };
    case 403:
      return { key: "portal.error.forbidden" };
    case 404:
      return { key: "portal.error.notFound" };
    case 413:
      return { key: "portal.error.tooLarge" };
    case 429:
      return error instanceof PortalError && error.retryAfterSeconds !== undefined
        ? { key: "portal.error.rateLimitedWait", params: { seconds: error.retryAfterSeconds } }
        : { key: "portal.error.rateLimited" };
    case 400:
    case 422:
      return { key: "portal.error.rejected" };
    default:
      return { key: "portal.error.failed" };
  }
}

/** The catalog message of a 422 reason on one request field. */
export function reasonError(field: string | undefined, reason: string): FieldError | undefined {
  const key =
    (field === undefined ? undefined : FIELD_REASON_KEYS[`${field}.${reason}`]) ??
    REASON_KEYS[reason];
  return key === undefined ? undefined : { key };
}

/**
 * Splits a failed submission into field errors and a general error. `serverFields` maps
 * the request's field names to the form's; a reason on an unknown field, or an unknown
 * reason, becomes a general message.
 */
export function submitErrors<F extends string>(
  error: unknown,
  serverFields: Readonly<Record<string, F>>,
): SubmitErrors<F> {
  const fields: FieldErrors<F> = {};
  if (error instanceof PortalError && error.status === 422 && error.reason !== undefined) {
    const named = error.fields.length === 0 ? [undefined] : error.fields;
    let general: FieldError | undefined;
    for (const name of named) {
      const message = reasonError(name, error.reason);
      const field = name === undefined ? undefined : serverFields[name];
      if (message === undefined) general = { key: "portal.error.rejected" };
      else if (field === undefined) general = message;
      else fields[field] = message;
    }
    return { fields, general };
  }
  return { fields, general: generalError(error) };
}

/** A single catalog message for a failed read or a failed reply. */
export function errorMessage(error: unknown): FieldError {
  if (error instanceof PortalError && error.status === 422 && error.reason !== undefined) {
    return reasonError(error.fields[0], error.reason) ?? { key: "portal.error.rejected" };
  }
  return generalError(error);
}

/** The text of a catalog message. */
export function translateError(t: Translate, error: FieldError): string {
  return t(error.key, error.params);
}
