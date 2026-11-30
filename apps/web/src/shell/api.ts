/** Anything with a zod-style `safeParse`, for example `schemas.SearchResponse`. */
export interface ResponseSchema<T> {
  safeParse(input: unknown): { success: true; data: T } | { success: false };
}

export type ApiErrorKind = "http" | "invalid_response";

export class ApiError extends Error {
  override name = "ApiError";

  /**
   * The message never contains response data, which may be classified.
   *
   * @param code The `code` of the contract's ErrorResponse, when the body carries one.
   * @param reason `details.reason` of the ErrorResponse (a slug such as `own_commit`), if any.
   */
  constructor(
    readonly kind: ApiErrorKind,
    readonly status: number,
    readonly code: string | undefined,
    readonly reason?: string,
  ) {
    super(kind === "http" ? `API request failed with ${status}` : `Invalid API response`);
  }
}

function errorCode(body: unknown): string | undefined {
  if (typeof body === "object" && body !== null && "code" in body) {
    const code = (body as { code: unknown }).code;
    return typeof code === "string" ? code : undefined;
  }
  return undefined;
}

const REASON_RE = /^[a-z][a-z0-9_]{1,63}$/;

function errorReason(body: unknown): string | undefined {
  if (typeof body !== "object" || body === null || !("details" in body)) return undefined;
  const details = (body as { details: unknown }).details;
  if (typeof details !== "object" || details === null || !("reason" in details)) return undefined;
  const reason = (details as { reason: unknown }).reason;
  return typeof reason === "string" && REASON_RE.test(reason) ? reason : undefined;
}

/**
 * Calls a generated client function and validates its body with the generated zod
 * schema, so no unvalidated API data reaches a component (NFR-11).
 *
 * `await callApi(search({ q }, { signal }), schemas.SearchResponse)`.
 * Throws `ApiError` for a non-2xx status or a body that fails the schema.
 */
export async function callApi<T>(
  request: Promise<{ data: unknown; status: number }>,
  schema: ResponseSchema<T>,
): Promise<T> {
  const response = await request;
  if (response.status < 200 || response.status >= 300) {
    throw new ApiError(
      "http",
      response.status,
      errorCode(response.data),
      errorReason(response.data),
    );
  }
  const parsed = schema.safeParse(response.data);
  if (!parsed.success) {
    throw new ApiError("invalid_response", response.status, undefined);
  }
  return parsed.data;
}
