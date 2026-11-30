/** `RequestName` of the contract. */
const NAME_RE = /^[a-z][a-z0-9_]{0,63}$/;
const METHOD_RE = /^(GET|POST|PUT|PATCH|DELETE)$/;

export interface DeclaredRequest {
  effect: "read" | "write";
  method: string;
  /** The template as declared, at most 500 characters; never rendered. */
  path: string;
  query: Readonly<Record<string, string>>;
  /** Every other declared key (paging, response, record, …), as plain JSON. */
  rest: Readonly<Record<string, unknown>>;
}

export interface Requests {
  requests: ReadonlyMap<string, DeclaredRequest>;
  /** Declarations that did not fit the structural floor. */
  invalid: number;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function readRequest(value: unknown): DeclaredRequest | undefined {
  if (!isRecord(value)) return undefined;
  const { effect, method, path, query, ...rest } = value;
  if (effect !== "read" && effect !== "write") return undefined;
  if (typeof method !== "string" || !METHOD_RE.test(method)) return undefined;
  if (typeof path !== "string" || path.length === 0 || path.length > 500) return undefined;
  const queryValues: Record<string, string> = {};
  if (query !== undefined) {
    if (!isRecord(query) || Object.keys(query).length > 20) return undefined;
    for (const [name, text] of Object.entries(query)) {
      if (typeof text !== "string") return undefined;
      queryValues[name] = text;
    }
  }
  return { effect, method, path, query: queryValues, rest };
}

/**
 * `metadata.knots.requests` arrives as a loose object (its values are compiled by the
 * connector SDK, not by the contract's schema), so the page checks each declaration
 * against `DeclaredRequest`'s structural floor before it shows it (NFR-11). A declaration
 * that does not fit is counted and left out, never shown in part.
 */
export function parseRequests(raw: unknown): Requests {
  const requests = new Map<string, DeclaredRequest>();
  let invalid = 0;
  if (!isRecord(raw)) return { requests, invalid };
  for (const [name, value] of Object.entries(raw).slice(0, 50)) {
    const request = NAME_RE.test(name) ? readRequest(value) : undefined;
    if (request === undefined) invalid += 1;
    else requests.set(name, request);
  }
  return { requests, invalid };
}
