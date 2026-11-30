import { http, HttpResponse, type HttpHandler, type JsonBodyType } from "msw";

import fixtures from "./fixtures.json" with { type: "json" };

export interface OperationExample {
  method: string;
  path: string;
  status: number;
  response: unknown;
  body?: unknown;
  invalidBody?: unknown;
}

/** The shared demo fixtures of every operation, from `vibesoar_contracts`. */
export const operations: Readonly<Record<string, OperationExample>> = fixtures.operations;

const METHODS = {
  GET: http.get,
  POST: http.post,
  PUT: http.put,
  PATCH: http.patch,
  DELETE: http.delete,
} as const;

function isMethod(method: string): method is keyof typeof METHODS {
  return method in METHODS;
}

/** `/tickets/{ticketId}` becomes `/tickets/:ticketId`. */
export function toMswPath(path: string): string {
  return path.replace(/\{(\w+)\}/g, ":$1");
}

/**
 * MSW handlers that answer every operation with the shared demo fixtures, so UI work can
 * start before the API exists: one handler per operation. `overrides` replaces the response
 * body of an operation, keyed by operation id. `baseUrl` is needed in Node, where fetch has
 * no origin.
 */
export function createMockHandlers(
  overrides: Readonly<Record<string, JsonBodyType>> = {},
  baseUrl = "",
): HttpHandler[] {
  return Object.entries(operations).map(([operationId, operation]) => {
    if (!isMethod(operation.method)) {
      throw new Error(`Unsupported method ${operation.method} for ${operationId}`);
    }
    const body = overrides[operationId] ?? (operation.response as JsonBodyType);
    return METHODS[operation.method](baseUrl + toMswPath(operation.path), () =>
      HttpResponse.json(body, { status: operation.status }),
    );
  });
}
