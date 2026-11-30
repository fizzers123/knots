import { describe, expect, it } from "vitest";
import { z } from "zod";

import * as generated from "./generated/zod/index";
import { operations } from "./mocks";

const registry: Readonly<Record<string, unknown>> = generated;

function schema(name: string): z.ZodType | undefined {
  const value = registry[name];
  return value instanceof z.ZodType ? value : undefined;
}

const cases = Object.entries(operations);
const pascal = (id: string) => id.charAt(0).toUpperCase() + id.slice(1);

describe("generated zod schemas agree with the Python models on the shared fixtures", () => {
  it.each(cases)("%s accepts the response example", (operationId, operation) => {
    const responseSchema = schema(`${pascal(operationId)}Response`);
    expect(responseSchema, `${pascal(operationId)}Response is missing`).toBeDefined();
    expect(responseSchema?.safeParse(operation.response).error).toBeUndefined();
  });

  it.each(cases.filter(([, op]) => op.body !== undefined))(
    "%s accepts the body example",
    (operationId, operation) => {
      const bodySchema = schema(`${pascal(operationId)}Body`);
      expect(bodySchema, `${pascal(operationId)}Body is missing`).toBeDefined();
      expect(bodySchema?.safeParse(operation.body).error).toBeUndefined();
    },
  );

  it.each(cases.filter(([, op]) => op.invalidBody !== undefined))(
    "%s rejects the invalid body example",
    (operationId, operation) => {
      expect(schema(`${pascal(operationId)}Body`)?.safeParse(operation.invalidBody).success).toBe(
        false,
      );
    },
  );
});
