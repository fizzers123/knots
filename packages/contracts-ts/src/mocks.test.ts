import { setupServer } from "msw/node";
import { afterAll, beforeAll, describe, expect, it } from "vitest";

import { GetTicketResponse } from "./generated/zod/index";
import { createMockHandlers, operations, toMswPath } from "./mocks";

const BASE = "http://vibesoar.test";
const server = setupServer(...createMockHandlers({}, BASE));

beforeAll(() => {
  server.listen({ onUnhandledFrame: "error" });
});
afterAll(() => {
  server.close();
});

describe("mock API", () => {
  it("converts OpenAPI paths to MSW paths", () => {
    expect(toMswPath("/api/v1/tickets/{ticketId}/comments/{entryId}")).toBe(
      "/api/v1/tickets/:ticketId/comments/:entryId",
    );
  });

  it("serves the demo incident", async () => {
    const response = await fetch(`${BASE}/api/v1/tickets/SEC-INC-48213`);
    expect(response.status).toBe(200);
    const ticket = GetTicketResponse.parse(await response.json());
    expect(ticket.id).toBe("SEC-INC-48213");
  });

  it("uses the documented status code", async () => {
    const response = await fetch(`${BASE}/api/v1/tickets`, { method: "POST", body: "{}" });
    expect(response.status).toBe(operations["createTicket"]?.status);
  });
});
