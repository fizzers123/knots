import {
  getEntity,
  getTicket,
  getTicketContext,
  listChildTickets,
  schemas,
} from "@vibesoar/contracts-ts";
import { describe, expect, it } from "vitest";

import { callApi } from "../shell/api";
import { server } from "../shell/test/server";
import { DEV_REQUEST_ID, DEV_RULE_88, handlers } from "./devHandlers";
import { entityPathId } from "./queries";

describe("dev mocks of the side peek walk", () => {
  it("serve rule #88 and its request, valid against the contract", async () => {
    server.use(...handlers);
    const rule = await callApi(getEntity(entityPathId(DEV_RULE_88)), schemas.GetEntityResponse);
    expect(rule.kind).toBe("firewall_rule");
    const request = await callApi(getTicket(DEV_REQUEST_ID), schemas.GetTicketResponse);
    expect(request).toMatchObject({ id: DEV_REQUEST_ID, type: "firewall_request" });
    expect(
      await callApi(getTicketContext(DEV_REQUEST_ID), schemas.GetTicketContextResponse),
    ).toEqual([]);
    expect(
      await callApi(listChildTickets(DEV_REQUEST_ID), schemas.ListChildTicketsResponse),
    ).toEqual([]);
  });

  it("leave every other id to the contract fixtures", async () => {
    server.use(...handlers);
    const other = await callApi(getTicket("SEC-INC-48213"), schemas.GetTicketResponse);
    expect(other.id).toBe("SEC-INC-48213");
    const device = await callApi(
      getEntity(entityPathId("device:laptop-zh-0412")),
      schemas.GetEntityResponse,
    );
    expect(device.kind).toBe("device");
  });
});
