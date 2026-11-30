import { QueryClient } from "@tanstack/react-query";
import { describe, expect, it } from "vitest";

import { session, PFREI } from "../roles/test/fixtures";
import { applySession, meQueryOptions } from "./queries";

describe("applySession on a role change (LV-041)", () => {
  it("replaces the session and marks every other query stale", async () => {
    const client = new QueryClient();
    client.setQueryData(meQueryOptions.queryKey, session(PFREI));
    client.setQueryData(["queues"], []);
    client.setQueryData(["approvals", "inbox"], { items: [] });
    const lead = session({ ...PFREI, active: { analyst_l2: 6, soc_lead: 8 } });
    await applySession(client, lead);
    expect(client.getQueryData(meQueryOptions.queryKey)).toEqual(lead);
    expect(client.getQueryState(meQueryOptions.queryKey)?.isInvalidated).toBe(false);
    expect(client.getQueryState(["queues"])?.isInvalidated).toBe(true);
    expect(client.getQueryState(["approvals", "inbox"])?.isInvalidated).toBe(true);
  });
});
