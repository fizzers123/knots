import { screen, within } from "@testing-library/react";
import { describe, expect, it } from "vitest";

import { serveMe } from "../findings/test/helpers";
import { CASE_ID, serveCase } from "../insider/test/fixtures";
import { renderApp } from "../shell/test/render";
import { requestedUrls } from "../shell/test/server";

describe("an insider case id on the ticket page (AN-025, ADR 0029 IR3)", () => {
  it("goes to the case page without a getTicket call (it answers 404 for a case, AN-022), which shows the SOC the stub", async () => {
    serveMe(["analyst_l2"], ["soc-l2"], "rkeller");
    const asked = serveCase({ caseStatus: 404 });
    const before = requestedUrls.length;
    const { router } = await renderApp(`/tickets/${CASE_ID}`);
    const stub = await screen.findByTestId("insider-stub");
    expect(within(stub).getByText(CASE_ID)).toBeTruthy();
    expect(router.state.location.pathname).toBe(`/insider-cases/${CASE_ID}`);
    const calls = requestedUrls.slice(before).map((url) => new URL(url).pathname);
    expect(calls.filter((path) => path.startsWith(`/api/v1/tickets/${CASE_ID}`))).toEqual([]);
    expect(asked).not.toContain("getTicket");
    expect(asked).toEqual(expect.arrayContaining(["case", "stub"]));
  });
});
