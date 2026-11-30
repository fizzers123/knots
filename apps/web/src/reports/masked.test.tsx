import { screen, within } from "@testing-library/react";
import { http, HttpResponse } from "msw";
import { describe, expect, it } from "vitest";

import { serveMe, workItem } from "../findings/test/helpers";
import { renderApp } from "../shell/test/render";
import { apiUrl, server } from "../shell/test/server";

/**
 * AN-083: converting a report never copies a masked title into the new incident: a field
 * the report's `maskedFields` names starts empty. A real title that reads like the marker
 * is copied like any title.
 */
const REPORT = {
  id: "SEC-RPT-50120",
  type: "security_report",
  title: "[CID masked]",
  state: "triage",
  priority: "high",
};

async function prefilledTitle(maskedFields: string[]): Promise<string> {
  serveMe(["analyst_l1"]);
  const classification = maskedFields.length > 0 ? "cid" : "confidential";
  server.use(
    http.get(apiUrl(`/tickets/${REPORT.id}`), () =>
      HttpResponse.json({
        ...workItem({ ...REPORT, classification }),
        assigneeId: "rkeller",
        maskedFields,
      }),
    ),
  );
  const { user } = await renderApp(`/tickets/${REPORT.id}`);
  const panel = await screen.findByRole("region", { name: "Triage" });
  await user.click(await within(panel).findByRole("button", { name: "Convert to incident" }));
  return (within(panel).getByLabelText("Incident title") as HTMLInputElement).value;
}

describe("converting a masked report (AN-083)", { timeout: 20_000 }, () => {
  it("leaves the incident title empty when the report's title is masked", async () => {
    expect(await prefilledTitle(["title"])).toBe("");
  });

  it("copies a real title that reads like the marker", async () => {
    expect(await prefilledTitle([])).toBe("[CID masked]");
  });
});
