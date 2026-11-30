import { screen, within } from "@testing-library/react";
import { afterEach, describe, expect, it } from "vitest";

import { renderApp } from "../shell/test/render";
import { serveQueue, stopRecording, ticket } from "./test/fixtures";

afterEach(() => stopRecording());

/**
 * AN-083: a queue row shows the placeholder where the row's `maskedFields` names a field, and
 * a real title that reads like the marker as text. The UI decides from the list only.
 */
const MASKED = ticket({
  id: "SEC-INC-48390",
  type: "incident",
  state: "new",
  classification: "cid",
  title: "[CID masked]",
  maskedFields: ["title", "descriptionMd"],
});
const LOOKALIKE = ticket({
  id: "SEC-INC-48391",
  type: "incident",
  state: "new",
  title: "[CID masked]",
  maskedFields: [],
});

async function rowOf(id: string): Promise<HTMLElement> {
  const main = screen.getByRole("main");
  const link = await within(main).findByRole("link", { name: id });
  const row = link.closest("tr");
  if (row === null) throw new Error(`no row for ${id}`);
  return row;
}

describe("masked fields in the queue (AN-083)", () => {
  it("shows the placeholder for a masked title and a lookalike as text", async () => {
    serveQueue({ tickets: { "soc-l2": [MASKED, LOOKALIKE] } });
    await renderApp("/queues/soc-l2", { entityDrawer: false });

    const masked = await rowOf(MASKED.id);
    expect(masked.querySelector("[data-cid-masked]")).not.toBeNull();
    expect(masked.textContent).toContain("Client data masked");
    expect(masked.textContent).not.toContain("[CID masked]");
    expect(masked.querySelector('[title="[CID masked]"]')).toBeNull();

    const lookalike = await rowOf(LOOKALIKE.id);
    expect(lookalike.querySelector("[data-cid-masked]")).toBeNull();
    expect(lookalike.textContent).toContain("[CID masked]");
  });
});
