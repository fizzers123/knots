import { schemas, type RuleProvenanceMaskedField } from "@vibesoar/contracts-ts";
import { render } from "@testing-library/react";
import { describe, expect, it } from "vitest";

import { I18nProvider } from "../i18n";
import { Provenance } from "./ChangePreview";

/**
 * AN-113: a rule's provenance in the firewall's own answers (the rule list, one rule, the
 * preview's touched rules) follows its masking. Where `maskedFields` names `reason` or
 * `nextReviewAt`, the provenance keeps its rows and shows the CID placeholder, decided from
 * the list only; a cleared reader's provenance shows both values as before.
 */
const REASON = "Finance staff need SMB to Srv-Finance. Opened to all clients until FSSO.";
const MARKER = "[CID masked]";

function provenance(
  reason: string,
  nextReviewAt: string | null,
  maskedFields: readonly RuleProvenanceMaskedField[],
) {
  return schemas.GetFirewallRuleResponse.shape.provenance.parse({
    requestTicketId: "FW-REQ-31402",
    businessOwnerId: "rhuber",
    technicalOwnerGroupId: "network-security",
    reason,
    nextReviewAt,
    maskedFields,
  });
}

function renderProvenance(value: ReturnType<typeof provenance>) {
  return render(
    <I18nProvider>
      <Provenance rule={{ orphaned: false, provenance: value }} />
    </I18nProvider>,
  );
}

describe("a rule's masked provenance", () => {
  it("shows the CID placeholder for a withheld reason and next review", () => {
    const { container } = renderProvenance(provenance(MARKER, null, ["reason", "nextReviewAt"]));

    expect(container.querySelectorAll("[data-cid-masked='true']")).toHaveLength(2);
    expect(container.textContent).not.toContain(MARKER);
    expect(container.textContent).not.toContain("none");
    expect(container.textContent).toContain("FW-REQ-31402");
  });

  it("decides from the list only: a real reason that equals the marker is shown", () => {
    const { container } = renderProvenance(provenance(MARKER, "2027-10-30T14:23:37Z", []));

    expect(container.querySelector("[data-cid-masked='true']")).toBeNull();
    expect(container.textContent).toContain(MARKER);
  });

  it("shows both values to a cleared reader", () => {
    const { container } = renderProvenance(provenance(REASON, "2027-10-30T14:23:37Z", []));

    expect(container.querySelector("[data-cid-masked='true']")).toBeNull();
    expect(container.textContent).toContain(REASON);
    expect(container.textContent).toContain("2027-10-30");
  });

  it("keeps 'none' for a rule with no review scheduled", () => {
    const { container } = renderProvenance(provenance(REASON, null, []));

    expect(container.querySelector("[data-cid-masked='true']")).toBeNull();
    expect(container.textContent).toContain("none");
  });
});
