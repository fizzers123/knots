import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { operations, schemas } from "@vibesoar/contracts-ts";
import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { http, HttpResponse } from "msw";
import type { ReactNode } from "react";
import { describe, expect, it } from "vitest";

import { I18nProvider } from "../i18n";
import { apiUrl, server } from "../shell/test/server";
import { renderApp } from "../shell/test/render";
import { ChangeWorkflowPanel } from "./ChangeWorkflowPanel";
import { ProposeChangeForm } from "./ProposeChangeForm";
import { checkProposal, initialValues, isNetwork, parseAddresses } from "./proposal";
import { checkRequest, RequestRuleForm, requestBody } from "./RequestRuleForm";

/**
 * FT-010: "Propose a change" to a firewall rule: the form's checks, the preview (paths,
 * risk, conflicts, provenance) before submit, the proposal, a new-rule request from a
 * ticket, and the FW-CHG workflow (dry run, confirmation, step-up, verify).
 */
const RULE_88 = "firewall_rule:fw-zh-01-88";
const INCIDENT = "SEC-INC-48213";
const CHANGE = "FW-CHG-48231";
const FINANCE = "Finance-Clients-Net 192.0.2.128/28";

const RULE = schemas.GetFirewallRuleResponse.parse(operations["getFirewallRule"]?.response);
const PREVIEW = schemas.PreviewFirewallChangeResponse.parse(
  operations["previewFirewallChange"]?.response,
);
const CHANGE_BODY = operations["getFirewallChange"]?.response as Record<string, unknown>;
const LISTS = {
  sourceAddresses: RULE.rule.sourceAddresses,
  destinationAddresses: RULE.rule.destinationAddresses,
  services: RULE.rule.services,
};

function wrap(node: ReactNode) {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  const user = userEvent.setup();
  render(
    <QueryClientProvider client={client}>
      <I18nProvider>{node}</I18nProvider>
    </QueryClientProvider>,
  );
  return { user, client };
}

describe("the proposal's checks", () => {
  it("accepts networks with zero host bits only", () => {
    expect(isNetwork("192.0.2.128/28")).toBe(true);
    expect(isNetwork("192.0.2.129/28")).toBe(false);
    expect(isNetwork("192.0.2.0/33")).toBe(false);
    expect(isNetwork("2001:db8::/32")).toBe(true);
    expect(isNetwork("finance")).toBe(false);
  });

  it("names the line of a malformed address object", () => {
    expect(parseAddresses("Office 192.0.2.0/24\nbroken")).toEqual({
      key: "firewall.propose.error.addressLine",
      params: { line: 2 },
    });
    expect(parseAddresses("A 192.0.2.0/24\nA 192.0.2.128/28")).toEqual({
      key: "firewall.propose.error.duplicate",
    });
  });

  it("sends only the lists that change", () => {
    const values = { ...initialValues(LISTS, INCIDENT), sourceAddresses: FINANCE, reasonMd: "x" };
    const { body, errors } = checkProposal(RULE_88, LISTS, values);
    expect(errors).toEqual({});
    expect(body).toEqual({
      sourceTicketId: INCIDENT,
      ruleId: RULE_88,
      kind: "narrow",
      reasonMd: "x",
      sourceAddresses: [{ name: "Finance-Clients-Net", network: "192.0.2.128/28" }],
    });
  });

  it("refuses an unchanged proposal, a missing reason and a missing ticket", () => {
    const unchanged = checkProposal(RULE_88, LISTS, {
      ...initialValues(LISTS, ""),
      reasonMd: "",
    });
    expect(unchanged.body).toBeUndefined();
    expect(Object.keys(unchanged.errors).sort()).toEqual(["reasonMd", "sourceTicketId"]);
    const same = checkProposal(RULE_88, LISTS, {
      ...initialValues(LISTS, INCIDENT),
      reasonMd: "x",
    });
    expect(same.errors.sourceAddresses?.key).toBe("firewall.propose.error.noChange");
  });

  it("removes a rule without lists", () => {
    const { body } = checkProposal(RULE_88, LISTS, {
      ...initialValues(LISTS, INCIDENT),
      kind: "disable",
      reasonMd: "Unused since the FSSO migration.",
    });
    expect(body).toEqual({
      sourceTicketId: INCIDENT,
      ruleId: RULE_88,
      kind: "disable",
      reasonMd: "Unused since the FSSO migration.",
    });
  });
});

describe("proposing a change to rule #88", () => {
  async function fill(user: ReturnType<typeof userEvent.setup>) {
    const sources = screen.getByRole("textbox", { name: /^Sources/ });
    await user.clear(sources);
    await user.type(sources, FINANCE);
    await user.type(
      screen.getByRole("textbox", { name: /^Reason/ }),
      "The infected laptop reached FS-ZH01 through #88. Finance only.",
    );
  }

  it("previews before submit, then creates the FW-CHG", async () => {
    const previews: unknown[] = [];
    const proposals: unknown[] = [];
    server.use(
      http.post(apiUrl("/firewall/changes/preview"), async ({ request }) => {
        previews.push(await request.json());
        return HttpResponse.json(PREVIEW);
      }),
      http.post(apiUrl("/firewall/changes"), async ({ request }) => {
        proposals.push(await request.json());
        return HttpResponse.json({ ...CHANGE_BODY, ticketId: CHANGE }, { status: 201 });
      }),
    );
    const { user } = wrap(
      <ProposeChangeForm rule={RULE} sourceTicketId={INCIDENT} headingLevel={2} />,
    );
    await fill(user);
    const submit = screen.getByRole("button", { name: "Submit the proposal" });
    expect(submit).toHaveProperty("disabled", true);

    await user.click(screen.getByRole("button", { name: "Preview" }));
    const preview = await screen.findByRole("region", { name: "What the change would do" });
    expect(previews).toHaveLength(1);
    expect(previews[0]).toMatchObject({
      kind: "narrow",
      sourceTicketId: INCIDENT,
      ruleId: RULE_88,
    });
    expect(preview.textContent).toContain("Sources");
    expect(within(preview).getByText("High", { selector: "p[data-risk] *" })).toBeTruthy();
    const paths = within(preview).getByRole("table");
    const rows = within(paths).getAllByRole("row").slice(1);
    expect(rows.map((r) => r.getAttribute("data-kept"))).toEqual(["false", "true"]);
    expect(rows[0]?.textContent).toContain("Allowed by rule #88");
    expect(rows[0]?.textContent).toContain("Denied: no rule matches");
    const touched = within(preview).getByText(/^#88 /).closest("li");
    expect(touched?.textContent).toContain("FW-REQ-31402");
    expect(touched?.textContent).toContain("rhuber");
    expect(within(preview).getByRole("link", { name: "FW-REQ-31402" })).toBeTruthy();

    expect(submit).toHaveProperty("disabled", false);
    await user.click(submit);
    await screen.findByText(`${CHANGE} created.`);
    expect(proposals).toEqual(previews);
    expect(screen.getByRole("link", { name: `Open ${CHANGE}` }).getAttribute("href")).toBe(
      `/tickets/${CHANGE}`,
    );
  });

  it("asks for a new preview after an edit", async () => {
    server.use(http.post(apiUrl("/firewall/changes/preview"), () => HttpResponse.json(PREVIEW)));
    const { user } = wrap(
      <ProposeChangeForm rule={RULE} sourceTicketId={INCIDENT} headingLevel={2} />,
    );
    await fill(user);
    await user.click(screen.getByRole("button", { name: "Preview" }));
    await screen.findByRole("region", { name: "What the change would do" });
    await user.type(screen.getByRole("textbox", { name: /^Reason/ }), " Today.");
    expect(screen.queryByRole("region", { name: "What the change would do" })).toBeNull();
    expect(screen.getByRole("button", { name: "Submit the proposal" })).toHaveProperty(
      "disabled",
      true,
    );
  });

  it("shows the field errors and sends nothing when the form is invalid", async () => {
    const previews: unknown[] = [];
    server.use(
      http.post(apiUrl("/firewall/changes/preview"), () => {
        previews.push(1);
        return HttpResponse.json(PREVIEW);
      }),
    );
    const { user } = wrap(<ProposeChangeForm rule={RULE} sourceTicketId="" headingLevel={2} />);
    const sources = screen.getByRole("textbox", { name: /^Sources/ });
    await user.clear(sources);
    await user.type(sources, "Finance 192.0.2.129/28");
    await user.click(screen.getByRole("button", { name: "Preview" }));
    expect(screen.getByText("Name the work item the change comes from.")).toBeTruthy();
    expect(
      screen.getByText("Line 1: the network must be in CIDR notation with zero host bits."),
    ).toBeTruthy();
    expect(screen.getByText("Give a reason.")).toBeTruthy();
    expect(sources.getAttribute("aria-invalid")).toBe("true");
    expect(previews).toEqual([]);
  });

  it("says why the API refused: a narrowing that widens", async () => {
    server.use(
      http.post(apiUrl("/firewall/changes/preview"), () =>
        HttpResponse.json(
          {
            code: "validation_failed",
            message: "x",
            details: { field: "sourceAddresses", reason: "not_narrowing" },
          },
          { status: 422 },
        ),
      ),
    );
    const { user } = wrap(
      <ProposeChangeForm rule={RULE} sourceTicketId={INCIDENT} headingLevel={2} />,
    );
    await fill(user);
    await user.click(screen.getByRole("button", { name: "Preview" }));
    const alert = await screen.findByRole("alert");
    expect(alert.textContent).toContain("Choose Modify to widen it.");
  });

  it("says why the API refused: a known name with another network (FT-090)", async () => {
    server.use(
      http.post(apiUrl("/firewall/changes/preview"), () =>
        HttpResponse.json(
          {
            code: "validation_failed",
            message: "x",
            details: { field: "sourceAddresses", reason: "address_object_renamed" },
          },
          { status: 422 },
        ),
      ),
    );
    const { user } = wrap(
      <ProposeChangeForm rule={RULE} sourceTicketId={INCIDENT} headingLevel={2} />,
    );
    await fill(user);
    await user.click(screen.getByRole("button", { name: "Preview" }));
    const alert = await screen.findByRole("alert");
    expect(alert.textContent).toContain("Give the new network a new name");
  });

  it("offers narrow, modify and remove, and hides the lists for a removal", async () => {
    const { user } = wrap(
      <ProposeChangeForm rule={RULE} sourceTicketId={INCIDENT} headingLevel={2} />,
    );
    const kinds = screen.getByRole("group", { name: "Change" });
    expect(
      within(kinds)
        .getAllByRole("radio")
        .map((r) => r.getAttribute("value")),
    ).toEqual(["narrow", "modify", "disable"]);
    await user.click(within(kinds).getByRole("radio", { name: "Remove (disable)" }));
    expect(screen.queryByRole("textbox", { name: /^Sources/ })).toBeNull();
  });
});

describe("the propose card on a security work item", () => {
  it("is on the incident and opens the form for a chosen rule", async () => {
    const base = operations["getTicket"]?.response as Record<string, unknown>;
    const ticket = schemas.GetTicketResponse.parse({ ...base, id: INCIDENT, type: "incident" });
    server.use(
      http.get(apiUrl(`/tickets/${INCIDENT}`), () => HttpResponse.json(ticket)),
      http.get(apiUrl("/firewall/rules"), () => HttpResponse.json([RULE])),
    );
    const { user } = await renderApp(`/tickets/${INCIDENT}`);
    const card = await screen.findByRole("region", { name: "Propose a firewall change" });
    await user.click(within(card).getByRole("button", { name: "Change a rule" }));
    await user.selectOptions(within(card).getByRole("combobox", { name: "Rule" }), RULE.id);
    const ticketField = within(card).getByRole("textbox", { name: "From work item" });
    expect((ticketField as HTMLInputElement).value).toBe(INCIDENT);
  });
});

describe("requesting a new rule from a ticket", () => {
  const values = {
    environment: "PROD" as const,
    sourceZoneId: "zone:office-clients",
    destinationZoneId: "zone:srv-finance",
    service: "smb" as const,
    justification: "Raised from SEC-INC-48213: file share for the new team.",
  };

  it("checks the fields and builds the portal body with zones", () => {
    expect(checkRequest({ ...values, destinationZoneId: values.sourceZoneId })).toEqual({
      destinationZoneId: "firewall.request.error.sameZone",
    });
    expect(requestBody(values)).toEqual({
      sourceId: "zone:office-clients",
      destinationId: "zone:srv-finance",
      service: "smb",
      environment: "PROD",
      justification: values.justification,
    });
  });

  it("analyses the path first and shows the rule that already allows it", async () => {
    const zones = {
      items: [
        { id: "zone:office-clients", kind: "zone", name: "Office-Clients" },
        { id: "zone:srv-finance", kind: "zone", name: "Srv-Finance" },
      ],
      nextCursor: null,
    };
    const requests: unknown[] = [];
    server.use(
      http.get(apiUrl("/portal/firewall-objects"), () => HttpResponse.json(zones)),
      http.get(apiUrl("/firewall/rules"), () => HttpResponse.json([RULE])),
      http.get(apiUrl("/firewall/paths"), () =>
        HttpResponse.json({
          reachable: true,
          ruleId: RULE.id,
          action: "accept",
          matchingRuleIds: [RULE.id],
        }),
      ),
      http.post(apiUrl("/portal/firewall-requests"), async ({ request }) => {
        requests.push(await request.json());
        const mine = operations["createFirewallRequest"]?.response as Record<string, unknown>;
        return HttpResponse.json({ ...mine, ticketId: "FW-REQ-48300" }, { status: 201 });
      }),
    );
    const { user } = wrap(<RequestRuleForm ticketId={INCIDENT} />);
    await screen.findAllByRole("option", { name: "Srv-Finance" });
    await user.selectOptions(
      screen.getByRole("combobox", { name: "Source zone" }),
      "zone:office-clients",
    );
    await user.selectOptions(
      screen.getByRole("combobox", { name: "Destination zone" }),
      "zone:srv-finance",
    );
    await user.selectOptions(screen.getByRole("combobox", { name: "Service" }), "smb");
    expect(
      (screen.getByRole("textbox", { name: "Justification" }) as HTMLTextAreaElement).value,
    ).toContain(INCIDENT);
    await user.click(screen.getByRole("button", { name: "Preview" }));
    const preview = await screen.findByTestId("firewall-request-preview");
    expect(preview.textContent).toContain("Rule #88 already allows this path.");
    await waitFor(() => expect(preview.textContent).toContain("FW-REQ-31402"));
    await user.click(screen.getByRole("button", { name: "Submit the request" }));
    await screen.findByText("FW-REQ-48300 created.");
    expect(requests).toEqual([
      expect.objectContaining({
        sourceId: "zone:office-clients",
        destinationId: "zone:srv-finance",
      }),
    ]);
  });
});

describe("the FW-CHG workflow after the proposal", () => {
  function serveChange(state: string, extra: Record<string, unknown> = {}) {
    server.use(
      http.get(apiUrl(`/firewall/changes/${CHANGE}`), () =>
        HttpResponse.json({ ...CHANGE_BODY, ticketId: CHANGE, state, ...extra }),
      ),
    );
  }

  it("names the four eyes and never lets the requester approve", async () => {
    serveChange("waiting_for_approval");
    wrap(<ChangeWorkflowPanel ticketId={CHANGE} />);
    const panel = await screen.findByRole("region", { name: "Approval, push and verification" });
    expect(panel.textContent).toContain("first the rule owner (rhuber)");
    expect(panel.textContent).toContain("The requester (rkeller) can never approve.");
  });

  it("pushes only after a dry run and a confirmation, and asks for MFA", async () => {
    serveChange("approved");
    const pushes: unknown[] = [];
    server.use(
      http.post(apiUrl(`/firewall/changes/${CHANGE}/push`), async ({ request }) => {
        const body = (await request.json()) as Record<string, unknown>;
        pushes.push(body);
        if (body.dryRun === true) {
          return HttpResponse.json({
            dryRun: true,
            steps: [{ actionId: "firewall.update_policy", message: "Would update policy 88." }],
            change: { ...CHANGE_BODY, ticketId: CHANGE, state: "approved" },
          });
        }
        return HttpResponse.json(
          {
            code: "step_up_required",
            message: "x",
            details: { stepUpUrl: "/api/v1/auth/step-up" },
          },
          { status: 401 },
        );
      }),
    );
    const { user } = wrap(<ChangeWorkflowPanel ticketId={CHANGE} />);
    const push = await screen.findByRole("button", { name: "Push to the firewall" });
    const confirm = screen.getByRole("checkbox");
    expect(push).toHaveProperty("disabled", true);
    expect(confirm).toHaveProperty("disabled", true);

    await user.click(screen.getByRole("button", { name: "Preview the push (dry run)" }));
    const dryRun = await screen.findByTestId("firewall-dry-run");
    expect(dryRun.textContent).toContain("firewall.update_policy: Would update policy 88.");
    expect(push).toHaveProperty("disabled", true);
    await user.click(confirm);
    await user.click(push);
    const mfa = await screen.findByRole("link", { name: "Verify with MFA" });
    expect(mfa.getAttribute("href")).toMatch(/^\/api\/v1\/auth\/step-up\?returnTo=/);
    expect(pushes).toEqual([{ dryRun: true }, { confirm: true }]);
  });

  it("verifies a pushed change and shows the checks", async () => {
    const verification = {
      status: "passed",
      verifiedBy: "bfrei",
      verifiedAt: "2026-10-30T09:00:00Z",
      checks: [{ name: "rule_matches_proposal", passed: true, message: "ok" }],
    };
    let current: Record<string, unknown> = {
      ...CHANGE_BODY,
      ticketId: CHANGE,
      state: "implemented",
    };
    server.use(
      http.get(apiUrl(`/firewall/changes/${CHANGE}`), () => HttpResponse.json(current)),
      http.post(apiUrl(`/firewall/changes/${CHANGE}/verify`), () => {
        current = { ...current, state: "closed", verification };
        return HttpResponse.json(current);
      }),
    );
    const { user } = wrap(<ChangeWorkflowPanel ticketId={CHANGE} />);
    await user.click(await screen.findByRole("button", { name: "Verify on the firewall" }));
    await screen.findByText("Verified by bfrei: the firewall matches the proposal.");
    expect(screen.getByText("Passed: the rule matches the approved proposal")).toBeTruthy();
    expect(screen.queryByRole("button", { name: "Verify on the firewall" })).toBeNull();
  });
});
