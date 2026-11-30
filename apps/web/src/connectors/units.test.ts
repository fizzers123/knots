import { ConnectorGateRefusal } from "@vibesoar/contracts-ts";
import { describe, expect, it } from "vitest";

import { appCatalogs } from "../i18n/registry";
import { KNOWN_REASONS, reasonKey } from "./api";
import { eventsRequest, readCompiled, scriptTestPath, templateSource } from "./compiled";
import { justificationProblem } from "./justification";
import { actionIdOf, connectorIdOf, validateVersionSearch, versionOf } from "./paths";
import { connectorAccess, ownerApprovalBlockers, promoteBlockers } from "./permissions";
import { XDR_COMPILED } from "./test/compiledFixture";

describe("readCompiled", () => {
  const view = readCompiled(XDR_COMPILED);

  it("reads the shipped defender-xdr definition", () => {
    expect(view?.id).toBe("defender-xdr");
    expect(view?.auth).toEqual({ scheme: "bearer", slot: "api-token" });
    expect(view?.requests.map((r) => r.name)).toEqual(["alerts_v2", "health", "inventory"]);
    const alerts = view?.requests.find((r) => r.name === "alerts_v2");
    expect(alerts).toMatchObject({
      effect: "read",
      method: "GET",
      path: "/alerts_v2",
      paging: { strategy: "next_link", keep: ["since", "until", "skip", "top"] },
      response: { kind: "envelope", itemsField: "value", nextLinkField: "@odata.nextLink" },
      usedBy: ["events"],
    });
    expect(alerts?.query).toEqual([
      { name: "since", template: "{{ cursor.since | iso8601 }}" },
      { name: "top", template: "{{ page.size }}" },
    ]);
    expect(view?.headers).toEqual([
      { name: "X-Mock-World-Tenant", template: "{{ instance.tenant }}" },
    ]);
    expect(view?.limits).toEqual({ pageSize: 500, maxPages: 200 });
    expect(view === undefined ? undefined : eventsRequest(view)?.name).toBe("alerts_v2");
  });

  it("never carries the base path into a request view", () => {
    expect(JSON.stringify(view?.requests)).not.toContain("/graph/defender-xdr");
  });

  it("maps fields by pointer, from and drop", () => {
    const events = view?.records.find((r) => r.of === "events");
    expect(events?.fields).toContainEqual({
      field: "id",
      kind: "pointer",
      pointer: "/@knots.event/id",
    });
    expect(events?.fields).toContainEqual({
      field: "payload",
      kind: "from",
      pointer: "",
      drop: ["/@knots.event"],
    });
  });

  it("reads actions and queries of a connector plan", () => {
    const plan = readCompiled({
      requests: {
        machine_isolate: {
          effect: "write",
          method: "POST",
          path: {
            parts: [
              { kind: "literal", text: "/machines/" },
              { kind: "placeholder", ref: ["params", "id"], filter: "segment" },
            ],
          },
          body: { comment: { parts: [{ kind: "literal", text: "x" }] } },
          idempotency: { kind: "header", header: "X-Request-Id" },
          nativeDryRunPointer: "/dryRun",
        },
        lookup: {
          effect: "read",
          method: "GET",
          path: { parts: [{ kind: "literal", text: "/m" }] },
        },
      },
      connector: {
        actions: {
          "endpoint.isolate": {
            kind: "script",
            script: "connectors/x/actions/endpoint_isolate.py",
            uses: ["lookup", "machine_isolate"],
            dryRunMode: "preview",
            riskClass: "critical",
            blastRadiusLimit: 3,
          },
        },
        queries: { device: "lookup" },
      },
    });
    const write = plan?.requests.find((r) => r.name === "machine_isolate");
    expect(write?.path).toBe("/machines/{{ params.id | segment }}");
    expect(write?.body).toEqual({ kind: "fields", fields: ["comment"] });
    expect(write?.idempotency).toEqual({ kind: "header", header: "X-Request-Id" });
    expect(write?.nativeDryRun).toBe(true);
    expect(plan?.requests.find((r) => r.name === "lookup")?.usedBy).toEqual([
      "endpoint.isolate",
      "device",
    ]);
    expect(plan?.actions[0]).toMatchObject({
      kind: "script",
      requests: ["lookup", "machine_isolate"],
      riskClass: "critical",
      blastRadiusLimit: 3,
    });
  });

  it("refuses what is not a compiled definition, and drops malformed parts", () => {
    expect(readCompiled(null)).toBeUndefined();
    expect(readCompiled([])).toBeUndefined();
    expect(readCompiled({ id: "x" })).toBeUndefined();
    const partial = readCompiled({
      requests: {
        bad: { effect: "delete", method: "GET", path: {} },
        ok: { effect: "read", method: "GET", path: { parts: [{ kind: "literal", text: "/a" }] } },
      },
    });
    expect(partial?.requests.map((r) => r.name)).toEqual(["ok"]);
    expect(templateSource({ parts: [{ kind: "eval", text: "x" }] })).toBeUndefined();
  });

  it("names a script's test", () => {
    expect(scriptTestPath("connectors/defender-endpoint/actions/endpoint_isolate.py")).toBe(
      "connectors/defender-endpoint/actions/test_endpoint_isolate.py",
    );
    expect(scriptTestPath("connectors/../actions/x.py")).toBeUndefined();
  });
});

describe("the justification (K15, BD-001)", () => {
  it("is trimmed, 20 to 2000 characters, one paragraph of plain text", () => {
    expect(justificationProblem("too short")).toBe("too_short");
    expect(justificationProblem(`   ${"a".repeat(19)}   `)).toBe("too_short");
    expect(justificationProblem("a".repeat(20))).toBeUndefined();
    expect(justificationProblem("a".repeat(2000))).toBeUndefined();
    expect(justificationProblem("a".repeat(2001))).toBe("too_long");
    expect(justificationProblem(`${"a".repeat(20)}\nmore`)).toBe("control_characters");
    expect(justificationProblem(`${"a".repeat(20)}\u0085`)).toBe("control_characters");
    expect(justificationProblem(`${"a".repeat(20)}\u007f`)).toBe("control_characters");
    expect(justificationProblem(`  ${"a".repeat(20)}\n`)).toBeUndefined();
  });
});

describe("who may do what", () => {
  it("mirrors the connector.* rows", () => {
    expect(connectorAccess(["platform_admin"])).toEqual({
      read: true,
      manage: true,
      markDegraded: true,
      stop: true,
      evidence: true,
      approveOwner: false,
      seesHost: true,
    });
    expect(connectorAccess(["soc_lead"])).toEqual({
      read: true,
      manage: false,
      markDegraded: true,
      stop: true,
      evidence: false,
      approveOwner: false,
      seesHost: false,
    });
    expect(connectorAccess(["auditor"])).toEqual({
      read: true,
      manage: false,
      markDegraded: false,
      stop: false,
      evidence: true,
      approveOwner: false,
      seesHost: false,
    });
    expect(connectorAccess(["approver"]).read).toBe(false);
    expect(connectorAccess(["approver"]).approveOwner).toBe(true);
    for (const role of ["analyst_l1", "analyst_l2", "incident_responder", "employee", "root"]) {
      expect(Object.values(connectorAccess([role])).some(Boolean), role).toBe(role === "approver");
    }
    expect(connectorAccess(undefined).read).toBe(false);
  });

  it("explains the four-eyes rule of the promotion", () => {
    const v = {
      status: "in_test",
      authorId: "admin1",
      contributorIds: ["admin3"],
      deployedBy: "admin4",
    };
    expect(promoteBlockers(v, "admin1").map((b) => b.key)).toEqual([
      "connectors.blocker.ownCommit",
    ]);
    expect(promoteBlockers(v, "admin3").map((b) => b.key)).toEqual([
      "connectors.blocker.ownContribution",
    ]);
    expect(promoteBlockers(v, "admin4").map((b) => b.key)).toEqual([
      "connectors.blocker.ownDeployment",
    ]);
    expect(promoteBlockers(v, "admin2")).toEqual([]);
    expect(promoteBlockers({ ...v, status: "validated" }, "admin2").map((b) => b.key)).toEqual([
      "connectors.blocker.notInTest",
    ]);
    expect(ownerApprovalBlockers({ ...v, ownerApprovalRequired: true }, "sbrunner")).toEqual([]);
    expect(
      ownerApprovalBlockers({ ...v, ownerApprovalRequired: true }, "admin1").map((b) => b.key),
    ).toEqual(["connectors.blocker.ownerConflict"]);
    expect(
      ownerApprovalBlockers({ ...v, ownerApprovalRequired: false }, "sbrunner").map((b) => b.key),
    ).toEqual(["connectors.blocker.ownerNotRequired"]);
  });
});

describe("paths", () => {
  it("checks ids and versions before they become links or requests", () => {
    expect(connectorIdOf("defender-xdr")).toBe("defender-xdr");
    for (const bad of ["", "x", "../secrets", "A", "a/b", 7, null])
      expect(connectorIdOf(bad)).toBeUndefined();
    expect(actionIdOf("endpoint.isolate")).toBe("endpoint.isolate");
    expect(actionIdOf("endpoint/isolate")).toBeUndefined();
    expect(versionOf("2")).toBe(2);
    expect(versionOf(3)).toBe(3);
    expect(versionOf("0")).toBeUndefined();
    expect(versionOf("1e3")).toBeUndefined();
    expect(validateVersionSearch({ against: "prod", entity: "x" })).toEqual({
      against: "prod",
      entity: "x",
    });
    expect(validateVersionSearch({ against: 3 })).toEqual({ against: "3" });
    expect(validateVersionSearch({ against: "../x" })).toEqual({});
  });
});

describe("the refusal catalog", () => {
  it("explains every known reason in English", () => {
    const en = appCatalogs().en;
    for (const reason of KNOWN_REASONS) {
      const key = reasonKey(reason);
      expect(key, reason).toBeDefined();
      expect(en[key ?? ""], reason).toBeTruthy();
    }
    expect(reasonKey("made_up")).toBeUndefined();
    expect(reasonKey(undefined)).toBeUndefined();
  });

  it("covers every refusal of the contract's promotion gate", () => {
    for (const reason of Object.values(ConnectorGateRefusal)) {
      expect(KNOWN_REASONS.has(reason), reason).toBe(true);
    }
  });
});
