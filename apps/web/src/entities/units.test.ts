import { operations, schemas } from "@vibesoar/contracts-ts";
import { describe, expect, it } from "vitest";

import { createTranslator, appCatalogs } from "../i18n";
import {
  MAX_TRAIL,
  entityKeyOf,
  isEntityId,
  isWorkItemId,
  pushTrail,
  readDrawerState,
  readHostState,
  withDrawer,
  withPeek,
} from "./drawerState";
import { actionsForKind } from "./EntityActions";
import { formatDate, formatValue } from "./format";
import { entityPathId } from "./queries";
import { relatedGroups } from "./RelatedEntities";
import { firstSection } from "./WorkItemPeek";
import { LAPTOP, OFFICE_CLIENTS, RULE_88, SRV_FINANCE, HUBER, neighbourhoodOf } from "./test/graph";

const t = createTranslator(appCatalogs(), "en", { strict: true });

describe("drawer URL state", () => {
  it("accepts only contract entity ids", () => {
    expect(isEntityId(LAPTOP)).toBe(true);
    expect(isEntityId("device")).toBe(false);
    expect(isEntityId("device:with space")).toBe(false);
    expect(isEntityId("device:a/b")).toBe(false);
    expect(isEntityId(42)).toBe(false);
  });

  it("reads the open entity and a validated, bounded back stack", () => {
    const trail = Array.from({ length: MAX_TRAIL + 5 }, (_, i) => `device:d${i}`);
    const state = readDrawerState({ entity: RULE_88, entityTrail: [...trail, "bad id", 3] });
    expect(state.entityId).toBe(RULE_88);
    expect(state.trail).toHaveLength(MAX_TRAIL);
    expect(state.trail.at(-1)).toBe(`device:d${MAX_TRAIL + 4}`);
    expect(readDrawerState({ entity: "nope", entityTrail: "x" })).toEqual({
      entityId: undefined,
      trail: [],
    });
  });

  it("sets and clears the drawer without touching other search params", () => {
    const open = withDrawer({ tab: "activity", entityTrail: ["device:old"] }, RULE_88, [LAPTOP]);
    expect(open).toEqual({ tab: "activity", entity: RULE_88, entityTrail: [LAPTOP] });
    expect(withDrawer(open, LAPTOP)).toEqual({ tab: "activity", entity: LAPTOP });
    expect(withDrawer(open, undefined)).toEqual({ tab: "activity" });
  });

  it("accepts only contract work item ids for the peek", () => {
    expect(isWorkItemId("FW-REQ-31402")).toBe(true);
    expect(isWorkItemId("SEC-INC-48213")).toBe(true);
    expect(isWorkItemId("fw-req-31402")).toBe(false);
    expect(isWorkItemId("../admin")).toBe(false);
    expect(isWorkItemId(RULE_88)).toBe(false);
    expect(isWorkItemId(31402)).toBe(false);
  });

  it("shows one thing: the entity, else a valid peek, else nothing", () => {
    expect(readHostState({ peek: "FW-REQ-31402", entityTrail: [RULE_88] })).toEqual({
      kind: "peek",
      ticketId: "FW-REQ-31402",
      trail: [RULE_88],
    });
    expect(readHostState({ peek: "FW-REQ-31402", entity: LAPTOP })).toEqual({
      kind: "entity",
      entityId: LAPTOP,
      trail: [],
    });
    expect(readHostState({ peek: "<script>", entityTrail: [RULE_88] })).toEqual({
      kind: "closed",
      trail: [RULE_88],
    });
  });

  it("opening the peek closes the entity and the other way round; page keys stay", () => {
    const drawer = withDrawer({ tab: "network" }, RULE_88);
    const peek = withPeek(drawer, "FW-REQ-31402", [RULE_88]);
    expect(peek).toEqual({ tab: "network", peek: "FW-REQ-31402", entityTrail: [RULE_88] });
    expect(withDrawer(peek, LAPTOP)).toEqual({ tab: "network", entity: LAPTOP });
    expect(withPeek(peek, undefined)).toEqual({ tab: "network" });
    expect(withDrawer(peek, undefined)).toEqual({ tab: "network" });
  });

  it("peeks at a case's first context section and at anything else's details", () => {
    expect(firstSection({ type: "incident" }, undefined)).toBe("endpoint");
    expect(firstSection({ type: "threat_hunt" }, [])).toBe("endpoint");
    expect(firstSection({ type: "firewall_request" }, undefined)).toBe("overview");
    expect(firstSection({ type: "access_request" }, [])).toBe("overview");
  });

  it("caps the back stack when pushing", () => {
    const full = Array.from({ length: MAX_TRAIL }, (_, i) => `device:d${i}`);
    const next = pushTrail(full, LAPTOP);
    expect(next).toHaveLength(MAX_TRAIL);
    expect(next.at(-1)).toBe(LAPTOP);
    expect(next[0]).toBe("device:d1");
  });

  it("takes the key part of an id", () => {
    expect(entityKeyOf(RULE_88)).toBe("fw-zh-01-88");
    expect(entityKeyOf("ip:2001:db8::1")).toBe("2001:db8::1");
  });

  it("encodes ids for the API path but keeps the kind separator", () => {
    expect(entityPathId(LAPTOP)).toBe(LAPTOP);
    expect(entityPathId("file:a?b#c%d")).toBe("file:a%3Fb%23c%25d");
  });
});

describe("relatedGroups", () => {
  it("groups neighbours by edge kind and direction", () => {
    const groups = relatedGroups(neighbourhoodOf(RULE_88));
    expect(groups.map((g) => [g.key, g.entities.map((e) => e.displayName)])).toEqual([
      ["allowed_by.out", ["Office-Clients"]],
      ["grants_access_to.out", ["Srv-Finance"]],
      ["owns.in", ["R. Huber"]],
    ]);
    expect(groups[2]?.entities[0]?.id).toBe(HUBER);
  });

  it("uses the key when the neighbour is not in the response, and skips duplicates", () => {
    const groups = relatedGroups({
      root: OFFICE_CLIENTS,
      depth: 1,
      entities: [],
      edges: [
        { from: LAPTOP, to: OFFICE_CLIENTS, kind: "located_in" },
        { from: LAPTOP, to: OFFICE_CLIENTS, kind: "located_in" },
        { from: RULE_88, to: SRV_FINANCE, kind: "allowed_by" },
      ],
    });
    expect(groups).toEqual([
      { key: "located_in.in", entities: [{ id: LAPTOP, displayName: "laptop-zh-0412" }] },
    ]);
  });

  it("has a label for every edge kind in both directions", () => {
    for (const kind of schemas.GetEntityNeighbourhoodResponse.shape.edges.element.shape.kind
      .options) {
      expect(t(`entities.edge.${kind}.out`)).not.toBe("");
      expect(t(`entities.edge.${kind}.in`)).not.toBe("");
    }
  });
});

describe("actionsForKind", () => {
  const catalog = schemas.ListActionsResponse.parse(operations.listActions?.response);

  it("matches actions by their target parameter", () => {
    expect(actionsForKind(catalog, "device").map((a) => a.id)).toEqual(["endpoint.isolate"]);
    expect(actionsForKind(catalog, "user")).toEqual([]);
    const [isolate] = catalog;
    if (isolate === undefined) throw new Error("fixture catalog is empty");
    const ruleAction = {
      ...isolate,
      id: "firewall.disable_rule",
      paramsSchema: { properties: { ruleId: {} } },
    };
    expect(actionsForKind([ruleAction], "firewall_rule")).toHaveLength(1);
  });
});

describe("formatting", () => {
  it("formats attribute values as text", () => {
    expect(formatValue(true, "en", t)).toBe("Yes");
    expect(formatValue(null, "en", t)).toBe("Not set");
    expect(formatValue(18233, "en", t)).toBe("18,233");
    expect(formatValue(["SMB", 445], "en", t)).toBe("SMB, 445");
    expect(formatValue({ a: 1 }, "en", t)).toBe('{"a":1}');
    expect(formatValue("<b>x</b>", "en", t)).toBe("<b>x</b>");
  });

  it("formats dates in the bank's time zone", () => {
    expect(formatDate("2026-12-31T23:30:00Z", "en")).toBe("Jan 1, 2027");
    expect(formatDate("not a date", "en")).toBe("not a date");
  });
});
