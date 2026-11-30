import { describe, expect, it } from "vitest";

import { createTranslator, appCatalogs } from "../i18n";
import { optionLabel, paramHelp, paramLabel } from "./labels";
import {
  buildParams,
  countListedTargets,
  humanize,
  initialValues,
  parseParamsSchema,
} from "./params";
import { ISOLATE, PURGE, SCAN, UPDATE_POLICY } from "./test/fixtures";

describe("parseParamsSchema", () => {
  it("reads the catalog's flat schemas", () => {
    expect(parseParamsSchema(ISOLATE.paramsSchema)).toEqual({
      supported: true,
      fields: [{ name: "deviceIds", kind: "string_list", required: true }],
    });
    expect(parseParamsSchema(SCAN.paramsSchema).fields.map((f) => [f.title, f.kind])).toEqual([
      ["Devices", "string_list"],
      ["Full scan", "boolean"],
    ]);
    expect(parseParamsSchema({ type: "object" })).toEqual({ supported: true, fields: [] });
  });

  it("refuses schemas it cannot show completely", () => {
    const nested = { properties: { target: { type: "object" } } };
    expect(parseParamsSchema(nested).supported).toBe(false);
    const listOfObjects = { properties: { rules: { type: "array", items: { type: "object" } } } };
    expect(parseParamsSchema(listOfObjects).supported).toBe(false);
    const missingRequired = { properties: {}, required: ["hidden"] };
    expect(parseParamsSchema(missingRequired).supported).toBe(false);
  });
});

describe("buildParams", () => {
  const fields = parseParamsSchema({
    properties: {
      deviceIds: { type: "array", items: { type: "string" } },
      reason: { type: "string" },
      hours: { type: "integer" },
      ratio: { type: "number" },
      force: { type: "boolean" },
    },
    required: ["deviceIds", "reason"],
  }).fields;

  it("builds typed params and skips empty optional fields", () => {
    const values = initialValues(fields, { deviceIds: ["device:a", "device:b"], reason: "C2" });
    expect(values.deviceIds).toBe("device:a\ndevice:b");
    expect(buildParams(fields, { ...values, hours: " 4 " })).toEqual({
      ok: true,
      params: { deviceIds: ["device:a", "device:b"], reason: "C2", hours: 4, force: false },
    });
    expect(countListedTargets(fields, values)).toBe(2);
  });

  it("reports missing and malformed values", () => {
    const result = buildParams(fields, {
      deviceIds: " \n ",
      reason: "",
      hours: "1.5",
      ratio: "abc",
      force: true,
    });
    expect(result).toEqual({
      ok: false,
      errors: { deviceIds: "required", reason: "required", hours: "integer", ratio: "number" },
    });
  });
});

describe("enums, defaults and optional fields", () => {
  it("reads a string enum with its default and drops Pydantic's generated titles", () => {
    const [messageIds, purgeType] = parseParamsSchema(PURGE.paramsSchema).fields;
    expect(messageIds).toEqual({ name: "messageIds", kind: "string_list", required: true });
    expect(purgeType).toEqual({
      name: "purgeType",
      kind: "enum",
      required: false,
      options: ["softDelete", "hardDelete"],
      defaultValue: "softDelete",
    });
  });

  it("prefills defaults unless a preset names the field", () => {
    const { fields } = parseParamsSchema(PURGE.paramsSchema);
    expect(initialValues(fields)).toEqual({ messageIds: "", purgeType: "softDelete" });
    expect(initialValues(fields, { messageIds: ["mail:a"], purgeType: "hardDelete" })).toEqual({
      messageIds: "mail:a",
      purgeType: "hardDelete",
    });
    const presetOutsideTheEnum = { purgeType: "shred" };
    expect(initialValues(fields, presetOutsideTheEnum).purgeType).toBe("");
  });

  it("accepts only listed enum values", () => {
    const { fields } = parseParamsSchema(PURGE.paramsSchema);
    expect(buildParams(fields, { messageIds: "mail:a", purgeType: "softDelete" })).toEqual({
      ok: true,
      params: { messageIds: ["mail:a"], purgeType: "softDelete" },
    });
    expect(buildParams(fields, { messageIds: "mail:a", purgeType: "shred" })).toEqual({
      ok: false,
      errors: { purgeType: "option" },
    });
  });

  it("supports anyOf [X, null] as an optional X", () => {
    const parsed = parseParamsSchema(UPDATE_POLICY.paramsSchema);
    expect(parsed.supported).toBe(true);
    const status = parsed.fields.find((field) => field.name === "status");
    expect(status).toEqual({
      name: "status",
      kind: "enum",
      required: false,
      options: ["enable", "disable"],
    });
    expect(buildParams(parsed.fields, { policyId: "88", status: "", comment: "FW-CHG-1" })).toEqual(
      { ok: true, params: { policyId: 88, comment: "FW-CHG-1" } },
    );
    const refs = { properties: { x: { anyOf: [{ $ref: "#/$defs/X" }, { type: "null" }] } } };
    expect(parseParamsSchema(refs).supported).toBe(false);
  });
});

describe("labels", () => {
  const t = createTranslator(appCatalogs(), "en", { strict: true });
  const purge = parseParamsSchema(PURGE.paramsSchema).fields;
  const scan = parseParamsSchema(SCAN.paramsSchema).fields;

  it("come from the catalog, then the schema title, then the humanised name", () => {
    expect(purge.map((field) => paramLabel(t, PURGE.id, field))).toEqual(["Mails", "Purge type"]);
    expect(scan.map((field) => paramLabel(t, SCAN.id, field))).toEqual(["Devices", "Full scan"]);
    expect(paramLabel(t, "x.y", { name: "mailboxOwnerIds", kind: "string", required: true })).toBe(
      "Mailbox owner IDs",
    );
  });

  it("prefer the action's own key over the generic one", () => {
    const value = { name: "value", kind: "string" as const, required: true };
    expect(paramLabel(t, "endpoint.block_ioc", value)).toBe("Indicator value");
    expect(paramLabel(t, "other.action", value)).toBe("Value");
  });

  it("give help and readable enum values", () => {
    const purgeType = purge[1];
    if (purgeType === undefined) throw new Error("missing field");
    expect(paramHelp(t, PURGE.id, purgeType)).toMatch(/hard delete cannot be undone/);
    expect(optionLabel(t, purgeType, "softDelete")).toBe("Soft delete (recoverable)");
    expect(optionLabel(t, purgeType, "unknownValue")).toBe("unknownValue");
    expect(paramHelp(t, "x.y", { name: "zzz", kind: "string", required: true })).toBeUndefined();
  });

  it("humanises camelCase and acronyms", () => {
    expect(humanize("messageIds")).toBe("Message IDs");
    expect(humanize("hits90d")).toBe("Hits 90d");
    expect(humanize("senderIPv4")).toBe("Sender IPv4");
    expect(humanize("sAMAccountName")).toBe("S AM account name");
    expect(humanize("cvssV3BaseScore")).toBe("CVSS v3 base score");
    expect(humanize("os_version")).toBe("OS version");
  });
});
