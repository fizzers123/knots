import type { ActionParams } from "./queries";

export type FieldKind = "string" | "number" | "integer" | "boolean" | "string_list" | "enum";

export interface ParamField {
  name: string;
  /** The schema's own `title`, when it is more than Pydantic's generated one. */
  title?: string;
  /** The schema's `description`, used as help when the catalog has none. */
  description?: string;
  kind: FieldKind;
  required: boolean;
  /** The allowed values of an `enum` field, in schema order. */
  options?: readonly string[];
  /** The schema's `default`, used when no preset fills the field. */
  defaultValue?: string | number | boolean | readonly string[];
}

export type ParsedSchema =
  { supported: true; fields: ParamField[] } | { supported: false; fields: [] };

/** Raw form values: text for inputs, selects and text areas, booleans for checkboxes. */
export type FieldValues = Record<string, string | boolean>;

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function isStringList(value: unknown): value is string[] {
  return Array.isArray(value) && value.every((item) => typeof item === "string");
}

function fieldKind(property: Record<string, unknown>): FieldKind | undefined {
  if (property.enum !== undefined) {
    const strings = isStringList(property.enum) && property.enum.length > 0;
    return strings && (property.type === undefined || property.type === "string")
      ? "enum"
      : undefined;
  }
  switch (property.type) {
    case "string":
    case "number":
    case "integer":
    case "boolean":
      return property.type;
    case "array":
      return isRecord(property.items) && property.items.type === "string"
        ? "string_list"
        : undefined;
    default:
      return undefined;
  }
}

/** `anyOf: [X, {type: "null"}]` (an optional field in Pydantic) is X; anything else stays. */
function unwrapOptional(property: Record<string, unknown>): {
  property: Record<string, unknown>;
  nullable: boolean;
} {
  const anyOf = property.anyOf;
  if (!Array.isArray(anyOf)) return { property, nullable: false };
  const variants = anyOf.filter(isRecord);
  const nonNull = variants.filter((variant) => variant.type !== "null");
  if (variants.length !== anyOf.length || nonNull.length !== 1 || variants.length !== 2) {
    return { property, nullable: false };
  }
  const [inner] = nonNull;
  if (inner === undefined) return { property, nullable: false };
  const titleDescriptionAndDefault = Object.fromEntries(
    Object.entries(property).filter(([key]) => key !== "anyOf"),
  );
  return { property: { ...inner, ...titleDescriptionAndDefault }, nullable: true };
}

/** Pydantic's generated title ("Messageids" for messageIds) says nothing new. */
function ownTitle(name: string, title: unknown): string | undefined {
  if (typeof title !== "string" || title.trim() === "") return undefined;
  const generated = name.replace(/_/g, " ").toLowerCase();
  return title.toLowerCase() === generated || title.toLowerCase() === name.toLowerCase()
    ? undefined
    : title;
}

function defaultOf(kind: FieldKind, value: unknown): ParamField["defaultValue"] {
  if (value === undefined || value === null) return undefined;
  if (kind === "boolean") return typeof value === "boolean" ? value : undefined;
  if (kind === "string_list") return isStringList(value) ? value : undefined;
  if (kind === "number" || kind === "integer") return typeof value === "number" ? value : undefined;
  return typeof value === "string" ? value : undefined;
}

/**
 * Turns an action's JSON Schema (`paramsSchema`) into form fields; `buildParams` turns
 * them back into params. Only flat schemas are supported; anything else is reported as
 * unsupported, so the UI never sends params it could not show to the user first.
 *
 * Supported per property: string, number, integer, boolean, a list of strings, a string
 * `enum` (shown as a select with its default) and `anyOf: [<one of those>, null]`, which
 * Pydantic emits for optional fields (shown as that field, never required).
 */
export function parseParamsSchema(schema: Readonly<Record<string, unknown>>): ParsedSchema {
  const unsupported: ParsedSchema = { supported: false, fields: [] };
  const properties = schema.properties ?? {};
  if (!isRecord(properties)) return unsupported;
  const required = Array.isArray(schema.required)
    ? schema.required.filter((name): name is string => typeof name === "string")
    : [];
  const fields: ParamField[] = [];
  for (const [name, raw] of Object.entries(properties)) {
    if (!isRecord(raw)) return unsupported;
    const { property, nullable } = unwrapOptional(raw);
    const kind = fieldKind(property);
    if (kind === undefined) return unsupported;
    const title = ownTitle(name, property.title);
    const description =
      typeof property.description === "string" && property.description.trim() !== ""
        ? property.description
        : undefined;
    const defaultValue = defaultOf(kind, property.default);
    fields.push({
      name,
      kind,
      required: required.includes(name) && !nullable,
      ...(title === undefined ? {} : { title }),
      ...(description === undefined ? {} : { description }),
      ...(kind === "enum" && isStringList(property.enum) ? { options: property.enum } : {}),
      ...(defaultValue === undefined ? {} : { defaultValue }),
    });
  }
  if (required.some((name) => !fields.some((field) => field.name === name))) return unsupported;
  return { supported: true, fields };
}

/** Form values from preset params (for example the ticket's linked devices), else defaults. */
export function initialValues(
  fields: readonly ParamField[],
  preset: ActionParams = {},
): FieldValues {
  const values: FieldValues = {};
  for (const field of fields) {
    const value = field.name in preset ? preset[field.name] : field.defaultValue;
    if (field.kind === "boolean") {
      values[field.name] = value === true;
    } else if (field.kind === "string_list") {
      values[field.name] = Array.isArray(value)
        ? value.filter((item): item is string => typeof item === "string").join("\n")
        : "";
    } else if (field.kind === "enum") {
      values[field.name] =
        typeof value === "string" && (field.options ?? []).includes(value) ? value : "";
    } else {
      values[field.name] =
        typeof value === "string" || typeof value === "number" ? String(value) : "";
    }
  }
  return values;
}

export function listItems(text: string): string[] {
  return text
    .split("\n")
    .map((line) => line.trim())
    .filter((line) => line !== "");
}

export type FieldError = "required" | "number" | "integer" | "option";

export type BuildResult =
  { ok: true; params: ActionParams } | { ok: false; errors: Record<string, FieldError> };

export function buildParams(fields: readonly ParamField[], values: FieldValues): BuildResult {
  const params: ActionParams = {};
  const errors: Record<string, FieldError> = {};
  for (const field of fields) {
    const raw = values[field.name];
    if (field.kind === "boolean") {
      params[field.name] = raw === true;
      continue;
    }
    const text = typeof raw === "string" ? raw.trim() : "";
    if (field.kind === "string_list") {
      const items = listItems(text);
      if (items.length === 0) {
        if (field.required) errors[field.name] = "required";
        continue;
      }
      params[field.name] = items;
      continue;
    }
    if (text === "") {
      if (field.required) errors[field.name] = "required";
      continue;
    }
    if (field.kind === "enum") {
      if ((field.options ?? []).includes(text)) params[field.name] = text;
      else errors[field.name] = "option";
      continue;
    }
    if (field.kind === "string") {
      params[field.name] = text;
      continue;
    }
    const number = Number(text);
    if (!Number.isFinite(number)) {
      errors[field.name] = "number";
    } else if (field.kind === "integer" && !Number.isInteger(number)) {
      errors[field.name] = "integer";
    } else {
      params[field.name] = number;
    }
  }
  return Object.keys(errors).length === 0 ? { ok: true, params } : { ok: false, errors };
}

/** Targets named in the params (all list items), used before a dry-run exists. */
export function countListedTargets(fields: readonly ParamField[], values: FieldValues): number {
  return fields
    .filter((field) => field.kind === "string_list")
    .reduce((sum, field) => {
      const raw = values[field.name];
      return sum + (typeof raw === "string" ? listItems(raw).length : 0);
    }, 0);
}

const ACRONYMS: Readonly<Record<string, string>> = {
  id: "ID",
  ids: "IDs",
  ip: "IP",
  ips: "IPs",
  ipv4: "IPv4",
  ipv6: "IPv6",
  url: "URL",
  urls: "URLs",
  os: "OS",
  mfa: "MFA",
  psm: "PSM",
  vlan: "VLAN",
  fqdn: "FQDN",
  cve: "CVE",
  cvss: "CVSS",
  tlp: "TLP",
  acl: "ACL",
  rbac: "RBAC",
  sha256: "SHA-256",
  sha1: "SHA-1",
  md5: "MD5",
  upn: "UPN",
  sam: "SAM",
};

/**
 * A readable label from a camelCase or snake_case name, for names the catalog does not
 * know: `messageIds` -> "Message IDs", `hits90d` -> "Hits 90d", `senderIPv4` -> "Sender IPv4".
 */
export function humanize(name: string): string {
  const words = name
    .replace(/IPv([46])/g, " ipv$1 ")
    .replace(/_/g, " ")
    .replace(/([a-z0-9])([A-Z])/g, "$1 $2")
    .replace(/([A-Z]+)([A-Z][a-z])/g, "$1 $2")
    .replace(/([a-zA-Z])(\d+[a-z]\b)/g, "$1 $2")
    .split(/\s+/)
    .filter((word) => word !== "");
  return words
    .map((word, index) => {
      const lower = word.toLowerCase();
      const acronym = ACRONYMS[lower];
      if (acronym !== undefined) return acronym;
      if (/^[A-Z]{2,}$/.test(word)) return word;
      return index === 0 ? lower.charAt(0).toUpperCase() + lower.slice(1) : lower;
    })
    .join(" ");
}
