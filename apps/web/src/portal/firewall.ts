import {
  Environment,
  PortService,
  schemas,
  type PortalFirewallRequestCreate,
} from "@vibesoar/contracts-ts";

import { addDays, checkFreeText, endOfDayIso, isDate, localDate, type FieldErrors } from "./form";

export type EnvironmentName = (typeof Environment)[keyof typeof Environment];
export type PortServiceName = (typeof PortService)[keyof typeof PortService];

export const ENVIRONMENTS: readonly EnvironmentName[] = Object.values(Environment);
export const PORT_SERVICES: readonly PortServiceName[] = Object.values(PortService);

/** Protocol and port of each service, as in `vibesoar_contracts.portal.PORT_SERVICES`. */
export const PORT_OF: Readonly<Record<PortServiceName, { protocol: string; port: number }>> = {
  https: { protocol: "TCP", port: 443 },
  ssh: { protocol: "TCP", port: 22 },
  sftp: { protocol: "TCP", port: 22 },
  smb: { protocol: "TCP", port: 445 },
  rdp: { protocol: "TCP", port: 3389 },
  ldaps: { protocol: "TCP", port: 636 },
  mssql: { protocol: "TCP", port: 1433 },
  postgresql: { protocol: "TCP", port: 5432 },
  syslog_tls: { protocol: "TCP", port: 6514 },
  smtp_tls: { protocol: "TCP", port: 587 },
};

/** A temporary rule lasts at most 365 days (the API's limit). */
export const TEMPORARY_MAX_DAYS = 365;

export const OBJECT_KINDS = ["service_instance", "zone", "host"] as const;
export type ObjectKind = (typeof OBJECT_KINDS)[number];

const OBJECT_PATTERNS: Readonly<Record<ObjectKind, RegExp>> = {
  service_instance: /^AT-[0-9]{4}$/,
  zone: /^[a-z0-9][a-z0-9._-]{0,120}$/,
  host: /^[a-z0-9][a-z0-9.-]{0,200}$/,
};

const ENTITY_KIND: Readonly<Record<ObjectKind, string>> = {
  service_instance: "service_instance",
  zone: "zone",
  host: "device",
};

/**
 * Source or destination of a firewall request: an inventory object, a service instance
 * (AT-…), a zone or a host. The server checks that each exists, lies in the chosen
 * environment and within the requester's clearance, and answers `not_in_inventory`
 * otherwise.
 */
export interface FirewallObject {
  kind: ObjectKind | "";
  /** `AT-1302`, a zone name such as `vendor-maintenance`, or a host name. */
  ref: string;
  /** The display name when it was picked from the inventory. */
  name: string;
  /** The service chosen in the inventory picker (service instances only). */
  serviceId: string;
}

export const EMPTY_OBJECT: FirewallObject = { kind: "", ref: "", name: "", serviceId: "" };

/** Identifiers are compared in their canonical form (`AT-` upper case, names lower case). */
export function normaliseRef(kind: ObjectKind | "", ref: string): string {
  const trimmed = ref.trim();
  return kind === "service_instance" ? trimmed.toUpperCase() : trimmed.toLowerCase();
}

export function objectEntityId(object: FirewallObject): string | undefined {
  if (object.kind === "") return undefined;
  const ref = normaliseRef(object.kind, object.ref);
  if (!OBJECT_PATTERNS[object.kind].test(ref)) return undefined;
  return `${ENTITY_KIND[object.kind]}:${ref.toLowerCase()}`;
}

export const FIREWALL_STEPS = [
  "service",
  "objects",
  "duration",
  "justification",
  "review",
] as const;
export type FirewallStep = (typeof FIREWALL_STEPS)[number];

export type FirewallField =
  | "environment"
  | "service"
  | "sourceKind"
  | "sourceRef"
  | "destinationKind"
  | "destinationRef"
  | "duration"
  | "untilDate"
  | "justification";

export const FIREWALL_FIELD_STEP: Readonly<Record<FirewallField, FirewallStep>> = {
  environment: "service",
  service: "service",
  sourceKind: "objects",
  sourceRef: "objects",
  destinationKind: "objects",
  destinationRef: "objects",
  duration: "duration",
  untilDate: "duration",
  justification: "justification",
};

export const FIREWALL_SERVER_FIELDS: Readonly<Record<string, FirewallField>> = {
  environment: "environment",
  service: "service",
  sourceId: "sourceRef",
  destinationId: "destinationRef",
  temporaryUntil: "untilDate",
  justification: "justification",
};

export type Duration = "permanent" | "temporary";

export interface FirewallValues {
  environment: EnvironmentName | "";
  service: PortServiceName | "";
  source: FirewallObject;
  destination: FirewallObject;
  duration: Duration | "";
  untilDate: string;
  justification: string;
}

export const EMPTY_FIREWALL: FirewallValues = {
  environment: "",
  service: "",
  source: EMPTY_OBJECT,
  destination: EMPTY_OBJECT,
  duration: "",
  untilDate: "",
  justification: "",
};

function checkObject(
  object: FirewallObject,
  kindField: FirewallField,
  refField: FirewallField,
  errors: FieldErrors<FirewallField>,
) {
  if (object.kind === "") {
    errors[kindField] = { key: "portal.error.objectKindRequired" };
  } else if (object.ref.trim() === "") {
    errors[refField] = { key: `portal.error.objectRequired.${object.kind}` };
  } else if (objectEntityId(object) === undefined) {
    errors[refField] = { key: `portal.error.objectInvalid.${object.kind}` };
  }
}

export function validateFirewallStep(
  step: FirewallStep,
  values: FirewallValues,
  now: Date,
): FieldErrors<FirewallField> {
  const errors: FieldErrors<FirewallField> = {};
  const all = step === "review";
  if (step === "service" || all) {
    if (values.environment === "") errors.environment = { key: "portal.error.environmentRequired" };
    if (values.service === "") errors.service = { key: "portal.error.serviceRequired" };
  }
  if (step === "objects" || all) {
    checkObject(values.source, "sourceKind", "sourceRef", errors);
    checkObject(values.destination, "destinationKind", "destinationRef", errors);
    const source = objectEntityId(values.source);
    if (source !== undefined && source === objectEntityId(values.destination)) {
      errors.destinationRef = { key: "portal.error.sameObject" };
    }
  }
  if (step === "duration" || all) {
    if (values.duration === "") errors.duration = { key: "portal.error.durationRequired" };
    else if (values.duration === "temporary") {
      const lastDayWithinLimit = localDate(addDays(now, TEMPORARY_MAX_DAYS - 1));
      if (!isDate(values.untilDate)) errors.untilDate = { key: "portal.error.dateRequired" };
      else if (values.untilDate < localDate(now))
        errors.untilDate = { key: "portal.error.expiryPast" };
      else if (values.untilDate > lastDayWithinLimit) {
        errors.untilDate = {
          key: "portal.error.temporaryTooLong",
          params: { days: TEMPORARY_MAX_DAYS },
        };
      }
    }
  }
  if (step === "justification" || all) {
    const text = checkFreeText(values.justification);
    if (text !== undefined) errors.justification = text;
  }
  return errors;
}

export function firewallBody(values: FirewallValues): PortalFirewallRequestCreate | undefined {
  const sourceId = objectEntityId(values.source);
  const destinationId = objectEntityId(values.destination);
  if (
    sourceId === undefined ||
    destinationId === undefined ||
    values.environment === "" ||
    values.service === ""
  ) {
    return undefined;
  }
  const body: PortalFirewallRequestCreate = {
    sourceId,
    destinationId,
    service: values.service,
    environment: values.environment,
    ...(values.duration === "temporary" ? { temporaryUntil: endOfDayIso(values.untilDate) } : {}),
    justification: values.justification,
  };
  return schemas.CreateFirewallRequestBody.safeParse(body).success ? body : undefined;
}
