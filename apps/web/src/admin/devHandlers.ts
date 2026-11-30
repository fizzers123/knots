import { operations } from "@vibesoar/contracts-ts";
import { http, HttpResponse, type HttpHandler, type JsonBodyType } from "msw";

/**
 * Dev only (`vite dev` with MSW): sign in as another demo person without Keycloak, to see
 * the admin views. Set it in the browser console and reload:
 *
 *   localStorage.setItem("vibesoar.dev.user", "admin2")   // platform admin
 *   localStorage.setItem("vibesoar.dev.user", "pfrei")    // SOC lead
 *   localStorage.removeItem("vibesoar.dev.user")          // back to R. Keller (analyst L2)
 *
 * It also lists the demo's connected products (`GET /connectors`) for the capability page.
 * Loaded by `src/shell/devMocks.ts` before the contract fixtures; never in production.
 */
export const DEV_USER_KEY = "vibesoar.dev.user";

const USERS: Readonly<Record<string, Record<string, unknown>>> = {
  admin2: {
    id: "admin2",
    displayName: "Second Platform Admin",
    roles: ["platform_admin"],
    groupIds: [],
  },
  pfrei: {
    id: "pfrei",
    displayName: "P. Frei",
    roles: ["incident_responder", "soc_lead"],
    groupIds: ["soc-l2", "insider-risk"],
  },
};

function devUser(): Record<string, unknown> | undefined {
  try {
    const id = window.localStorage.getItem(DEV_USER_KEY);
    return id === null ? undefined : USERS[id];
  } catch {
    return undefined;
  }
}

/** Nobody chosen: the contract fixture (R. Keller) answers `GET /me`. */
const FALL_THROUGH_TO_THE_CONTRACT_FIXTURE = undefined;

const me = operations["getMe"]?.response as Record<string, unknown>;

/** The connected products of the demo (SM-021, the capability page): health only. */
const CHECKED = "2026-10-30T08:15:00Z";
const CONNECTORS = [
  ["active-directory", "Microsoft Active Directory", ["identity"], "ok"],
  ["anyrun", "ANY.RUN Interactive Sandbox", ["sandbox"], "ok"],
  ["cyberark", "CyberArk Privileged Access Manager", ["identity"], "ok"],
  ["defender-endpoint", "Microsoft Defender for Endpoint", ["detection"], "ok"],
  ["defender-office", "Microsoft Defender for Office 365", ["detection"], "ok"],
  ["entra-id", "Microsoft Entra ID", ["identity", "ueba"], "ok"],
  ["fortigate", "Fortinet FortiGate", ["firewall_policy"], "ok"],
  ["fortinac", "Fortinet FortiNAC", ["firewall_policy"], "degraded"],
  ["servicenow-cmdb", "ServiceNow CMDB", ["ticketing"], "ok"],
  ["tenable", "Tenable Vulnerability Management", ["detection"], "circuit_open"],
] as const;

export const handlers: readonly HttpHandler[] = [
  http.get("/api/v1/connectors", () =>
    HttpResponse.json(
      CONNECTORS.map(([id, product, capabilities, state]) => ({
        id,
        product,
        capabilities,
        state,
        checkedAt: CHECKED,
        ...(state === "ok" ? {} : { message: "3 timeouts in 60 s" }),
      })) as JsonBodyType,
    ),
  ),
  http.get("/api/v1/me", () => {
    const user = devUser();
    if (user === undefined) return FALL_THROUGH_TO_THE_CONTRACT_FIXTURE;
    return HttpResponse.json({ ...me, user } as JsonBodyType);
  }),
];
