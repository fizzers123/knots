import { schemas } from "@vibesoar/contracts-ts";
import { describe, expect, it, vi } from "vitest";

import { relaxCspForDev } from "../../vite.config";
import { ApiError, callApi } from "./api";
import { shouldStartMocks } from "./devMocks";
import { shouldRetry } from "./queryClient";
import { applyTheme, readStoredTheme, storeTheme } from "./theme";

describe("callApi", () => {
  const hit = { kind: "ticket", id: "SEC-INC-48213", title: "Malware" };

  it("returns the body validated by the zod schema", async () => {
    await expect(
      callApi(Promise.resolve({ data: [hit], status: 200 }), schemas.SearchResponse),
    ).resolves.toEqual([hit]);
  });

  it("throws ApiError with the contract error code for a non-2xx status, never with response data in the message (it may be classified)", async () => {
    const error = await callApi(
      Promise.resolve({ data: { code: "forbidden", message: "secret detail" }, status: 403 }),
      schemas.SearchResponse,
    ).catch((e: unknown) => e);
    expect(error).toBeInstanceOf(ApiError);
    expect(error).toMatchObject({ kind: "http", status: 403, code: "forbidden" });
    expect((error as Error).message).not.toContain("secret");
  });

  it("keeps a slug details.reason, never free text from details", async () => {
    const call = (details: unknown) =>
      callApi(
        Promise.resolve({ data: { code: "forbidden", message: "x", details }, status: 403 }),
        schemas.SearchResponse,
      ).catch((e: unknown) => e);
    expect(await call({ reason: "own_deployment" })).toMatchObject({ reason: "own_deployment" });
    expect(await call({ reason: "Client Muster, IBAN …" })).toMatchObject({ reason: undefined });
    expect(await call("own_deployment")).toMatchObject({ reason: undefined });
  });

  it("throws ApiError for a body that fails the schema", async () => {
    const error = await callApi(
      Promise.resolve({ data: [{ ...hit, kind: "spaceship" }], status: 200 }),
      schemas.SearchResponse,
    ).catch((e: unknown) => e);
    expect(error).toMatchObject({ kind: "invalid_response", status: 200 });
    expect((error as Error).message).not.toContain("spaceship");
  });
});

describe("shouldRetry", () => {
  it("retries network errors and 5xx at most twice", () => {
    expect(shouldRetry(0, new TypeError("fetch failed"))).toBe(true);
    expect(shouldRetry(1, new ApiError("http", 503, undefined))).toBe(true);
    expect(shouldRetry(2, new ApiError("http", 503, undefined))).toBe(false);
  });

  it("never retries 4xx or invalid responses", () => {
    expect(shouldRetry(0, new ApiError("http", 401, "unauthenticated"))).toBe(false);
    expect(shouldRetry(0, new ApiError("invalid_response", 200, undefined))).toBe(false);
  });
});

describe("theme", () => {
  it("applies and stores an explicit theme", () => {
    applyTheme("dark");
    storeTheme("dark");
    expect(document.documentElement.dataset.theme).toBe("dark");
    expect(readStoredTheme()).toBe("dark");
    applyTheme("system");
    expect(document.documentElement.dataset.theme).toBeUndefined();
  });

  it("ignores an unknown stored value", () => {
    window.localStorage.setItem("vibesoar.theme", "neon");
    expect(readStoredTheme()).toBe("system");
  });

  it("falls back to system when storage is blocked", () => {
    const get = vi.spyOn(Storage.prototype, "getItem").mockImplementation(() => {
      throw new Error("blocked");
    });
    const set = vi.spyOn(Storage.prototype, "setItem").mockImplementation(() => {
      throw new Error("blocked");
    });
    expect(readStoredTheme()).toBe("system");
    expect(() => storeTheme("light")).not.toThrow();
    get.mockRestore();
    set.mockRestore();
  });
});

describe("shouldStartMocks", () => {
  it("starts MSW in vite dev by default", () => {
    expect(shouldStartMocks({ DEV: true, MODE: "development" })).toBe(true);
  });

  it("can be switched off for the real API", () => {
    expect(shouldStartMocks({ DEV: true, MODE: "development", VITE_API_MOCKS: "false" })).toBe(
      false,
    );
  });

  it("never starts in production or tests", () => {
    expect(shouldStartMocks({ DEV: false, MODE: "production" })).toBe(false);
    expect(shouldStartMocks({ DEV: true, MODE: "test" })).toBe(false);
  });
});

describe("relaxCspForDev", () => {
  const html =
    "<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; script-src 'self'\" />";

  it("allows what HMR needs and nothing external", () => {
    const relaxed = relaxCspForDev(html);
    expect(relaxed).toContain("script-src 'self' 'unsafe-inline'");
    expect(relaxed).toContain("connect-src 'self' ws:");
    expect(relaxed).not.toMatch(/https?:|\*/);
    expect(relaxed).toMatch(/content="[^"]+" \/>$/);
  });
});
