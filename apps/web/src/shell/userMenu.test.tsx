import { screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it, vi } from "vitest";

import { redirectToLogin, resetLoginRedirect } from "./auth";
import { logoutTarget, signedOutResult, signOut } from "./signOut";
import { renderApp } from "./test/render";
import { initials } from "./UserMenu";
import { requestedUrls } from "./test/server";

describe("logoutTarget", () => {
  it("follows only the web app's own signed-out page, as a same-origin path", () => {
    expect(logoutTarget({ redirectTo: "http://127.0.0.1:14173/signed-out?result=ended" })).toBe(
      "/signed-out?result=ended",
    );
    expect(logoutTarget({ redirectTo: "https://knots.home.arpa/signed-out?result=sso-open" })).toBe(
      "/signed-out?result=sso-open",
    );
  });

  it("never follows the IdP, another page, a token or an unknown result: the API answered, so it promises only that the KNOTS session is over", () => {
    for (const redirectTo of [
      "http://127.0.0.1:8080/realms/vibesoar/protocol/openid-connect/logout?client_id=x",
      "https://evil.example/phish",
      "javascript:alert(1)",
      "/signed-out?result=failed",
      "/queues/soc-l2",
      3,
    ]) {
      expect(logoutTarget({ redirectTo })).toBe("/signed-out?result=sso-open");
    }
    expect(logoutTarget(null)).toBe("/signed-out?result=sso-open");
  });

  it("rebuilds the path, so nothing else the answer carries reaches the URL", () => {
    expect(logoutTarget({ redirectTo: "/signed-out?result=ended&id_token_hint=eyJ#x" })).toBe(
      "/signed-out?result=ended",
    );
  });
});

describe("signedOutResult", () => {
  it("knows three results", () => {
    expect(signedOutResult("?result=ended")).toBe("ended");
    expect(signedOutResult("?result=sso-open")).toBe("sso-open");
    expect(signedOutResult("?result=failed")).toBe("failed");
    expect(signedOutResult("?result=<b>")).toBe("unknown");
    expect(signedOutResult("")).toBe("unknown");
  });
});

describe("signOut", () => {
  it("posts to the logout route and goes to the signed-out page it names", async () => {
    const assign = vi.fn();
    const fetchFn = vi.fn(() =>
      Promise.resolve(
        Response.json({ redirectTo: "http://localhost:3000/signed-out?result=ended" }),
      ),
    );
    await signOut({ location: window.location, assign }, fetchFn);
    expect(fetchFn).toHaveBeenCalledWith(
      "/api/v1/auth/logout",
      expect.objectContaining({ method: "POST", headers: { Accept: "application/json" } }),
    );
    expect(assign).toHaveBeenCalledWith("/signed-out?result=ended");
  });

  it("keeps a late 401 of the page from sending the browser to the sign-in", async () => {
    resetLoginRedirect();
    const assign = vi.fn();
    const at = { pathname: "/queues/mine", search: "", hash: "" };
    let answer: (response: Response) => void = () => undefined;
    const pending = signOut(
      { location: at, assign },
      () => new Promise<Response>((resolve) => (answer = resolve)),
    );
    const queryAnswering401WhileTheLogoutIsOnItsWay = redirectToLogin({ location: at, assign });
    expect(queryAnswering401WhileTheLogoutIsOnItsWay).toBe(false);
    answer(Response.json({ redirectTo: "http://localhost:3000/signed-out?result=ended" }));
    await pending;
    expect(assign.mock.calls).toEqual([["/signed-out?result=ended"]]);
    resetLoginRedirect();
  });

  it("says the sign-out is not confirmed when the API cannot be reached", async () => {
    const assign = vi.fn();
    await signOut({ location: window.location, assign }, () =>
      Promise.reject(new TypeError("offline")),
    );
    expect(assign).toHaveBeenCalledWith("/signed-out?result=failed");
  });

  it("says the sign-out is not confirmed when the API refuses it", async () => {
    const assign = vi.fn();
    await signOut({ location: window.location, assign }, () =>
      Promise.resolve(Response.json({ code: "rate_limited" }, { status: 429 })),
    );
    expect(assign).toHaveBeenCalledWith("/signed-out?result=failed");
  });
});

describe("top bar: the user menu", () => {
  it("opens who is signed in, the theme, the shortcuts and Sign out behind the decorative initials, and Escape returns focus to them", async () => {
    const user = userEvent.setup();
    await renderApp("/");
    const button = await screen.findByRole("button", {
      name: "Account and settings of R. Keller",
    });
    expect(button.getAttribute("data-initials")).toBe("RK");
    expect(button.getAttribute("aria-expanded")).toBe("false");
    expect(screen.queryByRole("button", { name: "Sign out" })).toBeNull();

    await user.click(button);
    expect(button.getAttribute("aria-expanded")).toBe("true");
    const panel = document.getElementById(button.getAttribute("aria-controls") ?? "");
    expect(panel?.hidden).toBe(false);
    const inPanel = within(panel as HTMLElement);
    expect(inPanel.getByText("Signed in as R. Keller")).toBeTruthy();
    expect(inPanel.getByRole("combobox", { name: "Theme" })).toBeTruthy();
    expect(inPanel.getByRole("button", { name: "Keyboard shortcuts" })).toBeTruthy();
    expect(inPanel.getByRole("button", { name: "Sign out" })).toBeTruthy();

    await user.keyboard("{Escape}");
    expect(button.getAttribute("aria-expanded")).toBe("false");
    expect(document.activeElement).toBe(button);
  });

  it("switches the theme from the menu", async () => {
    const user = userEvent.setup();
    await renderApp("/");
    await user.click(await screen.findByRole("button", { name: /^Account and settings/ }));
    await user.selectOptions(screen.getByRole("combobox", { name: "Theme" }), "dark");
    expect(document.documentElement.dataset.theme).toBe("dark");
  });

  it("closes when focus or a click goes elsewhere", async () => {
    const user = userEvent.setup();
    await renderApp("/");
    const button = await screen.findByRole("button", { name: /^Account and settings/ });
    await user.click(button);
    await user.click(screen.getByRole("main"));
    expect(button.getAttribute("aria-expanded")).toBe("false");
  });

  it("makes initials from the display name", () => {
    expect(initials("R. Keller")).toBe("RK");
    expect(initials("Jana Meier")).toBe("JM");
    expect(initials("auditor1")).toBe("AU");
    expect(initials("")).toBe("");
  });
});

describe("signed-out page", () => {
  it("never sends the browser back to the sign-in by itself", () => {
    resetLoginRedirect();
    const assign = vi.fn();
    const at = { pathname: "/signed-out", search: "?result=ended", hash: "" };
    expect(redirectToLogin({ location: at, assign })).toBe(false);
    expect(assign).not.toHaveBeenCalled();
    resetLoginRedirect();
  });

  it("stands alone: no top bar, no menu, no API call", async () => {
    const before = requestedUrls.length;
    await renderApp("/signed-out?result=ended");
    expect(screen.getByRole("heading", { name: "You are signed out of KNOTS" })).toBeTruthy();
    expect(screen.getByText(/The next sign-in asks for your password again/)).toBeTruthy();
    expect(screen.queryByRole("button", { name: "Sign out" })).toBeNull();
    expect(screen.queryByRole("navigation")).toBeNull();
    const link = screen.getByRole("link", { name: "Sign in again" });
    expect(link.getAttribute("href")).toBe("/api/v1/auth/login?returnTo=%2F");
    expect(requestedUrls.slice(before).filter((url) => url.includes("/api/"))).toEqual([]);
  });

  it("says the single sign-on session may still be open", async () => {
    await renderApp("/signed-out?result=sso-open");
    expect(screen.getByRole("heading", { name: "You are signed out of KNOTS" })).toBeTruthy();
    expect(screen.getByRole("status").textContent).toMatch(/may still be open/);
    expect(screen.queryByText(/asks for your password again/)).toBeNull();
  });

  it("promises nothing about the IdP without a known result", async () => {
    await renderApp("/signed-out?result=whatever");
    expect(screen.getByRole("heading", { name: "You are signed out of KNOTS" })).toBeTruthy();
    expect(screen.queryByRole("status")).toBeNull();
    expect(screen.queryByText(/asks for your password again/)).toBeNull();
  });

  it("offers to try again when the sign-out was not confirmed", async () => {
    await renderApp("/signed-out?result=failed");
    expect(screen.getByRole("heading", { name: "Sign-out not confirmed" })).toBeTruthy();
    expect(screen.getByRole("alert").textContent).toMatch(/may still be active/);
    expect(screen.queryByRole("link", { name: "Sign in again" })).toBeNull();
    expect(screen.getByRole("button", { name: "Sign out again" })).toBeTruthy();
  });
});
