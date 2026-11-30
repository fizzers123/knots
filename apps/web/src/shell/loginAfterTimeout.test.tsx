import { screen } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";

import {
  PRESENCE_MS,
  redirectToLogin,
  resetLoginRedirect,
  trackPresence,
  type Presence,
} from "./auth";
import { logoutTarget, signedOutResult, signInReturnTo } from "./signOut";
import { renderApp } from "./test/render";
import { requestedUrls } from "./test/server";

afterEach(() => resetLoginRedirect());

/**
 * FT-094: one sign-in after a session timeout works. The login starts only when someone is
 * at the page (a login started while nobody was there sat on the IdP's page past the login
 * timeout), and a sign-in the API refused lands on a page with one "Sign in again".
 *
 * A presence the test moves: away until `back()`.
 */
function fakePresence(here: boolean): Presence & { back(): void } {
  let waiting: (() => void)[] = [];
  let present = here;
  return {
    here: () => present,
    whenBack: (then) => {
      waiting.push(then);
    },
    back: () => {
      present = true;
      const run = waiting;
      waiting = [];
      for (const then of run) then();
    },
  };
}

describe("the login after a timeout", () => {
  it("starts at once when someone is at the page", () => {
    const assign = vi.fn();
    const location = { pathname: "/queues/mine", search: "", hash: "" };
    expect(redirectToLogin({ location, assign, presence: fakePresence(true) })).toBe(true);
    expect(assign.mock.calls).toEqual([["/api/v1/auth/login?returnTo=%2Fqueues%2Fmine"]]);
  });

  it("waits while nobody is at the page, then starts one login to the page they are on", () => {
    const assign = vi.fn();
    const location = { pathname: "/queues/mine", search: "", hash: "" };
    const presence = fakePresence(false);
    const pollAnswering401WhileAway = redirectToLogin({ location, assign, presence });
    const secondQueryAnswering401 = redirectToLogin({ location, assign, presence });
    expect(pollAnswering401WhileAway).toBe(true);
    expect(secondQueryAnswering401).toBe(false);
    expect(assign).not.toHaveBeenCalled();
    location.pathname = "/tickets/SEC-INC-48213";
    presence.back();
    expect(assign.mock.calls).toEqual([["/api/v1/auth/login?returnTo=%2Ftickets%2FSEC-INC-48213"]]);
  });
});

describe("presence of the page", () => {
  function setup(visibility: DocumentVisibilityState = "visible") {
    let now = 0;
    const doc = new EventTarget() as EventTarget & { visibilityState: DocumentVisibilityState };
    doc.visibilityState = visibility;
    const win = new EventTarget();
    const presence = trackPresence(win, doc, () => now);
    return {
      presence,
      win,
      doc,
      at: (ms: number) => {
        now = ms;
      },
    };
  }

  it("counts the page load and every use, for a minute", () => {
    const { presence, win, at } = setup();
    expect(presence.here()).toBe(true);
    at(PRESENCE_MS + 1);
    expect(presence.here()).toBe(false);
    win.dispatchEvent(new Event("keydown"));
    expect(presence.here()).toBe(true);
    at(2 * PRESENCE_MS + 2);
    expect(presence.here()).toBe(false);
    win.dispatchEvent(new Event("pointerdown"));
    expect(presence.here()).toBe(true);
  });

  it("never counts a hidden page, not even for a timer's or a synthetic event, and is back when it shows again", () => {
    const { presence, win, doc } = setup("hidden");
    const then = vi.fn();
    expect(presence.here()).toBe(false);
    presence.whenBack(then);
    win.dispatchEvent(new Event("pointermove"));
    expect(then).not.toHaveBeenCalled();
    doc.visibilityState = "visible";
    doc.dispatchEvent(new Event("visibilitychange"));
    expect(then).toHaveBeenCalledTimes(1);
    expect(presence.here()).toBe(true);
    win.dispatchEvent(new Event("keydown"));
    expect(then).toHaveBeenCalledTimes(1);
  });

  it("is back at the next use of a visible page left alone", () => {
    const { presence, win, at } = setup();
    at(5 * PRESENCE_MS);
    const then = vi.fn();
    presence.whenBack(then);
    win.dispatchEvent(new Event("wheel"));
    expect(then).toHaveBeenCalledTimes(1);
  });
});

describe("a sign-in the API refused", () => {
  it("offers one new sign-in, back to the page it was for, and starts nothing itself", async () => {
    const before = requestedUrls.length;
    await renderApp(
      "/signed-out?result=login-expired&returnTo=%2Ftickets%2FSEC-INC-48213%3Ftab%3Dnetwork",
    );
    expect(screen.getByRole("heading", { name: "Sign-in not completed" })).toBeTruthy();
    expect(screen.getByText(/open too long, or the sign-in was started again/)).toBeTruthy();
    expect(screen.queryByText(/single sign-on session/)).toBeNull();
    const links = screen.getAllByRole("link", { name: "Sign in again" });
    expect(links.map((link) => link.getAttribute("href"))).toEqual([
      "/api/v1/auth/login?returnTo=%2Ftickets%2FSEC-INC-48213%3Ftab%3Dnetwork",
    ]);
    expect(screen.queryByRole("navigation")).toBeNull();
    expect(requestedUrls.slice(before).filter((url) => url.includes("/api/"))).toEqual([]);
  });

  it("returns only to a path of the web app", () => {
    for (const search of [
      "?returnTo=https%3A%2F%2Fevil.example%2F",
      "?returnTo=%2F%2Fevil.example",
      "?returnTo=%2F%5Cevil.example",
      "?returnTo=javascript%3Aalert(1)",
      "",
    ]) {
      expect(signInReturnTo(search), search).toBe("/");
    }
    expect(signInReturnTo("?returnTo=%2Fapprovals")).toBe("/approvals");
  });

  it("is a known result, never one the sign-out may claim", () => {
    expect(signedOutResult("?result=login-expired")).toBe("login-expired");
    expect(
      logoutTarget({ redirectTo: "http://localhost:3000/signed-out?result=login-expired" }),
    ).toBe("/signed-out?result=sso-open");
  });
});
