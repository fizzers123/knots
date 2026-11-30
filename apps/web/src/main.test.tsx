import { act, screen } from "@testing-library/react";
import type { Root } from "react-dom/client";
import { afterEach, describe, expect, it, vi } from "vitest";

/**
 * main.tsx renders into #root with its own root. Keep a handle on it, so the test can
 * unmount the app: every effect cleans up (timers, listeners) before jsdom is torn down,
 * and nothing fires into a closed window later.
 */
const roots = vi.hoisted(() => [] as Root[]);
vi.mock("react-dom/client", async (importOriginal) => {
  const actual = await importOriginal<typeof import("react-dom/client")>();
  return {
    ...actual,
    createRoot: (...args: Parameters<typeof actual.createRoot>) => {
      const root = actual.createRoot(...args);
      roots.push(root);
      return root;
    },
  };
});

afterEach(() => {
  act(() => {
    for (const root of roots.splice(0)) root.unmount();
  });
  document.body.innerHTML = "";
});

describe("main", () => {
  it("bootstraps the app into #root", async () => {
    document.body.innerHTML = '<div id="root"></div>';
    await import("./main");
    expect(await screen.findByRole("link", { name: "KNOTS" })).toBeTruthy();
    expect(await screen.findByRole("heading", { level: 1, name: "Home" })).toBeTruthy();
    expect(roots).toHaveLength(1);
  });
});
