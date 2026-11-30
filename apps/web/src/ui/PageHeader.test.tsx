import {
  createMemoryHistory,
  createRootRoute,
  createRoute,
  createRouter,
  Outlet,
  RouterProvider,
} from "@tanstack/react-router";
import { render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { createRef } from "react";
import { describe, expect, it } from "vitest";

import { I18nProvider } from "../i18n";
import { browsePosition, rememberList } from "../shell/browse";
import { Button } from "./Button";
import { Breadcrumbs, Browse, PageHeader } from "./PageHeader";
import { renderUi } from "./test/render";

/**
 * The page header: breadcrumbs from the caller, Browse from the list context (with the names
 * e2e/tests/03-live.spec.ts uses), in-app links that stay in the app and refuse other hosts.
 */
const CRUMBS = [
  { label: "Detection and response" },
  { label: "SOC L2", href: "/queues/soc-l2" },
  { label: "SEC-INC-48213", mono: true },
];

function listOf(ids: string[]) {
  rememberList({ caption: "SOC L2", href: "/queues/soc-l2?sort=sla", ids });
}

describe("PageHeader", () => {
  it("shows the breadcrumb, the one h1, chips, actions and the description", () => {
    renderUi(
      <PageHeader
        breadcrumbs={CRUMBS}
        chips={<span>Incident</span>}
        title="Malware contained on LAPTOP-ZH-0412"
        actions={<Button variant="primary">Move to Eradication</Button>}
        description="Seven capabilities."
      />,
    );
    expect(screen.getAllByRole("heading", { level: 1 })).toHaveLength(1);
    expect(screen.getByRole("heading", { level: 1 }).textContent).toBe(
      "Malware contained on LAPTOP-ZH-0412",
    );
    expect(screen.getByText("Incident")).toBeTruthy();
    expect(screen.getByRole("button", { name: "Move to Eradication" })).toBeTruthy();
    expect(screen.getByText("Seven capabilities.")).toBeTruthy();
  });

  it("renders only the title when nothing else is given", () => {
    const { container } = renderUi(<PageHeader title="Capabilities" />);
    expect(screen.queryByRole("navigation")).toBeNull();
    expect(container.querySelector("[data-page-header]")?.children).toHaveLength(1);
  });

  it("is no second banner: the app's top bar stays the only one", () => {
    const { container } = renderUi(
      <>
        <header>Top bar</header>
        <main>
          <PageHeader breadcrumbs={CRUMBS} title="Malware contained on LAPTOP-ZH-0412" />
        </main>
      </>,
    );
    const banners = screen.getAllByRole("banner");
    expect(banners).toHaveLength(1);
    expect(banners[0]?.textContent).toBe("Top bar");
    expect(container.querySelector("main header")).toBeNull();
    expect(container.querySelector("main [data-page-header]")?.tagName).toBe("DIV");
  });

  it("leaves the h1 out of focus handling unless the page asks for a title ref", () => {
    renderUi(<PageHeader title="Capabilities" />);
    expect(screen.getByRole("heading", { level: 1 }).hasAttribute("tabindex")).toBe(false);
  });

  it("gives the h1 the title ref and tabIndex -1, so a page can move focus there", async () => {
    const titleRef = createRef<HTMLHeadingElement>();
    const { user } = renderUi(
      <>
        <PageHeader title="Request received" titleId="page-title" titleRef={titleRef} />
        <Button>Next</Button>
      </>,
    );
    const h1 = screen.getByRole("heading", { level: 1, name: "Request received" });
    expect(titleRef.current).toBe(h1);
    expect(h1.id).toBe("page-title");
    expect(h1.tabIndex).toBe(-1);
    titleRef.current?.focus();
    expect(document.activeElement).toBe(h1);
    await user.tab();
    const firstControlSinceTheTitleIsNotInTheTabOrder = screen.getByRole("button", {
      name: "Next",
    });
    expect(document.activeElement).toBe(firstControlSinceTheTitleIsNotInTheTabOrder);
  });
});

describe("Breadcrumbs", () => {
  it("is a named navigation with the current page last, never a link", () => {
    renderUi(<Breadcrumbs items={CRUMBS} />);
    const nav = screen.getByRole("navigation", { name: "Breadcrumb" });
    const items = within(nav).getAllByRole("listitem");
    expect(items.map((li) => li.textContent)).toEqual([
      "Detection and response",
      "SOC L2",
      "SEC-INC-48213",
    ]);
    expect(
      within(nav)
        .getAllByRole("link")
        .map((a) => a.getAttribute("href")),
    ).toEqual(["/queues/soc-l2"]);
    const current = within(nav).getByText("SEC-INC-48213");
    expect(current.getAttribute("aria-current")).toBe("page");
    expect(current.classList.contains("mono")).toBe(true);
  });

  it.each(["//evil.example/x", "javascript:alert(1)", "/\\evil.example", "https://evil.example/"])(
    "renders %s as text, never as a link",
    (href) => {
      renderUi(<Breadcrumbs items={[{ label: "Elsewhere", href }, { label: "Here" }]} />);
      expect(screen.queryAllByRole("link")).toHaveLength(0);
      expect(screen.getByText("Elsewhere")).toBeTruthy();
    },
  );

  it("renders nothing for an empty trail", () => {
    renderUi(<Breadcrumbs items={[]} />);
    expect(screen.queryByRole("navigation")).toBeNull();
  });
});

describe("Browse", () => {
  const hrefFor = (id: string) => `/tickets/${id}`;

  it("keeps the names the e2e specs use: Browse the list, Previous, Next, ← list", () => {
    listOf(["SEC-INC-48243", "SEC-INC-48240", "SEC-INC-48213"]);
    renderUi(
      <Browse
        position={browsePosition("SEC-INC-48240")}
        hrefFor={hrefFor}
        keyShortcuts={{ previous: "[", next: "]" }}
      />,
    );
    const nav = screen.getByRole("navigation", { name: "Browse the list" });
    expect(nav.textContent).toContain("2 of 3");
    const previous = within(nav).getByRole("link", { name: "Previous" });
    const next = within(nav).getByRole("link", { name: "Next" });
    expect(previous.getAttribute("href")).toBe("/tickets/SEC-INC-48243");
    expect(next.getAttribute("href")).toBe("/tickets/SEC-INC-48213");
    expect(previous.getAttribute("aria-keyshortcuts")).toBe("[");
    expect(next.getAttribute("aria-keyshortcuts")).toBe("]");
    const back = within(nav).getByRole("link", { name: /^← / });
    expect(back.textContent).toBe("← SOC L2");
    expect(back.getAttribute("href")).toBe("/queues/soc-l2?sort=sla");
  });

  it("shows Previous as disabled text, not a link, on the first item", () => {
    listOf(["SEC-INC-48243", "SEC-INC-48240"]);
    renderUi(<Browse position={browsePosition("SEC-INC-48243")} hrefFor={hrefFor} back={false} />);
    const nav = screen.getByRole("navigation", { name: "Browse the list" });
    expect(within(nav).queryByRole("link", { name: "Previous" })).toBeNull();
    expect(within(nav).getByText("Previous").closest("[aria-disabled]")).not.toBeNull();
    expect(within(nav).getByRole("link", { name: "Next" })).toBeTruthy();
    expect(within(nav).queryByRole("link", { name: /^← / })).toBeNull();
    expect(nav.textContent).toContain("1 of 2");
  });

  it("renders nothing without a list context", () => {
    renderUi(<Browse position={browsePosition("SEC-INC-48213")} hrefFor={hrefFor} />);
    expect(screen.queryByRole("navigation")).toBeNull();
  });
});

describe("in-app links inside the router", () => {
  it("navigate without leaving the app, on Enter as on click", async () => {
    const root = createRootRoute({ component: Outlet });
    const page = (path: string) =>
      createRoute({
        getParentRoute: () => root,
        path,
        component: () => (
          <I18nProvider>
            <p>at {path}</p>
            <Breadcrumbs items={[{ label: "SOC L2", href: "/queues/soc-l2" }, { label: "Here" }]} />
          </I18nProvider>
        ),
      });
    const router = createRouter({
      routeTree: root.addChildren([page("/"), page("/queues/soc-l2")]),
      history: createMemoryHistory({ initialEntries: ["/"] }),
    });
    const user = userEvent.setup();
    render(<RouterProvider router={router} />);
    const link = await screen.findByRole("link", { name: "SOC L2" });
    link.focus();
    await user.keyboard("{Enter}");
    expect(await screen.findByText("at /queues/soc-l2")).toBeTruthy();
    expect(router.state.location.pathname).toBe("/queues/soc-l2");
  });
});
