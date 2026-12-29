import { act, render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { Sidebar } from "@/components/layout/sidebar";
import { TopNav } from "@/components/layout/top-nav";
import { jsonResponse, mockApi } from "@/test/api-mock";
import { setLocation } from "@/test/navigation-state";
import { session, signInAs, signOut } from "@/test/session-state";

// The readiness probe is the health provider's own concern; the bar shows its state.
vi.mock("@/components/providers/health-provider", () => ({
  useHealth: () => ({
    status: "operational",
    checks: { database: "ok", redis: "ok" },
    lastCheckedAt: null,
    reload: () => undefined,
  }),
}));

const sidebarProps = {
  collapsed: false,
  onToggle: () => undefined,
  mobileOpen: false,
  onCloseMobile: () => undefined,
};

function currentLinks(nav: HTMLElement): HTMLElement[] {
  return within(nav)
    .getAllByRole("link")
    .filter((link) => link.getAttribute("aria-current") === "page");
}

beforeEach(() => {
  setLocation("/");
  signInAs("analyst");
  // The bell in the top bar reads its feed; it has its own tests.
  mockApi(() => jsonResponse({ items: [], total: 0, limit: 10, offset: 0, unread_count: 0 }));
});

describe("the sidebar", () => {
  it("marks the item of the current page, and only that one", () => {
    setLocation(`/website-scans/cccccccc-cccc-4ccc-8ccc-cccccccccccc`);

    render(<Sidebar {...sidebarProps} />);

    const nav = screen.getByRole("navigation", { name: "Main" });
    const current = currentLinks(nav);
    expect(current).toHaveLength(1);
    expect(current[0]).toHaveTextContent("Website Scans");
    expect(current[0]).toHaveAttribute("href", "/website-scans");
  });

  it("follows the address bar", () => {
    render(<Sidebar {...sidebarProps} />);

    const nav = screen.getByRole("navigation", { name: "Main" });
    expect(currentLinks(nav)[0]).toHaveTextContent("Overview");

    act(() => setLocation("/assets/new"));
    expect(currentLinks(nav)[0]).toHaveTextContent("Assets");

    act(() => setLocation("/vulnerabilities?severity=high"));
    expect(currentLinks(nav)[0]).toHaveTextContent("Vulnerabilities");
  });

  it("marks the pages of later phases, and not the pages that call the API", () => {
    render(<Sidebar {...sidebarProps} />);

    const nav = screen.getByRole("navigation", { name: "Main" });
    const soon = within(nav)
      .getAllByRole("link")
      .filter((link) => within(link).queryByText("Soon") !== null);
    expect(soon.map((link) => link.getAttribute("href"))).toEqual(["/infrastructure", "/ai-analyst", "/monitoring"]);
    expect(within(nav).getAllByText("Soon")).toHaveLength(3);
    expect(within(nav).getByRole("link", { name: "Website Scans" })).toBeInTheDocument();
    expect(within(nav).getByRole("link", { name: "Vulnerabilities" })).toBeInTheDocument();
  });

  it("shows the organization of the signed-in member, and a neutral name for a visitor", () => {
    const { rerender } = render(<Sidebar {...sidebarProps} />);
    expect(screen.getByText("CyberShield")).toBeInTheDocument();
    expect(screen.getByText("Example Org")).toBeInTheDocument();

    signOut();
    rerender(<Sidebar {...sidebarProps} />);
    expect(screen.getByText("Security workspace")).toBeInTheDocument();
    expect(screen.queryByText("Example Org")).not.toBeInTheDocument();
  });

  it("hides the labels when it is collapsed, and says what the toggle does", async () => {
    const user = userEvent.setup();
    const onToggle = vi.fn();
    const { rerender } = render(<Sidebar {...sidebarProps} onToggle={onToggle} />);

    const nav = screen.getByRole("navigation", { name: "Main" });
    expect(within(nav).getByText("Assets")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Collapse sidebar" }));
    expect(onToggle).toHaveBeenCalledTimes(1);

    rerender(<Sidebar {...sidebarProps} collapsed onToggle={onToggle} />);
    expect(within(nav).queryByText("Assets")).not.toBeInTheDocument();
    expect(within(nav).queryByText("Soon")).not.toBeInTheDocument();
    // The name stays reachable as the link's title.
    expect(within(nav).getByTitle("Assets")).toHaveAttribute("href", "/assets");
    expect(screen.getByRole("button", { name: "Expand sidebar" })).toBeInTheDocument();
  });

  it("closes the mobile drawer when an item or its close button is chosen", async () => {
    const user = userEvent.setup();
    const onCloseMobile = vi.fn();
    const { rerender } = render(<Sidebar {...sidebarProps} />);
    expect(screen.queryByRole("button", { name: "Close navigation" })).not.toBeInTheDocument();

    rerender(<Sidebar {...sidebarProps} mobileOpen onCloseMobile={onCloseMobile} />);
    const [desktop, mobile] = screen.getAllByRole("navigation", { name: "Main" });
    expect(desktop).not.toBe(mobile);

    await user.click(within(mobile).getByRole("link", { name: "Assets" }));
    expect(onCloseMobile).toHaveBeenCalledTimes(1);

    await user.click(screen.getByRole("button", { name: "Close navigation" }));
    expect(onCloseMobile).toHaveBeenCalledTimes(2);
  });
});

describe("the top bar", () => {
  it("names the current page, and marks a page of a later phase", () => {
    setLocation("/infrastructure");

    const { rerender } = render(<TopNav onOpenMobile={() => undefined} />);
    expect(screen.getByRole("heading", { name: "Infrastructure" })).toBeInTheDocument();
    expect(screen.getByText("Coming soon")).toBeInTheDocument();

    act(() => setLocation("/vulnerabilities/eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee"));
    rerender(<TopNav onOpenMobile={() => undefined} />);
    expect(screen.getByRole("heading", { name: "Vulnerabilities" })).toBeInTheDocument();
    expect(screen.queryByText("Coming soon")).not.toBeInTheDocument();
  });

  it("shows the state of the service, and opens the navigation on a small screen", async () => {
    const user = userEvent.setup();
    const onOpenMobile = vi.fn();
    render(<TopNav onOpenMobile={onOpenMobile} />);

    expect(screen.getByText("Service operational")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Open navigation" }));
    expect(onOpenMobile).toHaveBeenCalledTimes(1);
  });

  it("opens the account menu with the role and the organization, and signs out", async () => {
    const user = userEvent.setup();
    const signOutSpy = vi.spyOn(session, "signOut");
    render(<TopNav onOpenMobile={() => undefined} />);

    expect(screen.queryByRole("menu")).not.toBeInTheDocument();
    expect(screen.getByText("TO")).toBeInTheDocument();
    const trigger = screen.getByRole("button", { name: /owner@example.com/ });
    expect(trigger).toHaveAttribute("aria-expanded", "false");

    await user.click(trigger);

    const menu = screen.getByRole("menu");
    expect(trigger).toHaveAttribute("aria-expanded", "true");
    expect(within(menu).getByText("Test Owner")).toBeInTheDocument();
    expect(within(menu).getByText("owner@example.com")).toBeInTheDocument();
    expect(within(menu).getByText("Analyst")).toBeInTheDocument();
    expect(within(menu).getByText("Example Org")).toBeInTheDocument();
    expect(within(menu).getByRole("menuitem", { name: "Account settings" })).toHaveAttribute("href", "/settings");

    await user.click(within(menu).getByRole("menuitem", { name: "Sign out" }));

    expect(signOutSpy).toHaveBeenCalledTimes(1);
    expect(screen.queryByRole("menu")).not.toBeInTheDocument();
  });

  it("offers sign-in and registration to a visitor", () => {
    signOut();

    render(<TopNav onOpenMobile={() => undefined} />);

    expect(screen.getByRole("link", { name: "Sign in" })).toHaveAttribute("href", "/login");
    expect(screen.getByRole("link", { name: "Get started" })).toHaveAttribute("href", "/register");
    expect(screen.queryByRole("button", { name: /owner@example.com/ })).not.toBeInTheDocument();
  });
});
