import { describe, expect, it } from "vitest";
import { activeNavItem, NAV_ITEMS } from "@/lib/navigation";

describe("the navigation", () => {
  it("marks the pages that call the API as live, and only the later phases as coming soon", () => {
    const status = Object.fromEntries(NAV_ITEMS.map((item) => [item.href, item.status]));
    expect(status).toEqual({
      "/": "live",
      "/assets": "live",
      "/website-scans": "live",
      "/infrastructure": "soon",
      "/vulnerabilities": "live",
      "/ai-analyst": "soon",
      "/reports": "live",
      "/monitoring": "soon",
      "/settings": "live",
    });
  });

  it("finds the item of the current page, detail pages included", () => {
    expect(activeNavItem("/")?.label).toBe("Overview");
    expect(activeNavItem("/assets")?.label).toBe("Assets");
    expect(activeNavItem("/assets/new")?.label).toBe("Assets");
    expect(activeNavItem("/assets/aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa")?.label).toBe("Assets");
    expect(activeNavItem("/website-scans/cccccccc-cccc-4ccc-8ccc-cccccccccccc")?.label).toBe("Website Scans");
    expect(activeNavItem("/vulnerabilities/eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee")?.label).toBe("Vulnerabilities");
  });

  it("has no item for a page outside the navigation", () => {
    expect(activeNavItem("/login")).toBeUndefined();
    expect(activeNavItem("/verify-email")).toBeUndefined();
  });
});
