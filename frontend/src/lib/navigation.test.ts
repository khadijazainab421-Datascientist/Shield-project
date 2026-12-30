import { describe, expect, it } from "vitest";
import { activeNavItem } from "@/lib/navigation";

describe("the navigation", () => {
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
