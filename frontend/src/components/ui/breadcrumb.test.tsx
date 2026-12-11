import { render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { Breadcrumb } from "@/components/ui/breadcrumb";

describe("Breadcrumb", () => {
  it("links the pages before the current one and marks the current page", () => {
    render(<Breadcrumb items={[{ label: "Assets", href: "/assets" }, { label: "app.example.com" }]} />);

    const trail = screen.getByRole("navigation", { name: "Breadcrumb" });
    expect(trail).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Assets" })).toHaveAttribute("href", "/assets");
    expect(screen.getByText("app.example.com")).toHaveAttribute("aria-current", "page");
  });

  it("does not link the last item, even when it has an address", () => {
    render(<Breadcrumb items={[{ label: "Vulnerabilities", href: "/vulnerabilities" }, { label: "TLS-001", href: "/vulnerabilities/x" }]} />);

    expect(screen.getAllByRole("link")).toHaveLength(1);
    expect(screen.getByText("TLS-001")).toHaveAttribute("aria-current", "page");
  });
});
