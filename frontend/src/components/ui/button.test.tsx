import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it, vi } from "vitest";
import { Button } from "@/components/ui/button";
import { ButtonLink } from "@/components/ui/button-link";

describe("Button", () => {
  it("is a button of type button unless it submits a form", () => {
    render(<Button>Refresh</Button>);
    expect(screen.getByRole("button", { name: "Refresh" })).toHaveAttribute("type", "button");
  });

  it("calls its handler on a click", async () => {
    const user = userEvent.setup();
    const onClick = vi.fn();
    render(<Button onClick={onClick}>Refresh</Button>);

    await user.click(screen.getByRole("button", { name: "Refresh" }));

    expect(onClick).toHaveBeenCalledTimes(1);
  });

  it("cannot be pressed while it is disabled or loading", async () => {
    const user = userEvent.setup();
    const onClick = vi.fn();
    const { rerender } = render(<Button onClick={onClick}>Save</Button>);

    rerender(<Button onClick={onClick} disabled>Save</Button>);
    await user.click(screen.getByRole("button", { name: "Save" }));
    expect(onClick).not.toHaveBeenCalled();

    rerender(<Button onClick={onClick} loading>Save</Button>);
    const button = screen.getByRole("button", { name: "Save" });
    expect(button).toBeDisabled();
    await user.click(button);
    expect(onClick).not.toHaveBeenCalled();
  });

  it("shows its icon, and the spinner instead of it while loading", () => {
    const { rerender } = render(<Button icon={<span data-testid="icon" />}>Refresh</Button>);
    expect(screen.getByTestId("icon")).toBeInTheDocument();

    rerender(<Button icon={<span data-testid="icon" />} loading>Refresh</Button>);
    expect(screen.queryByTestId("icon")).not.toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Refresh" }).querySelector("svg")).toBeInTheDocument();
  });

  it("keeps the classes of its variant and size", () => {
    render(<Button variant="danger" size="sm">Delete</Button>);
    const button = screen.getByRole("button", { name: "Delete" });
    expect(button.className).toContain("text-danger");
    expect(button.className).toContain("h-8");
  });
});

describe("ButtonLink", () => {
  it("is a link that looks like a button", () => {
    render(<ButtonLink href="/assets/new" variant="secondary">New asset</ButtonLink>);
    const link = screen.getByRole("link", { name: "New asset" });
    expect(link).toHaveAttribute("href", "/assets/new");
    expect(link.className).toContain("border-line");
  });
});
