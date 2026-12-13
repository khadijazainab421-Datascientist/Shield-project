import { render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { Button } from "@/components/ui/button";

describe("the test toolchain", () => {
  it("renders a component from the application", () => {
    render(<Button>Run assessment</Button>);
    expect(screen.getByRole("button", { name: "Run assessment" })).toBeInTheDocument();
  });
});
