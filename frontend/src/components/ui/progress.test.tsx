import { render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { Progress } from "@/components/ui/progress";

describe("Progress", () => {
  it("is a labelled progress bar with the share that is done", () => {
    render(<Progress value={3} max={8} label="Check groups finished" />);
    const bar = screen.getByRole("progressbar", { name: "Check groups finished" });
    expect(bar).toHaveAttribute("aria-valuemin", "0");
    expect(bar).toHaveAttribute("aria-valuemax", "8");
    expect(bar).toHaveAttribute("aria-valuenow", "3");
    expect(bar.firstElementChild).toHaveStyle({ width: "37.5%" });
  });

  it("clamps a value outside the range", () => {
    const { rerender } = render(<Progress value={12} max={8} label="Done" />);
    expect(screen.getByRole("progressbar")).toHaveAttribute("aria-valuenow", "8");

    rerender(<Progress value={-2} max={8} label="Done" />);
    expect(screen.getByRole("progressbar")).toHaveAttribute("aria-valuenow", "0");
  });

  it("is empty, not full, when there is nothing to do", () => {
    render(<Progress value={0} max={0} label="Done" />);
    expect(screen.getByRole("progressbar").firstElementChild).toHaveStyle({ width: "0%" });
  });
});
