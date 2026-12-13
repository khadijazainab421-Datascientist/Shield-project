import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it, vi } from "vitest";
import { Pagination } from "@/components/ui/pagination";

describe("Pagination", () => {
  it("says what is shown and which page it is", () => {
    render(<Pagination offset={20} limit={20} total={45} count={20} onOffsetChange={() => undefined} />);
    expect(screen.getByText("Showing 21–40 of 45 · Page 2 of 3")).toBeInTheDocument();
  });

  it("shows the rows a short last page holds", () => {
    render(<Pagination offset={40} limit={20} total={45} count={5} onOffsetChange={() => undefined} />);
    expect(screen.getByText("Showing 41–45 of 45 · Page 3 of 3")).toBeInTheDocument();
  });

  it("disables the move that is not possible", () => {
    const { rerender } = render(<Pagination offset={0} limit={20} total={45} onOffsetChange={() => undefined} />);
    expect(screen.getByRole("button", { name: "Previous page" })).toBeDisabled();
    expect(screen.getByRole("button", { name: "Next page" })).toBeEnabled();

    rerender(<Pagination offset={40} limit={20} total={45} onOffsetChange={() => undefined} />);
    expect(screen.getByRole("button", { name: "Previous page" })).toBeEnabled();
    expect(screen.getByRole("button", { name: "Next page" })).toBeDisabled();
  });

  it("moves one page at a time, and never below the first page", async () => {
    const user = userEvent.setup();
    const onOffsetChange = vi.fn();
    render(<Pagination offset={20} limit={20} total={45} onOffsetChange={onOffsetChange} />);

    await user.click(screen.getByRole("button", { name: "Next page" }));
    await user.click(screen.getByRole("button", { name: "Previous page" }));
    await user.click(screen.getByRole("button", { name: "Previous page" }));

    expect(onOffsetChange.mock.calls).toEqual([[40], [0], [0]]);
  });

  it("shows nothing when there is nothing to page through", () => {
    const { container } = render(<Pagination offset={0} limit={20} total={0} onOffsetChange={() => undefined} />);
    expect(container).toBeEmptyDOMElement();
  });
});
