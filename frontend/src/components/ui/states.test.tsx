import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it, vi } from "vitest";
import { AuthRequired, ComingSoon, EmptyState, ErrorState } from "@/components/ui/states";
import { ApiError } from "@/lib/api/client";

describe("EmptyState", () => {
  it("shows a title, a description and its call to action", async () => {
    const user = userEvent.setup();
    const onClick = vi.fn();
    render(
      <EmptyState
        title="No assessments yet"
        description="Start an assessment of a verified asset."
        action={<button onClick={onClick}>Start assessment</button>}
      />,
    );

    expect(screen.getByRole("heading", { name: "No assessments yet" })).toBeInTheDocument();
    expect(screen.getByText("Start an assessment of a verified asset.")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Start assessment" }));
    expect(onClick).toHaveBeenCalledTimes(1);
  });
});

describe("ErrorState", () => {
  it("shows the message of the API and retries", async () => {
    const user = userEvent.setup();
    const onRetry = vi.fn();
    render(<ErrorState title="The list could not be loaded" error={new ApiError(500, { error: { code: "internal_error", message: "The database is unavailable." } })} onRetry={onRetry} />);

    expect(screen.getByRole("alert")).toHaveTextContent("The list could not be loaded");
    expect(screen.getByText("The database is unavailable.")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Try again" }));
    expect(onRetry).toHaveBeenCalledTimes(1);
  });

  it("has a message for an error that is not the API's, and no retry without a handler", () => {
    render(<ErrorState error={new Error("boom")} />);

    expect(screen.getByText("An unexpected error occurred.")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Try again" })).not.toBeInTheDocument();
  });
});

describe("AuthRequired", () => {
  it("asks a visitor to sign in", () => {
    render(<AuthRequired feature="Findings" />);

    expect(screen.getByText("Sign in to continue")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Sign in" })).toHaveAttribute("href", "/login");
  });
});

describe("ComingSoon", () => {
  it("says that nothing has been measured", () => {
    render(<ComingSoon title="Infrastructure" description="Phase 2." planned={["Ports", "Certificates"]} />);

    expect(screen.getByRole("heading", { name: "Infrastructure" })).toBeInTheDocument();
    expect(screen.getByText("Coming soon")).toBeInTheDocument();
    expect(screen.getByText("Ports")).toBeInTheDocument();
    expect(screen.getByText(/Nothing here has been measured/)).toBeInTheDocument();
  });
});
