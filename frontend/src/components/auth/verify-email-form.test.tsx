import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { VerifyEmailForm } from "@/components/auth/verify-email-form";
import { errorResponse, jsonResponse, mockApi, requests, requestsTo } from "@/test/api-mock";
import { session, signInAs, signOut } from "@/test/session-state";

const VERIFY_PATH = "/api/v1/auth/verify-email";
const RESEND_PATH = "/api/v1/auth/resend-verification";

beforeEach(() => {
  signOut();
});

describe("confirming an email address", () => {
  it("sends the token only when the button is pressed", async () => {
    const user = userEvent.setup();
    mockApi((request) =>
      request.path === VERIFY_PATH ? jsonResponse({ message: "Email verified." }) : undefined,
    );

    render(<VerifyEmailForm token="a-token" />);

    expect(screen.getByText("Press the button to confirm your email address. The link can be used once.")).toBeInTheDocument();
    expect(requests).toHaveLength(0);

    await user.click(screen.getByRole("button", { name: "Verify email" }));

    await waitFor(() => expect(requestsTo(VERIFY_PATH, "POST")).toHaveLength(1));
    expect(requestsTo(VERIFY_PATH, "POST")[0].body).toEqual({ token: "a-token" });
    expect(await screen.findByText("Your email address has been verified.")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Sign in" })).toHaveAttribute("href", "/login");
  });

  it("keeps a signed-in member signed in, and refreshes the session", async () => {
    const user = userEvent.setup();
    signInAs("analyst");
    const refresh = vi.spyOn(session, "refresh");
    mockApi((request) =>
      request.path === VERIFY_PATH ? jsonResponse({ message: "Email verified." }) : undefined,
    );

    render(<VerifyEmailForm token="a-token" />);
    await user.click(screen.getByRole("button", { name: "Verify email" }));

    expect(await screen.findByRole("link", { name: "Open the console" })).toHaveAttribute("href", "/");
    expect(refresh).toHaveBeenCalledTimes(1);
  });

  it("shows the message of the API when the token is refused, and offers a new email", async () => {
    const user = userEvent.setup();
    let attempts = 0;
    mockApi((request) => {
      if (request.path !== VERIFY_PATH) return undefined;
      attempts += 1;
      return attempts === 1
        ? errorResponse(400, "invalid_token", "This verification link is invalid or has already been used.")
        : jsonResponse({ message: "Email verified." });
    });

    render(<VerifyEmailForm token="a-token" />);
    await user.click(screen.getByRole("button", { name: "Verify email" }));

    expect(await screen.findByRole("alert")).toHaveTextContent("This verification link is invalid or has already been used.");
    expect(screen.getByLabelText("Send a new verification email")).toBeInTheDocument();
    expect(screen.queryByText("Your email address has been verified.")).not.toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: "Verify email" }));

    expect(await screen.findByText("Your email address has been verified.")).toBeInTheDocument();
    expect(requestsTo(VERIFY_PATH, "POST")).toHaveLength(2);
  });
});

describe("the way back", () => {
  it("is the sign-in page for a visitor", () => {
    mockApi(() => undefined);

    render(<VerifyEmailForm token="a-token" />);

    expect(screen.getByRole("link", { name: "Back to sign in" })).toHaveAttribute("href", "/login");
    expect(screen.queryByRole("link", { name: "Back to the console" })).not.toBeInTheDocument();
  });

  it("is the console for a signed-in member", () => {
    signInAs("analyst");
    mockApi(() => undefined);

    render(<VerifyEmailForm token="a-token" />);

    expect(screen.getByRole("link", { name: "Back to the console" })).toHaveAttribute("href", "/");
    expect(screen.queryByRole("link", { name: "Back to sign in" })).not.toBeInTheDocument();
  });

  it("is not shown while the session is still being read", () => {
    session.status = "loading";
    mockApi(() => undefined);

    render(<VerifyEmailForm token="a-token" />);

    expect(screen.queryByRole("link", { name: "Back to sign in" })).not.toBeInTheDocument();
    expect(screen.queryByRole("link", { name: "Back to the console" })).not.toBeInTheDocument();
  });

  it("leaves only the next step once the address is confirmed", async () => {
    const user = userEvent.setup();
    mockApi((request) =>
      request.path === VERIFY_PATH ? jsonResponse({ message: "Email verified." }) : undefined,
    );

    render(<VerifyEmailForm token="a-token" />);
    await user.click(screen.getByRole("button", { name: "Verify email" }));

    expect(await screen.findByText("Your email address has been verified.")).toBeInTheDocument();
    expect(screen.queryByRole("link", { name: "Back to sign in" })).not.toBeInTheDocument();
    expect(screen.queryByRole("link", { name: "Back to the console" })).not.toBeInTheDocument();
    expect(screen.getAllByRole("link")).toHaveLength(1);
  });
});

describe("asking for a new verification email", () => {
  it("is the only thing offered without a token", async () => {
    mockApi(() => undefined);

    render(<VerifyEmailForm token="" />);

    expect(screen.getByText(/Open the link from your verification email/)).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Verify email" })).not.toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Send the email" })).toBeInTheDocument();
    expect(requests).toHaveLength(0);
  });

  it("sends the address and says that an email is on its way", async () => {
    const user = userEvent.setup();
    mockApi((request) =>
      request.path === RESEND_PATH ? jsonResponse({ message: "If the account exists, an email was sent." }, 202) : undefined,
    );

    render(<VerifyEmailForm token="" />);
    await user.type(screen.getByLabelText("Send a new verification email"), "  owner@example.com  ");
    await user.click(screen.getByRole("button", { name: "Send the email" }));

    await waitFor(() => expect(requestsTo(RESEND_PATH, "POST")).toHaveLength(1));
    expect(requestsTo(RESEND_PATH, "POST")[0].body).toEqual({ email: "owner@example.com" });
    expect(await screen.findByText(/a new email is on its way/)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Send the email" })).toBeDisabled();
  });

  it("shows the message of the API when the request fails", async () => {
    const user = userEvent.setup();
    mockApi((request) =>
      request.path === RESEND_PATH
        ? errorResponse(429, "rate_limited", "Too many requests. Try again in a minute.")
        : undefined,
    );

    render(<VerifyEmailForm token="" />);
    await user.type(screen.getByLabelText("Send a new verification email"), "owner@example.com");
    await user.click(screen.getByRole("button", { name: "Send the email" }));

    expect(await screen.findByRole("alert")).toHaveTextContent("Too many requests. Try again in a minute.");
    expect(screen.getByRole("button", { name: "Send the email" })).toBeEnabled();
  });
});
