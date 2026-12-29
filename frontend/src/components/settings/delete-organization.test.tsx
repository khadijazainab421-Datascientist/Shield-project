import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { DeleteOrganizationCard } from "@/components/settings/delete-organization-card";
import { errorResponse, jsonResponse, mockApi, requests } from "@/test/api-mock";
import { session, signInAs } from "@/test/session-state";

const PATH = "/api/v1/organizations/current";
const MESSAGE = "The organization is scheduled for deletion. Every member has been signed out.";

async function openDialog() {
  const user = userEvent.setup();
  render(<DeleteOrganizationCard />);
  await user.click(screen.getByRole("button", { name: "Delete organization" }));
  const dialog = screen.getByRole("dialog", { name: "Delete Example Org?" });
  return {
    user,
    dialog,
    slug: within(dialog).getByLabelText("Type example-org to confirm"),
    password: within(dialog).getByLabelText("Your password"),
    confirm: within(dialog).getByRole("button", { name: "Delete organization" }),
  };
}

beforeEach(() => {
  signInAs("owner");
  document.cookie = "cybershield_csrf=csrf-token; path=/";
});

describe("deleting the organization", () => {
  it.each(["viewer", "analyst", "admin"] as const)("is not offered to the role %s", (role) => {
    signInAs(role);
    const { container } = render(<DeleteOrganizationCard />);
    expect(container).toBeEmptyDOMElement();
  });

  it("says what is deleted and what is kept, and needs the slug and the password", async () => {
    mockApi(() => undefined);
    const { user, dialog, slug, password, confirm } = await openDialog();
    expect(dialog).toHaveTextContent("Audit records are not erased with the organization.");
    expect(dialog).toHaveTextContent("Existing backups are not rewritten.");
    expect(confirm).toBeDisabled();

    await user.type(password, "a-password");
    expect(confirm).toBeDisabled();
    await user.type(slug, "another-org");
    expect(confirm).toBeDisabled();
    await user.keyboard("{Enter}");
    expect(requests).toHaveLength(0);

    await user.clear(slug);
    await user.type(slug, "example-org");
    expect(confirm).toBeEnabled();
  });

  it("ends the session with the API's message once the request is accepted", async () => {
    const endSession = vi.spyOn(session, "endSession");
    mockApi((request) => (request.path === PATH ? jsonResponse({ message: MESSAGE }, 202) : undefined));
    const { user, slug, password, confirm } = await openDialog();
    await user.type(slug, "example-org");
    await user.type(password, "a-password");
    await user.click(confirm);

    await waitFor(() => expect(endSession).toHaveBeenCalledWith(MESSAGE));
    expect(requests).toHaveLength(1);
    expect(requests[0]).toMatchObject({
      method: "DELETE",
      path: PATH,
      body: { password: "a-password", slug: "example-org" },
    });
    expect(requests[0].headers["X-CSRF-Token"]).toBe("csrf-token");
  });

  it("keeps the session and forgets the password when the API refuses it", async () => {
    const endSession = vi.spyOn(session, "endSession");
    mockApi(() => errorResponse(400, "invalid_password", "The password is incorrect."));
    const { user, slug, password, confirm } = await openDialog();
    await user.type(slug, "example-org");
    await user.type(password, "wrong");
    await user.click(confirm);

    expect(await screen.findByRole("alert")).toHaveTextContent("The password is incorrect.");
    expect(password).toHaveValue("");
    expect(slug).toHaveValue("example-org");
    expect(endSession).not.toHaveBeenCalled();
  });

  it("sends nothing when it is cancelled", async () => {
    mockApi(() => undefined);
    const { user, dialog } = await openDialog();
    await user.click(within(dialog).getByRole("button", { name: "Cancel" }));
    expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
    expect(requests).toHaveLength(0);
  });
});
