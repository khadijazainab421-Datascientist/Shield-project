import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import type { UserEvent } from "@testing-library/user-event";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { AssetForm } from "@/components/assets/asset-form";
import { CreateAssetDialog } from "@/components/assets/create-asset-dialog";
import { errorResponse, jsonResponse, mockApi, requestsTo } from "@/test/api-mock";
import { makeAsset } from "@/test/fixtures";
import { toastCalls } from "@/test/session-state";

const ATTESTATION = /I confirm that my organization owns this hostname/;
const ASSETS_PATH = "/api/v1/assets";

function mockCreate(result: () => Response) {
  mockApi((request) => (request.path === ASSETS_PATH && request.method === "POST" ? result() : undefined));
}

async function fillHostnameAndAttest(user: UserEvent, hostname = "shop.example.com") {
  await user.type(screen.getByLabelText("Hostname"), hostname);
  await user.click(screen.getByRole("checkbox", { name: ATTESTATION }));
}

beforeEach(() => {
  toastCalls.length = 0;
  document.cookie = "cybershield_csrf=csrf-token; path=/";
});

describe("the form of a new asset", () => {
  it("sends the fields as the API expects them, trimmed", async () => {
    const user = userEvent.setup();
    const onCreated = vi.fn();
    mockCreate(() => jsonResponse(makeAsset({ hostname: "shop.example.com" }), 201));

    render(<AssetForm onCreated={onCreated} onCancel={() => undefined} />);
    await user.type(screen.getByLabelText("Hostname"), "  shop.example.com  ");
    await user.selectOptions(screen.getByLabelText("Type"), "web_application");
    await user.selectOptions(screen.getByLabelText("Scheme"), "http");
    await user.type(screen.getByLabelText("Name (optional)"), " Shop ");
    await user.type(screen.getByLabelText("Notes (optional)"), " In scope ");
    await user.click(screen.getByRole("checkbox", { name: ATTESTATION }));
    await user.click(screen.getByRole("button", { name: "Add asset" }));

    await waitFor(() => expect(onCreated).toHaveBeenCalledTimes(1));
    expect(requestsTo(ASSETS_PATH, "POST")).toHaveLength(1);
    expect(requestsTo(ASSETS_PATH, "POST")[0].body).toEqual({
      type: "web_application",
      hostname: "shop.example.com",
      scheme: "http",
      name: "Shop",
      notes: "In scope",
      authorization_attestation: true,
    });
    expect(requestsTo(ASSETS_PATH, "POST")[0].headers["X-CSRF-Token"]).toBe("csrf-token");
    expect(onCreated).toHaveBeenCalledWith(expect.objectContaining({ hostname: "shop.example.com" }));
  });

  it("sends null for a name and notes that were left empty", async () => {
    const user = userEvent.setup();
    const onCreated = vi.fn();
    mockCreate(() => jsonResponse(makeAsset(), 201));

    render(<AssetForm onCreated={onCreated} onCancel={() => undefined} />);
    await fillHostnameAndAttest(user);
    await user.click(screen.getByRole("button", { name: "Add asset" }));

    await waitFor(() => expect(onCreated).toHaveBeenCalledTimes(1));
    expect(requestsTo(ASSETS_PATH, "POST")[0].body).toEqual({
      type: "website",
      hostname: "shop.example.com",
      scheme: "https",
      name: null,
      notes: null,
      authorization_attestation: true,
    });
  });

  it("sends nothing until the ownership attestation is given", async () => {
    const user = userEvent.setup();
    const onCreated = vi.fn();
    mockCreate(() => jsonResponse(makeAsset(), 201));

    render(<AssetForm onCreated={onCreated} onCancel={() => undefined} />);
    await user.type(screen.getByLabelText("Hostname"), "shop.example.com");
    await user.click(screen.getByRole("button", { name: "Add asset" }));

    expect(requestsTo(ASSETS_PATH, "POST")).toHaveLength(0);
    expect(onCreated).not.toHaveBeenCalled();

    await user.click(screen.getByRole("checkbox", { name: ATTESTATION }));
    await user.click(screen.getByRole("button", { name: "Add asset" }));

    await waitFor(() => expect(onCreated).toHaveBeenCalledTimes(1));
  });

  it("shows the message and the field error of the API, and keeps what was typed", async () => {
    const user = userEvent.setup();
    const onCreated = vi.fn();
    mockCreate(() =>
      errorResponse(422, "validation_error", "The asset could not be added.", {
        errors: [{ location: ["body", "hostname"], message: "Enter a hostname without a scheme or a path." }],
      }),
    );

    render(<AssetForm onCreated={onCreated} onCancel={() => undefined} />);
    await fillHostnameAndAttest(user, "https://shop.example.com/");
    await user.click(screen.getByRole("button", { name: "Add asset" }));

    expect(await screen.findByText("The asset could not be added.")).toBeInTheDocument();
    expect(screen.getByText("Enter a hostname without a scheme or a path.")).toBeInTheDocument();
    expect(screen.getByLabelText("Hostname")).toHaveValue("https://shop.example.com/");
    expect(onCreated).not.toHaveBeenCalled();
  });

  it("cancels without a request", async () => {
    const user = userEvent.setup();
    const onCancel = vi.fn();
    mockCreate(() => jsonResponse(makeAsset(), 201));

    render(<AssetForm onCreated={() => undefined} onCancel={onCancel} />);
    await fillHostnameAndAttest(user);
    await user.click(screen.getByRole("button", { name: "Cancel" }));

    expect(onCancel).toHaveBeenCalledTimes(1);
    expect(requestsTo(ASSETS_PATH, "POST")).toHaveLength(0);
  });
});

describe("the dialog that adds an asset", () => {
  it("is not in the page while it is closed", () => {
    mockCreate(() => jsonResponse(makeAsset(), 201));

    render(<CreateAssetDialog open={false} onClose={() => undefined} onCreated={() => undefined} />);

    expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
  });

  it("adds the asset, says so, and closes", async () => {
    const user = userEvent.setup();
    const onCreated = vi.fn();
    const onClose = vi.fn();
    mockCreate(() => jsonResponse(makeAsset({ hostname: "shop.example.com" }), 201));

    render(<CreateAssetDialog open onClose={onClose} onCreated={onCreated} />);
    expect(screen.getByRole("dialog", { name: "Add an asset" })).toBeInTheDocument();
    await user.type(screen.getByLabelText("Hostname"), "shop.example.com");
    await user.click(screen.getByRole("checkbox", { name: ATTESTATION }));
    await user.click(screen.getByRole("button", { name: "Add asset" }));

    await waitFor(() => expect(onCreated).toHaveBeenCalledTimes(1));
    expect(toastCalls[0]).toMatchObject({
      tone: "success",
      title: "Asset added",
      description: "shop.example.com is pending ownership verification.",
    });
    expect(onClose).toHaveBeenCalledTimes(1);
  });
});
