import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { EditAssetDialog } from "@/components/assets/edit-asset-dialog";
import { errorResponse, jsonResponse, mockApi, requestsTo } from "@/test/api-mock";
import { ASSET_ID, makeAsset } from "@/test/fixtures";
import { toastCalls } from "@/test/session-state";

const ASSET_PATH = `/api/v1/assets/${ASSET_ID}`;

function mockUpdate(result: () => Response) {
  mockApi((request) => (request.path === ASSET_PATH && request.method === "PATCH" ? result() : undefined));
}

beforeEach(() => {
  toastCalls.length = 0;
  document.cookie = "cybershield_csrf=csrf-token; path=/";
});

describe("the dialog that edits an asset", () => {
  it("starts from the stored values and has nothing to save until they change", async () => {
    const user = userEvent.setup();
    mockUpdate(() => jsonResponse(makeAsset()));

    render(<EditAssetDialog asset={makeAsset({ notes: "In scope" })} onClose={() => undefined} onSaved={() => undefined} />);

    const dialog = screen.getByRole("dialog", { name: "Edit asset" });
    expect(within(dialog).getByText("https://app.example.com")).toBeInTheDocument();
    expect(screen.getByLabelText("Hostname")).toHaveValue("app.example.com");
    expect(screen.getByLabelText("Type")).toHaveValue("website");
    expect(screen.getByLabelText("Scheme")).toHaveValue("https");
    expect(screen.getByLabelText("Name")).toHaveValue("Customer portal");
    expect(screen.getByLabelText("Notes (optional)")).toHaveValue("In scope");
    const save = screen.getByRole("button", { name: "Save changes" });
    expect(save).toBeDisabled();

    await user.type(screen.getByLabelText("Name"), "!");
    expect(save).toBeEnabled();
  });

  it("sends only the fields that changed", async () => {
    const user = userEvent.setup();
    const onSaved = vi.fn();
    const onClose = vi.fn();
    mockUpdate(() => jsonResponse(makeAsset({ name: "Portal", notes: "In scope" })));

    render(<EditAssetDialog asset={makeAsset()} onClose={onClose} onSaved={onSaved} />);
    await user.clear(screen.getByLabelText("Name"));
    await user.type(screen.getByLabelText("Name"), " Portal ");
    await user.type(screen.getByLabelText("Notes (optional)"), "In scope");
    await user.click(screen.getByRole("button", { name: "Save changes" }));

    await waitFor(() => expect(onSaved).toHaveBeenCalledTimes(1));
    expect(requestsTo(ASSET_PATH, "PATCH")[0].body).toEqual({ name: "Portal", notes: "In scope" });
    expect(requestsTo(ASSET_PATH, "PATCH")[0].headers["X-CSRF-Token"]).toBe("csrf-token");
    expect(toastCalls[0]).toMatchObject({ tone: "success", title: "Asset updated", description: "app.example.com" });
    expect(onClose).toHaveBeenCalledTimes(1);
  });

  it("clears the notes when they are emptied", async () => {
    const user = userEvent.setup();
    const onSaved = vi.fn();
    mockUpdate(() => jsonResponse(makeAsset({ notes: null })));

    render(<EditAssetDialog asset={makeAsset({ notes: "In scope" })} onClose={() => undefined} onSaved={onSaved} />);
    await user.clear(screen.getByLabelText("Notes (optional)"));
    await user.click(screen.getByRole("button", { name: "Save changes" }));

    await waitFor(() => expect(onSaved).toHaveBeenCalledTimes(1));
    expect(requestsTo(ASSET_PATH, "PATCH")[0].body).toEqual({ notes: null });
  });

  it("treats the hostname as unchanged when only its case or trailing dot differs", async () => {
    const user = userEvent.setup();
    mockUpdate(() => jsonResponse(makeAsset()));

    render(<EditAssetDialog asset={makeAsset()} onClose={() => undefined} onSaved={() => undefined} />);
    await user.clear(screen.getByLabelText("Hostname"));
    await user.type(screen.getByLabelText("Hostname"), "APP.Example.com.");

    expect(screen.getByRole("button", { name: "Save changes" })).toBeDisabled();
    expect(screen.queryByText(/resets ownership to pending/)).not.toBeInTheDocument();
  });

  it("warns before a change of hostname or scheme, which resets ownership", async () => {
    const user = userEvent.setup();
    const onSaved = vi.fn();
    const pending = makeAsset({ hostname: "new.example.com", verification_status: "pending_verification", scannable: false });
    mockUpdate(() => jsonResponse(pending));

    render(<EditAssetDialog asset={makeAsset()} onClose={() => undefined} onSaved={onSaved} />);
    expect(screen.queryByText(/resets ownership to pending/)).not.toBeInTheDocument();

    await user.clear(screen.getByLabelText("Hostname"));
    await user.type(screen.getByLabelText("Hostname"), " new.example.com ");
    expect(screen.getByText(/Changing the hostname or the scheme resets ownership to pending/)).toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: "Save changes" }));

    await waitFor(() => expect(onSaved).toHaveBeenCalledTimes(1));
    expect(requestsTo(ASSET_PATH, "PATCH")[0].body).toEqual({ hostname: "new.example.com" });
    expect(toastCalls[0]).toMatchObject({ title: "Asset updated", description: "new.example.com must be verified again." });
  });

  it("shows the message of the API when the change is refused, and stays open", async () => {
    const user = userEvent.setup();
    const onSaved = vi.fn();
    const onClose = vi.fn();
    mockUpdate(() => errorResponse(409, "asset_already_exists", "An asset with this hostname already exists.", { field: "hostname" }));

    render(<EditAssetDialog asset={makeAsset()} onClose={onClose} onSaved={onSaved} />);
    await user.selectOptions(screen.getByLabelText("Scheme"), "http");
    await user.click(screen.getByRole("button", { name: "Save changes" }));

    expect(await screen.findByRole("alert")).toHaveTextContent("An asset with this hostname already exists.");
    expect(onSaved).not.toHaveBeenCalled();
    expect(onClose).not.toHaveBeenCalled();
    expect(screen.getByLabelText("Scheme")).toHaveValue("http");
  });
});
