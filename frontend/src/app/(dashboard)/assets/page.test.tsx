import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it } from "vitest";
import AssetsPage from "@/app/(dashboard)/assets/page";
import { errorResponse, jsonResponse, mockApi, requests, requestsTo } from "@/test/api-mock";
import { ASSET_ID, makeAsset, OTHER_ASSET_ID, page } from "@/test/fixtures";
import { setLocation } from "@/test/navigation-state";
import { signInAs, signOut, toastCalls } from "@/test/session-state";

const ASSETS_PATH = "/api/v1/assets";
const ATTESTATION = /I confirm that my organization owns this hostname/;

const pending = () =>
  makeAsset({
    id: OTHER_ASSET_ID,
    name: "Marketing site",
    hostname: "www.example.com",
    verification_status: "pending_verification",
    verification_method: null,
    verified_at: null,
    scannable: false,
  });

function mockList(assets: (query: Record<string, string>) => ReturnType<typeof page>) {
  mockApi((request) => (request.path === ASSETS_PATH && request.method === "GET" ? jsonResponse(assets(request.query)) : undefined));
}

beforeEach(() => {
  setLocation("/assets");
  signInAs("admin");
  toastCalls.length = 0;
  document.cookie = "cybershield_csrf=csrf-token; path=/";
});

describe("the assets page", () => {
  it("lists the assets the API returns and links each one to its page", async () => {
    mockList(() => page([makeAsset(), pending()]));

    render(<AssetsPage />);

    const table = await screen.findByRole("table");
    const rows = within(table).getAllByRole("row");
    expect(rows).toHaveLength(3);
    expect(within(rows[1]).getByRole("link", { name: "Customer portal" })).toHaveAttribute("href", `/assets/${ASSET_ID}`);
    expect(within(rows[1]).getByText("https://app.example.com")).toBeInTheDocument();
    expect(within(rows[1]).getByText("Website")).toBeInTheDocument();
    expect(within(rows[1]).getByText("Verified")).toBeInTheDocument();
    expect(within(rows[1]).getByText("Yes")).toBeInTheDocument();
    expect(within(rows[1]).getByText("Jan 31, 2026")).toBeInTheDocument();
    expect(within(rows[2]).getByRole("link", { name: "Marketing site" })).toHaveAttribute("href", `/assets/${OTHER_ASSET_ID}`);
    expect(within(rows[2]).getByText("https://www.example.com")).toBeInTheDocument();
    expect(within(rows[2]).getByText("Pending")).toBeInTheDocument();
    expect(within(rows[2]).getByText("No")).toBeInTheDocument();
    expect(screen.getByText("Showing 1–2 of 2")).toBeInTheDocument();
    expect(requestsTo(ASSETS_PATH)[0].query).toEqual({ limit: "20", offset: "0" });
  });

  it("asks the API for the search and the filters that were chosen", async () => {
    const user = userEvent.setup();
    mockList((query) => page(query.type === "web_application" ? [makeAsset({ type: "web_application" })] : []));

    render(<AssetsPage />);
    await screen.findByText("No assets yet");

    await user.selectOptions(screen.getByLabelText("Filter by type"), "web_application");
    await waitFor(() => expect(requestsTo(ASSETS_PATH).at(-1)?.query.type).toBe("web_application"));

    await user.selectOptions(screen.getByLabelText("Filter by ownership status"), "verified");
    await waitFor(() => expect(requestsTo(ASSETS_PATH).at(-1)?.query.status).toBe("verified"));

    await user.type(screen.getByLabelText("Search assets"), "app");
    await waitFor(() => expect(requestsTo(ASSETS_PATH).at(-1)?.query.search).toBe("app"));
    // The search follows a pause in typing, not every keystroke.
    expect(requestsTo(ASSETS_PATH).map((request) => request.query.search).filter(Boolean)).toEqual(["app"]);
    expect(requestsTo(ASSETS_PATH).at(-1)?.query).toEqual({
      search: "app",
      type: "web_application",
      status: "verified",
      limit: "20",
      offset: "0",
    });
  });

  it("offers to clear the filters when they match nothing", async () => {
    const user = userEvent.setup();
    mockList((query) => page(query.status === "revoked" ? [] : [makeAsset()]));

    render(<AssetsPage />);
    await user.selectOptions(await screen.findByLabelText("Filter by ownership status"), "revoked");
    expect(await screen.findByText("No assets match these filters")).toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: "Clear filters" }));

    expect(await screen.findByRole("link", { name: "Customer portal" })).toBeInTheDocument();
    expect(screen.getByLabelText("Filter by ownership status")).toHaveValue("");
    expect(requestsTo(ASSETS_PATH).at(-1)?.query).toEqual({ limit: "20", offset: "0" });
  });

  it("offers the form, and its own page, when the organization has no asset", async () => {
    mockList(() => page([]));

    render(<AssetsPage />);

    expect(await screen.findByText("No assets yet")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "or open the form on its own page" })).toHaveAttribute("href", "/assets/new");
  });

  it("pages through the list", async () => {
    const user = userEvent.setup();
    mockList((query) => page([makeAsset()], { total: 25, limit: 20, offset: Number(query.offset ?? 0) }));

    render(<AssetsPage />);
    expect(await screen.findByText("Showing 1–1 of 25")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Previous" })).toBeDisabled();

    await user.click(screen.getByRole("button", { name: "Next" }));

    await waitFor(() => expect(requestsTo(ASSETS_PATH)).toHaveLength(2));
    expect(requestsTo(ASSETS_PATH)[1].query).toEqual({ limit: "20", offset: "20" });
    expect(await screen.findByText("Showing 21–21 of 25")).toBeInTheDocument();
  });

  it("shows the message of the API when the list cannot be read, and reads it again", async () => {
    const user = userEvent.setup();
    let attempts = 0;
    mockApi((request) => {
      if (request.path !== ASSETS_PATH) return undefined;
      attempts += 1;
      return attempts === 1
        ? errorResponse(500, "internal_error", "The assets could not be read.")
        : jsonResponse(page([makeAsset()]));
    });

    render(<AssetsPage />);

    expect(await screen.findByText("The assets could not be loaded")).toBeInTheDocument();
    expect(screen.getByText("The assets could not be read.")).toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: "Try again" }));

    expect(await screen.findByRole("link", { name: "Customer portal" })).toBeInTheDocument();
  });

  it("asks a visitor without a session to sign in", async () => {
    signOut();
    mockApi(() => undefined);

    render(<AssetsPage />);

    expect(await screen.findByText("Sign in to continue")).toBeInTheDocument();
    expect(requests).toHaveLength(0);
  });
});

describe("what a role may do on the assets page", () => {
  it("lets a viewer look, and nothing else", async () => {
    signInAs("viewer");
    mockList(() => page([makeAsset(), pending()]));

    render(<AssetsPage />);

    await screen.findByRole("table");
    expect(screen.getByRole("button", { name: "Add asset" })).toBeDisabled();
    expect(screen.getByRole("button", { name: "Add asset" })).toHaveAttribute("title", "Your role cannot add assets");
    expect(screen.queryByRole("button", { name: "Verify" })).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /Delete/ })).not.toBeInTheDocument();
    expect(screen.getAllByText("View only")).toHaveLength(2);
  });

  it("lets an analyst verify an asset that is pending, and not delete", async () => {
    signInAs("analyst");
    mockList(() => page([makeAsset(), pending()]));

    render(<AssetsPage />);

    await screen.findByRole("table");
    expect(screen.getByRole("button", { name: "Add asset" })).toBeEnabled();
    // Only the asset that is not verified yet can be verified.
    expect(screen.getAllByRole("button", { name: "Verify" })).toHaveLength(1);
    expect(screen.queryByRole("button", { name: /Delete/ })).not.toBeInTheDocument();
  });

  it("lets an administrator delete, after a confirmation", async () => {
    const user = userEvent.setup();
    let reads = 0;
    mockApi((request) => {
      if (request.path === ASSETS_PATH && request.method === "GET") {
        reads += 1;
        return jsonResponse(reads === 1 ? page([makeAsset(), pending()]) : page([pending()]));
      }
      if (request.path === `${ASSETS_PATH}/${ASSET_ID}` && request.method === "DELETE") {
        return jsonResponse({ message: "Asset deleted." });
      }
      return undefined;
    });

    render(<AssetsPage />);
    await user.click(await screen.findByRole("button", { name: "Delete Customer portal" }));

    const dialog = screen.getByRole("dialog", { name: "Delete this asset?" });
    expect(requestsTo(`${ASSETS_PATH}/${ASSET_ID}`, "DELETE")).toHaveLength(0);
    await user.click(within(dialog).getByRole("button", { name: "Delete asset" }));

    await waitFor(() => expect(requestsTo(`${ASSETS_PATH}/${ASSET_ID}`, "DELETE")).toHaveLength(1));
    await waitFor(() => expect(requestsTo(ASSETS_PATH)).toHaveLength(2));
    expect(screen.queryByRole("link", { name: "Customer portal" })).not.toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Marketing site" })).toBeInTheDocument();
    expect(toastCalls[0]).toMatchObject({ tone: "info", title: "Asset deleted", description: "app.example.com" });
  });
});

describe("adding an asset from the assets page", () => {
  it("adds it through the dialog, closes it, and reads the list again", async () => {
    const user = userEvent.setup();
    const created = makeAsset({ id: OTHER_ASSET_ID, name: "Shop", hostname: "shop.example.com" });
    let reads = 0;
    mockApi((request) => {
      if (request.path === ASSETS_PATH && request.method === "GET") {
        reads += 1;
        return jsonResponse(reads === 1 ? page([]) : page([created]));
      }
      if (request.path === ASSETS_PATH && request.method === "POST") return jsonResponse(created, 201);
      return undefined;
    });

    render(<AssetsPage />);
    expect(await screen.findByText("No assets yet")).toBeInTheDocument();
    expect(screen.queryByRole("dialog")).not.toBeInTheDocument();

    // The header and the empty state both offer the form.
    await user.click(screen.getAllByRole("button", { name: "Add asset" })[0]);
    const dialog = screen.getByRole("dialog", { name: "Add an asset" });
    await user.type(within(dialog).getByLabelText("Hostname"), "shop.example.com");
    await user.type(within(dialog).getByLabelText("Name (optional)"), "Shop");
    await user.click(within(dialog).getByRole("checkbox", { name: ATTESTATION }));
    await user.click(within(dialog).getByRole("button", { name: "Add asset" }));

    await waitFor(() => expect(requestsTo(ASSETS_PATH, "POST")).toHaveLength(1));
    expect(requestsTo(ASSETS_PATH, "POST")[0].body).toEqual({
      type: "website",
      hostname: "shop.example.com",
      scheme: "https",
      name: "Shop",
      notes: null,
      authorization_attestation: true,
    });
    await waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument());
    expect(await screen.findByRole("link", { name: "Shop" })).toHaveAttribute("href", `/assets/${OTHER_ASSET_ID}`);
    expect(requestsTo(ASSETS_PATH)).toHaveLength(2);
  });

  it("keeps the dialog open and shows the message of the API when the asset is refused", async () => {
    const user = userEvent.setup();
    mockApi((request) => {
      if (request.path === ASSETS_PATH && request.method === "GET") return jsonResponse(page([]));
      if (request.path === ASSETS_PATH && request.method === "POST") {
        return errorResponse(409, "asset_already_exists", "An asset with this hostname already exists.", { field: "hostname" });
      }
      return undefined;
    });

    render(<AssetsPage />);
    await user.click(await screen.findByRole("button", { name: "Add asset" }));
    const dialog = screen.getByRole("dialog", { name: "Add an asset" });
    await user.type(within(dialog).getByLabelText("Hostname"), "app.example.com");
    await user.click(within(dialog).getByRole("checkbox", { name: ATTESTATION }));
    await user.click(within(dialog).getByRole("button", { name: "Add asset" }));

    expect(await within(dialog).findByRole("alert")).toHaveTextContent("An asset with this hostname already exists.");
    expect(dialog).toBeInTheDocument();
    expect(requestsTo(ASSETS_PATH)).toHaveLength(1);
  });
});
