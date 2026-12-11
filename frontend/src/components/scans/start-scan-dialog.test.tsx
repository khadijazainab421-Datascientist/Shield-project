import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { StartScanDialog } from "@/components/scans/start-scan-dialog";
import { errorResponse, jsonResponse, mockApi, requests, requestsTo } from "@/test/api-mock";
import { ASSET_ID, makeAsset, makeScan, OTHER_ASSET_ID, page } from "@/test/fixtures";
import { setLocation } from "@/test/navigation-state";
import { signInAs, toastCalls } from "@/test/session-state";

const WEB_APP_ID = "12121212-1212-4121-8121-121212121212";
const SECOND_WEB_ID = "13131313-1313-4131-8131-131313131313";
const THIRD_WEB_ID = "14141414-1414-4141-8141-141414141414";

const verified = () =>
  page([
    makeAsset(),
    makeAsset({ id: OTHER_ASSET_ID, hostname: "www.example.com", name: "Marketing site" }),
    makeAsset({ id: WEB_APP_ID, hostname: "api.example.com", name: "API", type: "web_application" }),
    makeAsset({ id: SECOND_WEB_ID, hostname: "shop.example.com", name: "Shop" }),
    makeAsset({ id: THIRD_WEB_ID, hostname: "docs.example.com", name: "Docs" }),
  ]);

function mockStart(result: () => Response) {
  mockApi((request) => {
    if (request.path === "/api/v1/assets") return jsonResponse(verified());
    if (request.path === "/api/v1/scans" && request.method === "POST") return result();
    return undefined;
  });
}

beforeEach(() => {
  setLocation("/website-scans");
  signInAs("analyst");
  toastCalls.length = 0;
  // The session cookie pair the API client reads its CSRF token from.
  document.cookie = "cybershield_csrf=csrf-token; path=/";
});

describe("the start-assessment dialog", () => {
  it("offers the verified assets of the organization, a hundred at most", async () => {
    mockStart(() => jsonResponse(makeScan(), 202));

    render(<StartScanDialog onClose={() => undefined} onStarted={() => undefined} />);

    const dialog = await screen.findByRole("dialog");
    await waitFor(() => expect(within(dialog).getByLabelText("Primary asset")).toBeInTheDocument());
    expect(requestsTo("/api/v1/assets")[0].query).toEqual({ status: "verified", limit: "100", offset: "0" });
    const options = within(within(dialog).getByLabelText("Primary asset")).getAllByRole("option");
    expect(options.map((option) => option.textContent)).toEqual([
      "Select an asset",
      "app.example.com · Website",
      "www.example.com · Website",
      "api.example.com · Web application",
      "shop.example.com · Website",
      "docs.example.com · Website",
    ]);
  });

  it("says so when the organization has no verified asset", async () => {
    mockApi((request) => (request.path === "/api/v1/assets" ? jsonResponse(page([])) : undefined));

    render(<StartScanDialog onClose={() => undefined} onStarted={() => undefined} />);

    expect(await screen.findByText(/No verified asset is available/)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Start assessment" })).toBeDisabled();
  });

  it("sends the primary asset alone when nothing is added", async () => {
    const user = userEvent.setup();
    const onStarted = vi.fn();
    mockStart(() => jsonResponse(makeScan({ status: "queued" }), 202));

    render(<StartScanDialog onClose={() => undefined} onStarted={onStarted} />);
    await user.selectOptions(await screen.findByLabelText("Primary asset"), ASSET_ID);
    await user.click(screen.getByRole("button", { name: "Start assessment" }));

    await waitFor(() => expect(onStarted).toHaveBeenCalledTimes(1));
    expect(requestsTo("/api/v1/scans", "POST")[0].body).toEqual({ asset_id: ASSET_ID, additional_asset_ids: [] });
    expect(requestsTo("/api/v1/scans", "POST")[0].headers["X-CSRF-Token"]).toBe("csrf-token");
    expect(toastCalls[0]).toMatchObject({ tone: "success", title: "Assessment queued" });
  });

  it("offers additional assets of the primary's type only, and three at most", async () => {
    const user = userEvent.setup();
    const onStarted = vi.fn();
    mockStart(() => jsonResponse(makeScan({ status: "queued" }), 202));

    render(<StartScanDialog onClose={() => undefined} onStarted={onStarted} />);
    const dialog = await screen.findByRole("dialog");
    await user.selectOptions(within(dialog).getByLabelText("Primary asset"), ASSET_ID);

    // The primary itself and the asset of another type are not offered.
    expect(within(dialog).queryByRole("checkbox", { name: "app.example.com" })).not.toBeInTheDocument();
    expect(within(dialog).queryByRole("checkbox", { name: "api.example.com" })).not.toBeInTheDocument();
    expect(within(dialog).getByText(/0 of 3 selected/)).toBeInTheDocument();

    await user.click(within(dialog).getByRole("checkbox", { name: "www.example.com" }));
    await user.click(within(dialog).getByRole("checkbox", { name: "shop.example.com" }));
    await user.click(within(dialog).getByRole("checkbox", { name: "docs.example.com" }));
    expect(within(dialog).getByText(/3 of 3 selected/)).toBeInTheDocument();

    // The primary asset changes to the only asset of the other type: the
    // additional ones are dropped, and there is none to add.
    await user.selectOptions(within(dialog).getByLabelText("Primary asset"), WEB_APP_ID);
    expect(within(dialog).queryAllByRole("checkbox")).toHaveLength(0);
    expect(within(dialog).queryByText(/of 3 selected/)).not.toBeInTheDocument();

    await user.selectOptions(within(dialog).getByLabelText("Primary asset"), ASSET_ID);
    await user.click(within(dialog).getByRole("checkbox", { name: "www.example.com" }));
    await user.click(within(dialog).getByRole("checkbox", { name: "shop.example.com" }));
    await user.click(within(dialog).getByRole("checkbox", { name: "docs.example.com" }));
    await user.click(within(dialog).getByRole("button", { name: "Start assessment" }));

    await waitFor(() => expect(onStarted).toHaveBeenCalledTimes(1));
    expect(requestsTo("/api/v1/scans", "POST")[0].body).toEqual({
      asset_id: ASSET_ID,
      additional_asset_ids: [OTHER_ASSET_ID, SECOND_WEB_ID, THIRD_WEB_ID],
    });
  });

  it("preselects the asset it was opened for", async () => {
    mockStart(() => jsonResponse(makeScan(), 202));

    render(<StartScanDialog onClose={() => undefined} onStarted={() => undefined} initialAssetId={OTHER_ASSET_ID} />);

    await waitFor(() => expect(screen.getByLabelText("Primary asset")).toHaveValue(OTHER_ASSET_ID));
    // Of the primary's type, and not the primary itself.
    expect(screen.getByRole("checkbox", { name: "app.example.com" })).toBeInTheDocument();
    expect(screen.queryByRole("checkbox", { name: "www.example.com" })).not.toBeInTheDocument();
  });

  it("shows the API's message when the request is refused, and starts nothing", async () => {
    const user = userEvent.setup();
    const onStarted = vi.fn();
    mockStart(() => errorResponse(403, "email_not_verified", "Verify your email address before starting an assessment."));

    render(<StartScanDialog onClose={() => undefined} onStarted={onStarted} />);
    await user.selectOptions(await screen.findByLabelText("Primary asset"), ASSET_ID);
    await user.click(screen.getByRole("button", { name: "Start assessment" }));

    expect(await screen.findByRole("alert")).toHaveTextContent("Verify your email address before starting an assessment.");
    expect(onStarted).not.toHaveBeenCalled();
    expect(screen.getByRole("dialog")).toBeInTheDocument();
  });

  it("offers to try again when the assets cannot be read", async () => {
    const user = userEvent.setup();
    let attempts = 0;
    mockApi((request) => {
      if (request.path !== "/api/v1/assets") return undefined;
      attempts += 1;
      return attempts === 1
        ? errorResponse(500, "internal_error", "The assets could not be read.")
        : jsonResponse(verified());
    });

    render(<StartScanDialog onClose={() => undefined} onStarted={() => undefined} />);

    expect(await screen.findByRole("alert")).toHaveTextContent("The assets could not be read.");
    await user.click(screen.getByRole("button", { name: "Try again" }));
    await waitFor(() => expect(screen.getByLabelText("Primary asset")).toBeInTheDocument());
    expect(requests.filter((request) => request.path === "/api/v1/assets")).toHaveLength(2);
  });
});
