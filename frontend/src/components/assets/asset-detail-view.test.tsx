import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it } from "vitest";
import { AssetDetailView } from "@/components/assets/asset-detail-view";
import { errorResponse, jsonResponse, mockApi, requests, requestsTo } from "@/test/api-mock";
import {
  ASSET_ID,
  makeAsset,
  makeComponent,
  makeCounts,
  makeFindingSummary,
  makeScan,
  makeVerification,
  page,
  SCAN_ID,
} from "@/test/fixtures";
import { router, setLocation } from "@/test/navigation-state";
import { signInAs, signOut, toastCalls } from "@/test/session-state";
import { hasText } from "@/test/text";

const ASSETS_PATH = "/api/v1/assets";
const ASSET_PATH = `${ASSETS_PATH}/${ASSET_ID}`;
const SUMMARY_PATH = "/api/v1/findings/summary";
const SCANS_PATH = `${ASSET_PATH}/scans`;
const FINDINGS_PATH = "/api/v1/findings";
const COMPONENTS_PATH = `${ASSET_PATH}/components`;
const VERIFICATIONS_PATH = `${ASSET_PATH}/verifications`;
const SCANS_POST_PATH = "/api/v1/scans";

type PageOf<T> = ReturnType<typeof page<T>>;

interface Answers {
  asset?: () => ReturnType<typeof makeAsset>;
  summary?: () => ReturnType<typeof makeCounts>;
  scans?: (query: Record<string, string>) => PageOf<ReturnType<typeof makeScan>>;
  findings?: (query: Record<string, string>) => PageOf<ReturnType<typeof makeFindingSummary>>;
  components?: (query: Record<string, string>) => PageOf<ReturnType<typeof makeComponent>>;
  verifications?: (query: Record<string, string>) => PageOf<ReturnType<typeof makeVerification>>;
}

function mockAsset(answers: Answers = {}) {
  mockApi((request) => {
    if (request.path === ASSET_PATH && request.method === "GET") return jsonResponse(answers.asset?.() ?? makeAsset());
    if (request.path === SUMMARY_PATH) return jsonResponse(answers.summary?.() ?? makeCounts());
    if (request.path === SCANS_PATH) return jsonResponse(answers.scans?.(request.query) ?? page([]));
    if (request.path === FINDINGS_PATH) return jsonResponse(answers.findings?.(request.query) ?? page([]));
    if (request.path === COMPONENTS_PATH) return jsonResponse(answers.components?.(request.query) ?? page([]));
    if (request.path === VERIFICATIONS_PATH) return jsonResponse(answers.verifications?.(request.query) ?? page([]));
    return undefined;
  });
}

const pending = () =>
  makeAsset({ verification_status: "pending_verification", verification_method: null, verified_at: null, scannable: false });

beforeEach(() => {
  setLocation(`/assets/${ASSET_ID}`);
  signInAs("admin");
  toastCalls.length = 0;
  document.cookie = "cybershield_csrf=csrf-token; path=/";
});

describe("the asset page", () => {
  it("shows the asset and the API's counts, and reads only what the overview needs", async () => {
    mockAsset();

    render(<AssetDetailView assetId={ASSET_ID} />);

    expect(await screen.findByRole("heading", { name: "Customer portal", level: 1 })).toBeInTheDocument();
    expect(screen.getAllByText("https://app.example.com").length).toBeGreaterThan(0);
    expect(screen.getByRole("link", { name: "Assets" })).toHaveAttribute("href", "/assets");
    expect(screen.getByText("DNS TXT record")).toBeInTheDocument();
    expect(screen.getAllByText("Scannable").length).toBeGreaterThan(0);

    expect(await screen.findByText("86")).toBeInTheDocument();
    expect(screen.getByText("Provisional")).toBeInTheDocument();
    expect(screen.getByText(makeCounts().formula)).toBeInTheDocument();
    expect(requestsTo(SUMMARY_PATH)[0].query).toEqual({ asset_id: ASSET_ID });
    expect(requestsTo(SCANS_PATH)).toHaveLength(0);
    expect(requestsTo(FINDINGS_PATH)).toHaveLength(0);
    expect(requestsTo(COMPONENTS_PATH)).toHaveLength(0);
    expect(requestsTo(VERIFICATIONS_PATH)).toHaveLength(0);
  });

  it("reads the tab named by the URL, and puts a changed tab in the URL", async () => {
    const user = userEvent.setup();
    setLocation(`/assets/${ASSET_ID}?tab=findings`);
    mockAsset({ findings: () => page([makeFindingSummary()]) });

    render(<AssetDetailView assetId={ASSET_ID} />);

    await waitFor(() => expect(requestsTo(FINDINGS_PATH)).toHaveLength(1));
    expect(requestsTo(FINDINGS_PATH)[0].query).toEqual({ asset_id: ASSET_ID, limit: "20", offset: "0" });
    expect(screen.getByRole("tab", { name: "Findings" })).toHaveAttribute("aria-selected", "true");
    expect(
      within(screen.getByRole("table", { name: "Findings of the asset" })).getByRole("link", {
        name: "The certificate chain is incomplete",
      }),
    ).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Open in the catalog" })).toHaveAttribute(
      "href",
      `/vulnerabilities?asset_id=${ASSET_ID}`,
    );
    // The overview is not read while another tab is open.
    expect(requestsTo(SUMMARY_PATH)).toHaveLength(0);

    await user.click(screen.getByRole("tab", { name: "Technologies" }));

    await waitFor(() => expect(requestsTo(COMPONENTS_PATH)).toHaveLength(1));
    expect(window.location.search).toBe("?tab=technologies");
    expect(requestsTo(COMPONENTS_PATH)[0].query).toEqual({ current: "false", limit: "20", offset: "0" });

    await user.click(screen.getByRole("tab", { name: "Overview" }));

    expect(window.location.search).toBe("");
    await waitFor(() => expect(requestsTo(SUMMARY_PATH)).toHaveLength(1));
  });

  it("opens the overview for a tab the page does not have", async () => {
    setLocation(`/assets/${ASSET_ID}?tab=secrets`);
    mockAsset();

    render(<AssetDetailView assetId={ASSET_ID} />);

    expect(await screen.findByText(makeCounts().formula)).toBeInTheDocument();
    expect(screen.getByRole("tab", { name: "Overview" })).toHaveAttribute("aria-selected", "true");
  });

  it("says that an asset of another organization was not found", async () => {
    mockApi((request) => (request.path === ASSET_PATH ? errorResponse(404, "not_found", "Not found.") : undefined));

    render(<AssetDetailView assetId={ASSET_ID} />);

    expect(await screen.findByText("Asset not found")).toBeInTheDocument();
    expect(screen.getByText("This asset does not exist, or it belongs to another organization.")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Try again" })).not.toBeInTheDocument();
  });

  it("asks a visitor without a session to sign in", async () => {
    signOut();
    mockApi(() => undefined);

    render(<AssetDetailView assetId={ASSET_ID} />);

    expect(await screen.findByText("Sign in to continue")).toBeInTheDocument();
    expect(requests).toHaveLength(0);
  });
});

describe("the assessments of an asset", () => {
  it("lists them, links each one, and says that one is in progress", async () => {
    setLocation(`/assets/${ASSET_ID}?tab=assessments`);
    mockAsset({ scans: () => page([makeScan({ status: "running", summary: null })]) });

    render(<AssetDetailView assetId={ASSET_ID} />);

    const notice = "An assessment of this asset is in progress · refreshing every 5 seconds";
    expect((await screen.findAllByText(hasText(notice))).length).toBeGreaterThan(0);
    expect(screen.getByRole("link", { name: "app.example.com" })).toHaveAttribute("href", `/website-scans/${SCAN_ID}`);
    expect(requestsTo(SCANS_PATH)[0].query).toEqual({ limit: "20", offset: "0" });
  });

  it("offers to start one when the asset is scannable and none has run", async () => {
    const user = userEvent.setup();
    signInAs("analyst");
    setLocation(`/assets/${ASSET_ID}?tab=assessments`);
    mockAsset();

    render(<AssetDetailView assetId={ASSET_ID} />);

    expect(await screen.findByText("No assessments yet")).toBeInTheDocument();
    // The header and the empty state both offer it.
    expect(screen.getAllByRole("button", { name: "Start assessment" })).toHaveLength(2);
    await user.click(screen.getAllByRole("button", { name: "Start assessment" })[1]);
    expect(screen.getByRole("dialog")).toBeInTheDocument();
  });

  it("explains that an asset must be verified first, and offers nothing to start", async () => {
    setLocation(`/assets/${ASSET_ID}?tab=assessments`);
    mockAsset({ asset: pending });

    render(<AssetDetailView assetId={ASSET_ID} />);

    expect(await screen.findByText("This asset must pass ownership verification before it can be assessed.")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Start assessment" })).not.toBeInTheDocument();
  });

  it("pages through them", async () => {
    const user = userEvent.setup();
    setLocation(`/assets/${ASSET_ID}?tab=assessments`);
    mockAsset({
      scans: (query) => page([makeScan()], { total: 25, limit: 20, offset: Number(query.offset ?? 0) }),
    });

    render(<AssetDetailView assetId={ASSET_ID} />);

    expect(await screen.findByText("Showing 1–1 of 25 · Page 1 of 2")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Next page" }));

    await waitFor(() => expect(requestsTo(SCANS_PATH)).toHaveLength(2));
    expect(requestsTo(SCANS_PATH)[1].query).toEqual({ limit: "20", offset: "20" });
  });
});

describe("the technologies of an asset", () => {
  it("lists them with their evidence as text, never as markup", async () => {
    setLocation(`/assets/${ASSET_ID}?tab=technologies`);
    mockAsset({
      components: () =>
        page([
          makeComponent(),
          makeComponent({
            id: "91919191-9191-4919-8919-919191919191",
            name: '<img src=x onerror="alert(1)">',
            version: "1.25.0",
            evidence: { header: '<img src=x onerror="alert(1)">' },
          }),
        ]),
    });

    const { container } = render(<AssetDetailView assetId={ASSET_ID} />);

    const table = await screen.findByRole("table", { name: "Technologies detected on the asset" });
    const rows = within(table).getAllByRole("row");
    expect(rows).toHaveLength(3);

    const first = within(rows[1]);
    expect(first.getByText("web_server")).toBeInTheDocument();
    expect(first.getByText("nginx")).toBeInTheDocument();
    expect(first.getByText("1.26.2")).toBeInTheDocument();
    expect(first.getByText("server_header")).toBeInTheDocument();
    expect(first.getByText('header: "Server"')).toBeInTheDocument();
    expect(first.getByText('value: "nginx/1.26.2"')).toBeInTheDocument();

    // The second row's name and evidence are stored text, and are shown as text.
    const second = within(rows[2]);
    expect(second.getByText("1.25.0")).toBeInTheDocument();
    expect(second.getByText('<img src=x onerror="alert(1)">')).toBeInTheDocument();
    expect(second.getByText('header: "<img src=x onerror=\\"alert(1)\\">"')).toBeInTheDocument();
    expect(container.querySelector("img")).toBeNull();
  });

  it("narrows them to the latest assessment with the filter in the URL", async () => {
    const user = userEvent.setup();
    setLocation(`/assets/${ASSET_ID}?tab=technologies&components=current`);
    mockAsset({ components: () => page([makeComponent()]) });

    render(<AssetDetailView assetId={ASSET_ID} />);

    await waitFor(() => expect(requestsTo(COMPONENTS_PATH)).toHaveLength(1));
    expect(requestsTo(COMPONENTS_PATH)[0].query).toEqual({ current: "true", limit: "20", offset: "0" });
    expect(screen.getByLabelText("Filter the technologies")).toHaveValue("current");

    await user.selectOptions(screen.getByLabelText("Filter the technologies"), "all");

    await waitFor(() => expect(requestsTo(COMPONENTS_PATH)).toHaveLength(2));
    expect(window.location.search).toBe("?tab=technologies");
    expect(requestsTo(COMPONENTS_PATH)[1].query).toEqual({ current: "false", limit: "20", offset: "0" });
  });

  it("sorts them by a column header, within the rows on the page", async () => {
    const user = userEvent.setup();
    setLocation(`/assets/${ASSET_ID}?tab=technologies`);
    mockAsset({
      components: () =>
        page([
          makeComponent({ id: "91919191-9191-4919-8919-919191919191", name: "nginx" }),
          makeComponent({ id: "92929292-9292-4929-8929-929292929292", name: "Apache", version: null }),
          makeComponent({ id: "93939393-9393-4939-8939-939393939393", name: "caddy" }),
        ]),
    });

    render(<AssetDetailView assetId={ASSET_ID} />);

    const table = await screen.findByRole("table", { name: "Technologies detected on the asset" });
    const names = () =>
      within(table)
        .getAllByRole("row")
        .slice(1)
        .map((row) => within(row).getAllByRole("cell")[1].textContent);
    // The order the API returned, before any sort.
    expect(names()).toEqual(["nginx", "Apache", "caddy"]);

    await user.click(within(table).getByRole("button", { name: "Name" }));

    expect(within(table).getByRole("columnheader", { name: /Name/ })).toHaveAttribute("aria-sort", "ascending");
    expect(names()).toEqual(["Apache", "caddy", "nginx"]);
    expect(screen.getByText(/Sorted within the rows on this page/)).toBeInTheDocument();
  });

  it("says when none was detected", async () => {
    setLocation(`/assets/${ASSET_ID}?tab=technologies&components=current`);
    mockAsset();

    render(<AssetDetailView assetId={ASSET_ID} />);

    expect(await screen.findByText("No technologies detected")).toBeInTheDocument();
    expect(screen.getByText("The latest assessment of this asset identified none. Choose all detections to see earlier ones.")).toBeInTheDocument();
  });
});

describe("the ownership history of an asset", () => {
  it("lists every challenge with its state, its attempts and its reason", async () => {
    setLocation(`/assets/${ASSET_ID}?tab=ownership`);
    mockAsset({
      verifications: () =>
        page([
          makeVerification(),
          makeVerification({
            id: "56565656-5656-4565-8565-565656565656",
            status: "failed",
            verified_at: null,
            attempt_count: 5,
            attempts_remaining: 0,
            failure_reason: "record_not_found",
          }),
        ]),
    });

    render(<AssetDetailView assetId={ASSET_ID} />);

    const table = await screen.findByRole("table", { name: "Ownership challenges of the asset" });
    const rows = within(table).getAllByRole("row");
    expect(rows).toHaveLength(3);
    // The state of each challenge, and not the column heading of the same name.
    expect(within(rows[1]).getByText("Verified")).toBeInTheDocument();
    expect(within(rows[2]).getByText("Failed")).toBeInTheDocument();
    expect(within(table).getAllByText("DNS TXT record")).toHaveLength(2);
    expect(within(rows[1]).getByText("1 used · 4 left")).toBeInTheDocument();
    expect(within(rows[2]).getByText("5 used · 0 left")).toBeInTheDocument();
    expect(within(rows[2]).getByText("record_not_found")).toBeInTheDocument();
    expect(requestsTo(VERIFICATIONS_PATH)[0].query).toEqual({ limit: "20", offset: "0" });
  });

  it("sorts the challenges by a column header, newest first", async () => {
    const user = userEvent.setup();
    setLocation(`/assets/${ASSET_ID}?tab=ownership`);
    mockAsset({
      verifications: () =>
        page([
          makeVerification({
            id: "56565656-5656-4565-8565-565656565656",
            issued_at: "2026-02-03T09:05:00Z",
            attempt_count: 1,
            attempts_remaining: 4,
          }),
          makeVerification({
            id: "57575757-5757-4575-8575-575757575757",
            issued_at: "2026-02-01T09:05:00Z",
            attempt_count: 2,
            attempts_remaining: 3,
          }),
          makeVerification({
            id: "58585858-5858-4585-8585-585858585858",
            issued_at: "2026-02-02T09:05:00Z",
            attempt_count: 3,
            attempts_remaining: 2,
          }),
        ]),
    });

    render(<AssetDetailView assetId={ASSET_ID} />);

    const table = await screen.findByRole("table", { name: "Ownership challenges of the asset" });
    // The attempts of each row tell the rows apart, whatever the order.
    const attempts = () =>
      within(table)
        .getAllByRole("row")
        .slice(1)
        .map((row) => within(row).getAllByRole("cell")[5].textContent);
    expect(attempts()).toEqual(["1 used · 4 left", "2 used · 3 left", "3 used · 2 left"]);

    await user.click(within(table).getByRole("button", { name: "Issued" }));

    expect(within(table).getByRole("columnheader", { name: /Issued/ })).toHaveAttribute("aria-sort", "descending");
    // February 3, then February 2, then February 1.
    expect(attempts()).toEqual(["1 used · 4 left", "3 used · 2 left", "2 used · 3 left"]);
  });

  it("says when no challenge was issued", async () => {
    setLocation(`/assets/${ASSET_ID}?tab=ownership`);
    mockAsset();

    render(<AssetDetailView assetId={ASSET_ID} />);

    expect(await screen.findByText("No ownership challenges yet")).toBeInTheDocument();
  });
});

describe("what a role may do on the asset page", () => {
  it("offers a viewer nothing that writes", async () => {
    signInAs("viewer");
    mockAsset({ asset: pending });

    render(<AssetDetailView assetId={ASSET_ID} />);

    expect(await screen.findByRole("heading", { name: "Customer portal", level: 1 })).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Verify ownership" })).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Start assessment" })).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Edit" })).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Delete asset" })).not.toBeInTheDocument();
  });

  it("offers an analyst ownership verification, and nothing else that writes", async () => {
    signInAs("analyst");
    mockAsset({ asset: pending });

    render(<AssetDetailView assetId={ASSET_ID} />);

    expect(await screen.findByRole("button", { name: "Verify ownership" })).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Start assessment" })).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Edit" })).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Delete asset" })).not.toBeInTheDocument();
  });

  it("offers an administrator every action the state of the asset allows", async () => {
    mockAsset();

    render(<AssetDetailView assetId={ASSET_ID} />);

    expect(await screen.findByRole("button", { name: "Start assessment" })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Edit" })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Delete asset" })).toBeInTheDocument();
    // A verified asset has nothing left to verify.
    expect(screen.queryByRole("button", { name: "Verify ownership" })).not.toBeInTheDocument();
  });
});

describe("the actions on the asset page", () => {
  it("edits the asset and reads it again", async () => {
    const user = userEvent.setup();
    let reads = 0;
    mockApi((request) => {
      if (request.path === ASSET_PATH && request.method === "GET") {
        reads += 1;
        return jsonResponse(reads === 1 ? makeAsset() : makeAsset({ name: "Portal" }));
      }
      if (request.path === ASSET_PATH && request.method === "PATCH") return jsonResponse(makeAsset({ name: "Portal" }));
      if (request.path === SUMMARY_PATH) return jsonResponse(makeCounts());
      return undefined;
    });

    render(<AssetDetailView assetId={ASSET_ID} />);
    await user.click(await screen.findByRole("button", { name: "Edit" }));
    await user.clear(screen.getByLabelText("Name"));
    await user.type(screen.getByLabelText("Name"), "Portal");
    await user.click(screen.getByRole("button", { name: "Save changes" }));

    await waitFor(() => expect(requestsTo(ASSET_PATH, "PATCH")).toHaveLength(1));
    expect(requestsTo(ASSET_PATH, "PATCH")[0].body).toEqual({ name: "Portal" });
    await waitFor(() => expect(requestsTo(ASSET_PATH)).toHaveLength(2));
    expect(await screen.findByRole("heading", { name: "Portal", level: 1 })).toBeInTheDocument();
  });

  it("deletes the asset after a confirmation, and opens the assets page", async () => {
    const user = userEvent.setup();
    mockApi((request) => {
      if (request.path === ASSET_PATH && request.method === "GET") return jsonResponse(makeAsset());
      if (request.path === ASSET_PATH && request.method === "DELETE") return jsonResponse({ message: "Asset deleted." });
      if (request.path === SUMMARY_PATH) return jsonResponse(makeCounts());
      return undefined;
    });

    render(<AssetDetailView assetId={ASSET_ID} />);
    await user.click(await screen.findByRole("button", { name: "Delete asset" }));

    const dialog = screen.getByRole("dialog", { name: "Delete this asset?" });
    expect(within(dialog).getByText(/its PDF reports are removed/)).toBeInTheDocument();
    expect(requestsTo(ASSET_PATH, "DELETE")).toHaveLength(0);

    await user.click(within(dialog).getByRole("button", { name: "Delete asset" }));

    await waitFor(() => expect(router.push).toHaveBeenCalledWith("/assets"));
    expect(requestsTo(ASSET_PATH, "DELETE")).toHaveLength(1);
    expect(toastCalls[0]).toMatchObject({ tone: "info", title: "Asset deleted", description: "app.example.com" });
  });

  it("starts an assessment of this asset and opens it", async () => {
    const user = userEvent.setup();
    signInAs("analyst");
    mockApi((request) => {
      if (request.path === ASSET_PATH && request.method === "GET") return jsonResponse(makeAsset());
      if (request.path === SUMMARY_PATH) return jsonResponse(makeCounts());
      if (request.path === ASSETS_PATH) return jsonResponse(page([makeAsset()]));
      if (request.path === SCANS_POST_PATH && request.method === "POST") return jsonResponse(makeScan({ status: "queued" }), 202);
      return undefined;
    });

    render(<AssetDetailView assetId={ASSET_ID} />);
    await user.click(await screen.findByRole("button", { name: "Start assessment" }));

    const dialog = await screen.findByRole("dialog");
    await waitFor(() => expect(within(dialog).getByLabelText("Primary asset")).toHaveValue(ASSET_ID));
    await user.click(within(dialog).getByRole("button", { name: "Start assessment" }));

    await waitFor(() => expect(router.push).toHaveBeenCalledWith(`/website-scans/${SCAN_ID}`));
    expect(requestsTo(SCANS_POST_PATH, "POST")[0].body).toEqual({ asset_id: ASSET_ID, additional_asset_ids: [] });
  });
});
