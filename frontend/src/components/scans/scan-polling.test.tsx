import { render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { AssetDetailView } from "@/components/assets/asset-detail-view";
import { ScanDetailView } from "@/components/scans/scan-detail-view";
import { ScansView } from "@/components/scans/scans-view";
import { usePoll } from "@/hooks/use-poll";
import { jsonResponse, mockApi, requests } from "@/test/api-mock";
import { ASSET_ID, makeAsset, makeCounts, makeScan, makeScanDetail, page, SCAN_ID } from "@/test/fixtures";
import { setLocation } from "@/test/navigation-state";
import { signInAs, signOut } from "@/test/session-state";

/**
 * Decision D4: a page with a queued or running assessment is read again every
 * five seconds, and only then. The timer itself is tested in
 * `use-poll.test.tsx`; here the hook is replaced, so that what each page asks
 * of it can be read without waiting for a tick.
 */
vi.mock("@/hooks/use-poll", () => ({ usePoll: vi.fn(() => false) }));

const poll = vi.mocked(usePoll);
/** The `active` argument of the last call. */
const active = () => poll.mock.calls.at(-1)?.[1];

const ACTIVE = ["queued", "running"] as const;
const SETTLED = ["completed", "failed", "cancelled"] as const;

beforeEach(() => {
  poll.mockClear();
  signInAs("analyst");
});

describe("the assessments page", () => {
  const mockList = (status: (typeof ACTIVE)[number] | (typeof SETTLED)[number]) =>
    mockApi((request) => {
      if (request.path === "/api/v1/scans") return jsonResponse(page([makeScan({ status })]));
      if (request.path === "/api/v1/assets") return jsonResponse(page([makeAsset()]));
      return undefined;
    });

  it.each(ACTIVE)("follows an assessment that is %s", async (status) => {
    mockList(status);

    render(<ScansView />);

    await screen.findByRole("link", { name: "app.example.com" });
    expect(active()).toBe(true);
  });

  it.each(SETTLED)("does not follow an assessment that is %s", async (status) => {
    mockList(status);

    render(<ScansView />);

    await screen.findByRole("link", { name: "app.example.com" });
    expect(active()).toBe(false);
  });

  it("follows nothing for a visitor", async () => {
    signOut();
    mockList("running");

    render(<ScansView />);

    expect(await screen.findByText("Sign in to continue")).toBeInTheDocument();
    expect(active()).toBe(false);
    expect(requests).toHaveLength(0);
  });
});

describe("the assessment page", () => {
  const mockDetail = (status: (typeof ACTIVE)[number] | (typeof SETTLED)[number]) =>
    mockApi((request) => {
      if (request.path === `/api/v1/scans/${SCAN_ID}`) return jsonResponse(makeScanDetail({ status }));
      if (request.path === `/api/v1/scans/${SCAN_ID}/findings`) return jsonResponse(page([]));
      return undefined;
    });

  it.each(ACTIVE)("follows an assessment that is %s", async (status) => {
    setLocation(`/website-scans/${SCAN_ID}`);
    mockDetail(status);

    render(<ScanDetailView scanId={SCAN_ID} />);

    await screen.findByRole("heading", { name: "app.example.com", level: 1 });
    expect(active()).toBe(true);
  });

  it.each(SETTLED)("does not follow an assessment that is %s", async (status) => {
    setLocation(`/website-scans/${SCAN_ID}`);
    mockDetail(status);

    render(<ScanDetailView scanId={SCAN_ID} />);

    await screen.findByRole("heading", { name: "app.example.com", level: 1 });
    expect(active()).toBe(false);
  });
});

describe("the asset page", () => {
  const mockAsset = (status: (typeof ACTIVE)[number] | (typeof SETTLED)[number]) =>
    mockApi((request) => {
      if (request.path === `/api/v1/assets/${ASSET_ID}`) return jsonResponse(makeAsset());
      if (request.path === "/api/v1/findings/summary") return jsonResponse(makeCounts());
      if (request.path === `/api/v1/assets/${ASSET_ID}/scans`) return jsonResponse(page([makeScan({ status })]));
      return undefined;
    });

  it("follows a running assessment while the Assessments tab is open", async () => {
    setLocation(`/assets/${ASSET_ID}?tab=assessments`);
    mockAsset("running");

    render(<AssetDetailView assetId={ASSET_ID} />);

    await screen.findByRole("heading", { name: "Customer portal", level: 1 });
    await waitFor(() => expect(active()).toBe(true));
  });

  it("does not follow it from the overview", async () => {
    setLocation(`/assets/${ASSET_ID}`);
    mockAsset("running");

    render(<AssetDetailView assetId={ASSET_ID} />);

    await screen.findByRole("heading", { name: "Customer portal", level: 1 });
    expect(active()).toBe(false);
  });

  it("does not follow a finished assessment", async () => {
    setLocation(`/assets/${ASSET_ID}?tab=assessments`);
    mockAsset("completed");

    render(<AssetDetailView assetId={ASSET_ID} />);

    await screen.findByRole("heading", { name: "Customer portal", level: 1 });
    await waitFor(() => expect(active()).toBe(false));
    expect(requests.some((request) => request.path === `/api/v1/assets/${ASSET_ID}/scans`)).toBe(true);
  });
});
