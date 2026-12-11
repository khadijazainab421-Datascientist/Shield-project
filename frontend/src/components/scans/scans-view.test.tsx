import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it } from "vitest";
import { ScansView } from "@/components/scans/scans-view";
import { errorResponse, jsonResponse, mockApi, requests, requestsTo } from "@/test/api-mock";
import { ASSET_ID, makeAsset, makeScan, page, SCAN_ID } from "@/test/fixtures";
import { router, setLocation } from "@/test/navigation-state";
import { signInAs, signOut } from "@/test/session-state";

beforeEach(() => {
  setLocation("/website-scans");
  signInAs("analyst");
});

describe("the assessments page", () => {
  it("lists the assessments the API returns and links each one", async () => {
    mockApi((request) => {
      if (request.path === "/api/v1/scans") return jsonResponse(page([makeScan()]));
      if (request.path === "/api/v1/assets") return jsonResponse(page([makeAsset()]));
      return undefined;
    });

    render(<ScansView />);

    const link = await screen.findByRole("link", { name: "app.example.com" });
    expect(link).toHaveAttribute("href", `/website-scans/${SCAN_ID}`);
    const table = screen.getByRole("table", { name: "Assessments" });
    expect(within(table).getByText("Completed")).toBeInTheDocument();
    // The stored summary of the assessment: two findings, score 86, 72 seconds.
    expect(within(table).getByRole("columnheader", { name: /Findings/ })).toBeInTheDocument();
    expect(within(table).getByText("86")).toBeInTheDocument();
    expect(within(table).getByText("1 min 12 s")).toBeInTheDocument();
    expect(screen.getByText("Showing 1–1 of 1 · Page 1 of 1")).toBeInTheDocument();
  });

  it("asks the API for the page named by the URL and for the filters in it", async () => {
    setLocation(`/website-scans?status=failed&asset_id=${ASSET_ID}&offset=40`);
    mockApi((request) => {
      if (request.path === "/api/v1/scans") return jsonResponse(page([], { total: 0, offset: 40 }));
      if (request.path === "/api/v1/assets") return jsonResponse(page([makeAsset()]));
      return undefined;
    });

    render(<ScansView />);

    await waitFor(() => expect(requestsTo("/api/v1/scans")).toHaveLength(1));
    expect(requestsTo("/api/v1/scans")[0].query).toEqual({
      status: "failed",
      asset_id: ASSET_ID,
      limit: "20",
      offset: "40",
    });
    expect(await screen.findByText("No assessments match these filters")).toBeInTheDocument();
    expect(screen.getByLabelText("Filter by status")).toHaveValue("failed");
    expect(screen.getByLabelText("Filter by asset")).toHaveValue(ASSET_ID);
  });

  it("drops a filter value the API would refuse", async () => {
    setLocation("/website-scans?status=paused&asset_id=not-a-uuid&offset=-5");
    mockApi((request) => {
      if (request.path === "/api/v1/scans") return jsonResponse(page([]));
      if (request.path === "/api/v1/assets") return jsonResponse(page([]));
      return undefined;
    });

    render(<ScansView />);

    await waitFor(() => expect(requestsTo("/api/v1/scans")).toHaveLength(1));
    expect(requestsTo("/api/v1/scans")[0].query).toEqual({ limit: "20", offset: "0" });
  });

  it("puts a changed filter in the URL and reads the list again", async () => {
    const user = userEvent.setup();
    mockApi((request) => {
      if (request.path === "/api/v1/scans") {
        return jsonResponse(page(request.query.status === "failed" ? [] : [makeScan()]));
      }
      if (request.path === "/api/v1/assets") return jsonResponse(page([makeAsset()]));
      return undefined;
    });

    render(<ScansView />);
    await screen.findByRole("link", { name: "app.example.com" });

    await user.selectOptions(screen.getByLabelText("Filter by status"), "failed");

    await waitFor(() => expect(requestsTo("/api/v1/scans")).toHaveLength(2));
    expect(requestsTo("/api/v1/scans")[1].query).toEqual({ status: "failed", limit: "20", offset: "0" });
    expect(window.location.search).toBe("?status=failed");
    expect(await screen.findByText("No assessments match these filters")).toBeInTheDocument();
  });

  it("shows the empty state of an organization without assessments", async () => {
    mockApi((request) => {
      if (request.path === "/api/v1/scans") return jsonResponse(page([]));
      if (request.path === "/api/v1/assets") return jsonResponse(page([]));
      return undefined;
    });

    render(<ScansView />);

    expect(await screen.findByText("No assessments yet")).toBeInTheDocument();
    // One in the page header, one in the empty state.
    expect(screen.getAllByRole("button", { name: "Start assessment" })).toHaveLength(2);
  });

  it("shows the API's message when the list cannot be read, and retries", async () => {
    const user = userEvent.setup();
    let attempts = 0;
    mockApi((request) => {
      if (request.path === "/api/v1/scans") {
        attempts += 1;
        return attempts === 1
          ? errorResponse(500, "internal_error", "The assessments could not be read.")
          : jsonResponse(page([makeScan()]));
      }
      if (request.path === "/api/v1/assets") return jsonResponse(page([]));
      return undefined;
    });

    render(<ScansView />);

    expect(await screen.findByText("The assessments could not be read.")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Try again" }));
    expect(await screen.findByRole("link", { name: "app.example.com" })).toBeInTheDocument();
  });

  it("hides the start action from a role without scan.create", async () => {
    signInAs("viewer");
    mockApi((request) => {
      if (request.path === "/api/v1/scans") return jsonResponse(page([]));
      if (request.path === "/api/v1/assets") return jsonResponse(page([]));
      return undefined;
    });

    render(<ScansView />);

    expect(await screen.findByText("No assessments yet")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Start assessment" })).not.toBeInTheDocument();
  });

  it("asks a visitor without a session to sign in and calls no API", async () => {
    signOut();
    mockApi(() => undefined);

    render(<ScansView />);

    expect(await screen.findByText("Sign in to continue")).toBeInTheDocument();
    expect(requests).toHaveLength(0);
  });

  it("opens the assessment it started", async () => {
    const user = userEvent.setup();
    mockApi((request) => {
      if (request.path === "/api/v1/scans" && request.method === "GET") return jsonResponse(page([]));
      if (request.path === "/api/v1/scans" && request.method === "POST") return jsonResponse(makeScan({ status: "queued" }), 202);
      if (request.path === "/api/v1/assets") return jsonResponse(page([makeAsset()]));
      return undefined;
    });

    render(<ScansView />);
    await user.click(await screen.findByRole("button", { name: "Start assessment" }));
    const dialog = await screen.findByRole("dialog");
    await user.selectOptions(within(dialog).getByLabelText("Primary asset"), ASSET_ID);
    await user.click(within(dialog).getByRole("button", { name: "Start assessment" }));

    await waitFor(() => expect(router.push).toHaveBeenCalledWith(`/website-scans/${SCAN_ID}`));
    expect(requestsTo("/api/v1/scans", "POST")[0].body).toEqual({ asset_id: ASSET_ID, additional_asset_ids: [] });
  });
});

