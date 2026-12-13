import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it } from "vitest";
import { FindingsView } from "@/components/findings/findings-view";
import { errorResponse, jsonResponse, mockApi, requests, requestsTo } from "@/test/api-mock";
import {
  ASSET_ID,
  FINDING_ID,
  makeAsset,
  makeCounts,
  makeFindingSummary,
  OTHER_ASSET_ID,
  OTHER_FINDING_ID,
  page,
} from "@/test/fixtures";
import { setLocation } from "@/test/navigation-state";
import { signInAs, signOut } from "@/test/session-state";

const FINDINGS_PATH = "/api/v1/findings";
const SUMMARY_PATH = "/api/v1/findings/summary";
const ASSETS_PATH = "/api/v1/assets";

const secondFinding = () =>
  makeFindingSummary({
    id: OTHER_FINDING_ID,
    title: "A cookie is set without the Secure flag",
    rule_id: "COOKIE-002",
    severity: "medium",
    triage_status: "in_progress",
    evidence_status: "version_indicator",
    detected_in_latest: false,
    asset_hostname: "www.example.com",
  });

function mockCatalog(findings: (query: Record<string, string>) => ReturnType<typeof page>, counts = makeCounts()) {
  mockApi((request) => {
    if (request.path === FINDINGS_PATH) return jsonResponse(findings(request.query));
    if (request.path === SUMMARY_PATH) return jsonResponse(counts);
    if (request.path === ASSETS_PATH) return jsonResponse(page([makeAsset()]));
    return undefined;
  });
}

beforeEach(() => {
  setLocation("/vulnerabilities");
  signInAs("analyst");
});

describe("the vulnerabilities page", () => {
  it("lists the findings the API returns and links each one", async () => {
    mockCatalog(() => page([makeFindingSummary(), secondFinding()]));

    render(<FindingsView />);

    const table = await screen.findByRole("table", { name: "Findings" });
    expect(within(table).getAllByRole("row")).toHaveLength(3);
    expect(within(table).getByRole("link", { name: "The certificate chain is incomplete" })).toHaveAttribute(
      "href",
      `/vulnerabilities/${FINDING_ID}`,
    );
    expect(within(table).getByRole("link", { name: "A cookie is set without the Secure flag" })).toHaveAttribute(
      "href",
      `/vulnerabilities/${OTHER_FINDING_ID}`,
    );
    expect(within(table).getByRole("link", { name: "app.example.com" })).toHaveAttribute("href", `/assets/${ASSET_ID}`);
    expect(within(table).getByText("TLS-001")).toBeInTheDocument();
    expect(within(table).getByText("High")).toBeInTheDocument();
    expect(within(table).getByText("Evidence confirmed")).toBeInTheDocument();
    expect(within(table).getByText("Open")).toBeInTheDocument();
    expect(within(table).getByText("In progress")).toBeInTheDocument();
    expect(screen.getByText("Showing 1–2 of 2 · Page 1 of 1")).toBeInTheDocument();
    expect(screen.getByText(/CVE intelligence for known/)).toBeInTheDocument();
  });

  it("shows the counts of the API without changing them", async () => {
    mockCatalog(() => page([makeFindingSummary()]), makeCounts({ posture_score: 61, provisional: true, from_deleted_assets: 3 }));

    render(<FindingsView />);

    expect(await screen.findByText("61")).toBeInTheDocument();
    expect(screen.getByText("Provisional")).toBeInTheDocument();
    expect(screen.getByText(makeCounts().formula)).toBeInTheDocument();
    expect(screen.getByText("Detected in the latest assessment of each asset and still open or in progress.")).toBeInTheDocument();
    expect(screen.getByText("3 findings belong to deleted assets and keep the hostname they had.")).toBeInTheDocument();
  });

  it("keeps the hostname of a deleted asset, without a link to it", async () => {
    mockCatalog(() => page([makeFindingSummary({ asset_deleted: true })]));

    render(<FindingsView />);

    const table = await screen.findByRole("table", { name: "Findings" });
    expect(within(table).getByText("app.example.com (deleted)")).toBeInTheDocument();
    expect(within(table).queryByRole("link", { name: "app.example.com" })).not.toBeInTheDocument();
  });

  it("asks the API for the page named by the URL and for the filters in it", async () => {
    setLocation(
      `/vulnerabilities?severity=high&triage_status=in_progress&asset_id=${ASSET_ID}&detected_in_latest=false&rule_id=TLS-001&offset=40`,
    );
    mockCatalog(() => page([], { total: 0, offset: 40 }));

    render(<FindingsView />);

    await waitFor(() => expect(requestsTo(FINDINGS_PATH)).toHaveLength(1));
    expect(requestsTo(FINDINGS_PATH)[0].query).toEqual({
      severity: "high",
      triage_status: "in_progress",
      asset_id: ASSET_ID,
      detected_in_latest: "false",
      rule_id: "TLS-001",
      limit: "20",
      offset: "40",
    });
    // The counts are the API's, for the asset the list is filtered by.
    expect(requestsTo(SUMMARY_PATH)[0].query).toEqual({ asset_id: ASSET_ID });
    expect(screen.getByLabelText("Filter by severity")).toHaveValue("high");
    expect(screen.getByLabelText("Filter by triage status")).toHaveValue("in_progress");
    expect(screen.getByLabelText("Filter by asset")).toHaveValue(ASSET_ID);
    expect(screen.getByLabelText("Filter by the assessment a finding was detected in")).toHaveValue("false");
    expect(screen.getByLabelText("Filter by rule id")).toHaveValue("TLS-001");
  });

  it("drops a filter value the API would refuse", async () => {
    setLocation("/vulnerabilities?severity=urgent&triage_status=closed&detected_in_latest=yes&offset=-5");
    mockCatalog(() => page([]));

    render(<FindingsView />);

    await waitFor(() => expect(requestsTo(FINDINGS_PATH)).toHaveLength(1));
    expect(requestsTo(FINDINGS_PATH)[0].query).toEqual({ limit: "20", offset: "0" });
    expect(requestsTo(SUMMARY_PATH)[0].query).toEqual({});
    expect(screen.getByLabelText("Filter by severity")).toHaveValue("");
  });

  it("puts a changed filter in the URL, reads the list again, and goes back to the first page", async () => {
    const user = userEvent.setup();
    setLocation("/vulnerabilities?offset=40");
    mockCatalog((query) => page(query.severity === "high" ? [makeFindingSummary()] : [], { total: 1, offset: 40 }));

    render(<FindingsView />);
    await waitFor(() => expect(requestsTo(FINDINGS_PATH)).toHaveLength(1));

    await user.selectOptions(screen.getByLabelText("Filter by severity"), "high");

    await waitFor(() => expect(requestsTo(FINDINGS_PATH)).toHaveLength(2));
    expect(window.location.search).toBe("?severity=high");
    expect(requestsTo(FINDINGS_PATH)[1].query).toEqual({ severity: "high", limit: "20", offset: "0" });
    expect(await screen.findByRole("link", { name: "The certificate chain is incomplete" })).toBeInTheDocument();
  });

  it("applies the rule filter after a pause, and at once when the field is left", async () => {
    const user = userEvent.setup();
    mockCatalog(() => page([]));

    render(<FindingsView />);
    await screen.findByText("No findings yet");
    const rule = screen.getByLabelText("Filter by rule id");
    const ruleIds = () =>
      requestsTo(FINDINGS_PATH)
        .map((request) => request.query.rule_id)
        .filter((id): id is string => id !== undefined);

    await user.type(rule, "TLS-001");
    await waitFor(() => expect(ruleIds()).toContain("TLS-001"));
    // The request follows the pause in typing, not every keystroke.
    expect(ruleIds()).toEqual(["TLS-001"]);
    expect(window.location.search).toBe("?rule_id=TLS-001");

    await user.clear(rule);
    await user.type(rule, "TLS-002");
    await user.tab();

    await waitFor(() => expect(ruleIds()).toContain("TLS-002"));
    expect(window.location.search).toBe("?rule_id=TLS-002");
    expect(rule).toHaveValue("TLS-002");
    // Leaving the field did not wait for the pause, and the pause adds nothing.
    await new Promise((resolve) => window.setTimeout(resolve, 400));
    expect(ruleIds()).toEqual(["TLS-001", "TLS-002"]);
  });

  it("pages through the list with the offset in the URL", async () => {
    const user = userEvent.setup();
    mockCatalog((query) =>
      page([makeFindingSummary()], { total: 45, limit: 20, offset: Number(query.offset ?? 0) }),
    );

    render(<FindingsView />);
    expect(await screen.findByText("Showing 1–1 of 45 · Page 1 of 3")).toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: "Next page" }));

    await waitFor(() => expect(requestsTo(FINDINGS_PATH)).toHaveLength(2));
    expect(window.location.search).toBe("?offset=20");
    expect(requestsTo(FINDINGS_PATH)[1].query).toMatchObject({ limit: "20", offset: "20" });
    expect(await screen.findByText("Showing 21–21 of 45 · Page 2 of 3")).toBeInTheDocument();
  });

  it("offers the asset a link is filtered by, even when it is not on the first page", async () => {
    setLocation(`/vulnerabilities?asset_id=${OTHER_ASSET_ID}`);
    mockApi((request) => {
      if (request.path === FINDINGS_PATH) return jsonResponse(page([]));
      if (request.path === SUMMARY_PATH) return jsonResponse(makeCounts());
      if (request.path === ASSETS_PATH) return jsonResponse(page([makeAsset()]));
      if (request.path === `${ASSETS_PATH}/${OTHER_ASSET_ID}`) {
        return jsonResponse(makeAsset({ id: OTHER_ASSET_ID, hostname: "www.example.com" }));
      }
      return undefined;
    });

    render(<FindingsView />);

    await waitFor(() => expect(screen.getByLabelText("Filter by asset")).toHaveValue(OTHER_ASSET_ID));
    const options = within(screen.getByLabelText("Filter by asset")).getAllByRole("option");
    expect(options.map((option) => option.textContent)).toEqual(["All assets", "www.example.com", "app.example.com"]);
    expect(await screen.findByText("Detected in the latest assessment of www.example.com and still open or in progress.")).toBeInTheDocument();
  });
});

describe("the vulnerabilities page without findings", () => {
  it("says how findings appear when nothing has been found", async () => {
    mockCatalog(() => page([]));

    render(<FindingsView />);

    expect(await screen.findByText("No findings yet")).toBeInTheDocument();
    expect(screen.getByText("Findings appear here after an assessment of a verified asset completes.")).toBeInTheDocument();
  });

  it("offers to clear the filters when they match nothing", async () => {
    const user = userEvent.setup();
    setLocation("/vulnerabilities?severity=low");
    mockCatalog((query) => page([], { total: 0, offset: Number(query.offset ?? 0) }));

    render(<FindingsView />);
    expect(await screen.findByText("No findings match these filters")).toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: "Clear filters" }));

    await waitFor(() => expect(requestsTo(FINDINGS_PATH)).toHaveLength(2));
    expect(window.location.search).toBe("");
    expect(requestsTo(FINDINGS_PATH)[1].query).toEqual({ limit: "20", offset: "0" });
    expect(await screen.findByText("No findings yet")).toBeInTheDocument();
  });
});

describe("the vulnerabilities page when a request fails", () => {
  it("shows the message of the API and reads the list again on request", async () => {
    const user = userEvent.setup();
    let attempts = 0;
    mockApi((request) => {
      if (request.path === FINDINGS_PATH) {
        attempts += 1;
        return attempts === 1
          ? errorResponse(500, "internal_error", "The findings could not be read.")
          : jsonResponse(page([makeFindingSummary()]));
      }
      if (request.path === SUMMARY_PATH) return jsonResponse(makeCounts());
      if (request.path === ASSETS_PATH) return jsonResponse(page([makeAsset()]));
      return undefined;
    });

    render(<FindingsView />);

    expect(await screen.findByText("The findings could not be loaded")).toBeInTheDocument();
    expect(screen.getByText("The findings could not be read.")).toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: "Try again" }));

    expect(await screen.findByRole("link", { name: "The certificate chain is incomplete" })).toBeInTheDocument();
  });

  it("shows that the counts could not be read, and leaves the list usable", async () => {
    const user = userEvent.setup();
    let attempts = 0;
    mockApi((request) => {
      if (request.path === FINDINGS_PATH) return jsonResponse(page([makeFindingSummary()]));
      if (request.path === SUMMARY_PATH) {
        attempts += 1;
        return attempts === 1
          ? errorResponse(503, "unavailable", "The counts are not available.")
          : jsonResponse(makeCounts());
      }
      if (request.path === ASSETS_PATH) return jsonResponse(page([makeAsset()]));
      return undefined;
    });

    render(<FindingsView />);

    expect(await screen.findByRole("alert")).toHaveTextContent("The counts are not available.");
    expect(screen.getByRole("link", { name: "The certificate chain is incomplete" })).toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: "Try again" }));

    expect(await screen.findByText("86")).toBeInTheDocument();
    expect(screen.queryByRole("alert")).not.toBeInTheDocument();
    expect(requestsTo(FINDINGS_PATH)).toHaveLength(1);
  });
});

describe("the vulnerabilities page for a visitor", () => {
  it("asks for a sign-in and calls no API", async () => {
    signOut();
    mockApi(() => undefined);

    render(<FindingsView />);

    expect(await screen.findByText("Sign in to continue")).toBeInTheDocument();
    expect(requests).toHaveLength(0);
  });
});
