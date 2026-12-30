import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it } from "vitest";
import { AnalystView } from "@/components/ai/analyst-view";
import type { AnalysisOut } from "@/lib/api/types";
import { errorResponse, jsonResponse, mockApi, requestsTo, type ApiHandler } from "@/test/api-mock";
import { FINDING_ID, makeAsset, makeScan, OTHER_SCAN_ID, page, SCAN_ID } from "@/test/fixtures";
import { setLocation } from "@/test/navigation-state";
import { signInAs } from "@/test/session-state";

const ID = "99999999-9999-4999-8999-999999999999";
const OLDER_ID = "88888888-8888-4888-8888-888888888888";

function makeAnalysis(overrides: Partial<AnalysisOut> = {}): AnalysisOut {
  return {
    id: ID,
    scan_id: SCAN_ID,
    asset_id: makeAsset().id,
    hostname: "app.example.com",
    status: "ready",
    error: null,
    model: "some-model",
    created_at: "2026-12-30T10:00:00Z",
    completed_at: "2026-12-30T10:01:00Z",
    result: {
      summary: "One header is missing.",
      findings_total: 3,
      findings: [
        {
          finding_id: FINDING_ID,
          title: "No content security policy",
          severity: "medium",
          hostname: "app.example.com",
          explanation: "The site sends no policy.",
          impact: "Injected scripts are not blocked.",
          steps: ["Write a policy.", "Send it."],
        },
      ],
    },
    ...overrides,
  };
}

function api(analyses: AnalysisOut[], { available = true, create }: { available?: boolean; create?: ApiHandler } = {}) {
  mockApi((request) => {
    if (request.path === "/api/v1/ai/status") return jsonResponse({ available });
    if (request.path === "/api/v1/ai/analyses" && request.method === "GET") return jsonResponse(page(analyses));
    if (request.path === "/api/v1/assets") return jsonResponse(page([makeAsset()]));
    if (request.path === "/api/v1/scans")
      return jsonResponse(page([makeScan({ id: SCAN_ID }), makeScan({ id: OTHER_SCAN_ID })]));
    const one = analyses.find((analysis) => request.path === `/api/v1/ai/analyses/${analysis.id}`);
    return one ? jsonResponse(one) : create?.(request);
  });
}

beforeEach(() => {
  setLocation("/ai-analyst");
  signInAs("analyst");
});

describe("the AI analyst page", () => {
  it("shows the newest analysis with links to its findings, and what was left out", async () => {
    api([makeAnalysis()]);
    render(<AnalystView />);

    expect(await screen.findByText("One header is missing.")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "No content security policy" })).toHaveAttribute(
      "href",
      `/vulnerabilities/${FINDING_ID}`,
    );
    expect(screen.getByText("Send it.")).toBeInTheDocument();
    expect(screen.getByText(/2 less severe findings are not included.*can be wrong/)).toBeInTheDocument();
  });

  it("opens another analysis, and explains a failure", async () => {
    const user = userEvent.setup();
    api([makeAnalysis(), makeAnalysis({ id: OLDER_ID, status: "failed", error: "provider_busy", result: null })]);
    render(<AnalystView />);

    await user.click(await screen.findByRole("button", { name: /^Show the analysis of app.example.com/ }));
    expect(await screen.findByText(/busy or its usage limit is reached/)).toBeInTheDocument();
  });

  it("requests the latest assessment of an asset and follows it", async () => {
    const user = userEvent.setup();
    const queued = makeAnalysis({ status: "queued", result: null, model: null, completed_at: null });
    const analyses: AnalysisOut[] = [];
    api(analyses, {
      create: (request) => {
        if (request.method !== "POST") return undefined;
        analyses.push(queued);
        return jsonResponse(queued, 202);
      },
    });
    render(<AnalystView />);

    expect(await screen.findByText("Nothing has been explained yet")).toBeInTheDocument();
    await user.click(screen.getAllByRole("button", { name: "Explain findings" })[0]);
    const dialog = screen.getByRole("dialog", { name: "Explain findings" });
    expect(within(dialog).getByText(/are sent to Anthropic/)).toBeInTheDocument();
    const select = within(dialog).getByLabelText("Assessment");
    await waitFor(() => expect(select).toBeEnabled());
    // Two assessments of one asset: only the newer one is offered.
    expect(within(select).getAllByRole("option")).toHaveLength(2);
    await user.selectOptions(select, SCAN_ID);
    await user.click(within(dialog).getByRole("button", { name: "Explain findings" }));

    expect(await screen.findByText("Waiting for the AI worker")).toBeInTheDocument();
    expect(screen.getByText(/An analysis is in progress/)).toBeInTheDocument();
    expect(requestsTo("/api/v1/ai/analyses", "POST")[0].body).toEqual({ scan_id: SCAN_ID });
  });

  it("keeps the dialog open with the API's message when the request is refused", async () => {
    const user = userEvent.setup();
    api([], { create: () => errorResponse(409, "no_open_findings", "The assessment has no open findings to explain.") });
    render(<AnalystView />);

    await user.click((await screen.findAllByRole("button", { name: "Explain findings" }))[0]);
    const dialog = screen.getByRole("dialog");
    await waitFor(() => expect(within(dialog).getByLabelText("Assessment")).toBeEnabled());
    await user.selectOptions(within(dialog).getByLabelText("Assessment"), SCAN_ID);
    await user.click(within(dialog).getByRole("button", { name: "Explain findings" }));
    expect(await within(dialog).findByRole("alert")).toHaveTextContent("no open findings");
  });

  it("says when no AI service is connected, and offers no request", async () => {
    api([], { available: false });
    render(<AnalystView />);
    expect(await screen.findByText("The AI analyst is not set up")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Explain findings" })).not.toBeInTheDocument();
  });

  it("lets a viewer read but not request", async () => {
    signInAs("viewer");
    api([makeAnalysis()]);
    render(<AnalystView />);
    expect(await screen.findByText("One header is missing.")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Explain findings" })).not.toBeInTheDocument();
  });
});
