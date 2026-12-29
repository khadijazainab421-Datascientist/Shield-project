import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it } from "vitest";
import { ScanDetailView } from "@/components/scans/scan-detail-view";
import { errorResponse, jsonResponse, mockApi, requestsTo } from "@/test/api-mock";
import { ASSET_ID, makeAsset, makeFindingSummary, makeScanDetail, page, SCAN_ID } from "@/test/fixtures";
import { router, setLocation } from "@/test/navigation-state";
import { hasText } from "@/test/text";
import { signInAs, signOut, toastCalls } from "@/test/session-state";

const SCAN_PATH = `/api/v1/scans/${SCAN_ID}`;
const CANCEL_PATH = `${SCAN_PATH}/cancel`;
const FINDINGS_PATH = `/api/v1/scans/${SCAN_ID}/findings`;

function mockDetail(scan: () => ReturnType<typeof makeScanDetail>, findings = page([makeFindingSummary()])) {
  mockApi((request) => {
    if (request.path === SCAN_PATH && request.method === "GET") return jsonResponse(scan());
    if (request.path === FINDINGS_PATH) return jsonResponse(findings);
    if (request.path === `/api/v1/assets/${ASSET_ID}`) return jsonResponse(makeAsset());
    return undefined;
  });
}

beforeEach(() => {
  setLocation(`/website-scans/${SCAN_ID}`);
  signInAs("analyst");
  toastCalls.length = 0;
  document.cookie = "cybershield_csrf=csrf-token; path=/";
});

describe("the assessment page", () => {
  it("shows the scope, the check groups, the stored result, and the findings", async () => {
    mockDetail(() => makeScanDetail());

    render(<ScanDetailView scanId={SCAN_ID} />);

    expect(await screen.findByRole("heading", { name: "app.example.com", level: 1 })).toBeInTheDocument();
    expect(screen.getByText(`Assessment ${SCAN_ID.slice(0, 8)} · requested Feb 2, 2026, 9:59 AM`)).toBeInTheDocument();

    // Scope, with a link to the asset.
    expect(screen.getAllByRole("link", { name: "app.example.com" })[0]).toHaveAttribute("href", `/assets/${ASSET_ID}`);
    expect(screen.getByText("Primary")).toBeInTheDocument();

    // The check groups and their progress, as the API counts them.
    expect(screen.getByRole("progressbar", { name: "Check groups finished" })).toHaveAttribute("aria-valuenow", "2");
    expect(screen.getAllByText(hasText("2 of 2 finished")).length).toBeGreaterThan(0);
    const jobs = screen.getByRole("table", { name: "Check groups of the assessment" });
    expect(within(jobs).getByText("HTTPS")).toBeInTheDocument();
    expect(within(jobs).getByText("DNS")).toBeInTheDocument();
    expect(within(jobs).getByText("Not assessed")).toBeInTheDocument();
    expect(within(jobs).getByText("caa_lookup_timeout")).toBeInTheDocument();

    // The stored summary.
    expect(screen.getByText("86")).toBeInTheDocument();
    expect(screen.getByText("1 min 12 s")).toBeInTheDocument();
    expect(screen.getAllByText(hasText("2 recorded · 2 new · 0 updated · 0 reopened")).length).toBeGreaterThan(0);
    expect(screen.getByText("4 HTTP · 2 TLS handshakes · 9 DNS queries")).toBeInTheDocument();
    expect(screen.getByText("3 detected")).toBeInTheDocument();
    expect(screen.getByText("2026.1")).toBeInTheDocument();

    // The hosts and the findings.
    const hosts = screen.getByRole("table", { name: "Hosts of the assessment" });
    expect(within(hosts).getByText("https://app.example.com/")).toBeInTheDocument();
    const finding = await screen.findByRole("link", { name: "The certificate chain is incomplete" });
    expect(requestsTo(FINDINGS_PATH).map((request) => request.query)).toEqual([{ limit: "20", offset: "0" }]);
    expect(screen.getByRole("table", { name: "Findings of the assessment" })).toContainElement(finding);
    expect(finding).toHaveAttribute("href", `/vulnerabilities/${makeFindingSummary().id}`);
  });

  it("prints the observations as text, never as markup", async () => {
    const scan = makeScanDetail();
    scan.observations = [
      { host: "app.example.com", kind: "observation", detail: { kind: "robots_txt", body: '<img src=x onerror="alert(1)">' } },
    ];
    mockDetail(() => scan);

    const { container } = render(<ScanDetailView scanId={SCAN_ID} />);

    await userEvent.setup().click(await screen.findByText("Show 1 record"));
    expect(screen.getByText("robots_txt")).toBeInTheDocument();
    expect(screen.getByText('body: "<img src=x onerror=\\"alert(1)\\">"')).toBeInTheDocument();
    expect(container.querySelector("img")).toBeNull();
  });

  it("explains a failed assessment with the reason the worker recorded", async () => {
    mockDetail(() => makeScanDetail({ status: "failed", error: "worker_lost", summary: null }));

    render(<ScanDetailView scanId={SCAN_ID} />);

    expect(await screen.findByText("The worker running this assessment stopped answering. Start a new assessment.")).toBeInTheDocument();
    expect(screen.queryByText("Result")).not.toBeInTheDocument();
  });

  it("says that an assessment of another organization was not found", async () => {
    mockApi((request) => (request.path === SCAN_PATH ? errorResponse(404, "not_found", "Not found.") : undefined));

    render(<ScanDetailView scanId={SCAN_ID} />);

    expect(await screen.findByText("Assessment not found")).toBeInTheDocument();
    expect(screen.getByText("This assessment does not exist, or it belongs to another organization.")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Try again" })).not.toBeInTheDocument();
  });

  it("asks a visitor without a session to sign in", async () => {
    signOut();
    mockApi(() => undefined);

    render(<ScanDetailView scanId={SCAN_ID} />);

    expect(await screen.findByText("Sign in to continue")).toBeInTheDocument();
  });
});

describe("cancelling an assessment", () => {
  const running = () =>
    makeScanDetail({
      status: "running",
      summary: null,
      started_at: "2026-02-02T10:00:00Z",
      finished_at: null,
      progress: { total: 2, queued: 0, running: 1, completed: 1, failed: 0, skipped: 0, not_assessed: 0 },
    });

  it("is not offered to a role without scan.cancel", async () => {
    signInAs("viewer");
    mockDetail(running);

    render(<ScanDetailView scanId={SCAN_ID} />);

    expect(await screen.findByRole("heading", { name: "app.example.com", level: 1 })).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Cancel assessment" })).not.toBeInTheDocument();
  });

  it("is not offered once the assessment has finished", async () => {
    mockDetail(() => makeScanDetail());

    render(<ScanDetailView scanId={SCAN_ID} />);

    expect(await screen.findByRole("heading", { name: "app.example.com", level: 1 })).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Cancel assessment" })).not.toBeInTheDocument();
  });

  it("asks for confirmation, then asks the API to stop it and reads it again", async () => {
    const user = userEvent.setup();
    let reads = 0;
    mockApi((request) => {
      if (request.path === SCAN_PATH && request.method === "GET") {
        reads += 1;
        return jsonResponse(reads === 1 ? running() : { ...running(), cancel_requested_at: "2026-02-02T10:00:30Z" });
      }
      if (request.path === CANCEL_PATH && request.method === "POST") {
        return jsonResponse({ ...running(), cancel_requested_at: "2026-02-02T10:00:30Z" });
      }
      if (request.path === FINDINGS_PATH) return jsonResponse(page([]));
      if (request.path === `/api/v1/assets/${ASSET_ID}`) return jsonResponse(makeAsset());
      return undefined;
    });

    render(<ScanDetailView scanId={SCAN_ID} />);
    await user.click(await screen.findByRole("button", { name: "Cancel assessment" }));

    const dialog = screen.getByRole("dialog");
    expect(within(dialog).getByText(/Nothing it has seen is stored/)).toBeInTheDocument();
    expect(requestsTo(CANCEL_PATH, "POST")).toHaveLength(0);

    await user.click(within(dialog).getByRole("button", { name: "Cancel assessment" }));

    await waitFor(() => expect(requestsTo(CANCEL_PATH, "POST")).toHaveLength(1));
    expect(requestsTo(CANCEL_PATH, "POST")[0].headers["X-CSRF-Token"]).toBe("csrf-token");
    await waitFor(() => expect(requestsTo(SCAN_PATH, "GET")).toHaveLength(2));
    expect(await screen.findByText("Cancellation requested")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Cancel assessment" })).not.toBeInTheDocument();
    expect(toastCalls[0]).toMatchObject({ tone: "info", title: "Cancellation requested" });
  });

  it("shows the API's message when the assessment can no longer be cancelled", async () => {
    const user = userEvent.setup();
    mockApi((request) => {
      if (request.path === SCAN_PATH && request.method === "GET") return jsonResponse(running());
      if (request.path === CANCEL_PATH && request.method === "POST") {
        return errorResponse(409, "scan_not_cancellable", "The assessment has already finished.");
      }
      if (request.path === FINDINGS_PATH) return jsonResponse(page([]));
      if (request.path === `/api/v1/assets/${ASSET_ID}`) return jsonResponse(makeAsset());
      return undefined;
    });

    render(<ScanDetailView scanId={SCAN_ID} />);
    await user.click(await screen.findByRole("button", { name: "Cancel assessment" }));
    await user.click(within(screen.getByRole("dialog")).getByRole("button", { name: "Cancel assessment" }));

    expect(await within(await screen.findByRole("dialog")).findByRole("alert")).toHaveTextContent("The assessment has already finished.");
  });
});

describe("requesting a report from an assessment", () => {
  it("is not offered to a role without report.create", async () => {
    signInAs("viewer");
    mockDetail(() => makeScanDetail());

    render(<ScanDetailView scanId={SCAN_ID} />);

    expect(await screen.findByRole("heading", { name: "app.example.com", level: 1 })).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Request report" })).not.toBeInTheDocument();
  });

  it("requests the report for this assessment and opens the reports page", async () => {
    const user = userEvent.setup();
    mockApi((request) => {
      if (request.path === SCAN_PATH && request.method === "GET") return jsonResponse(makeScanDetail());
      if (request.path === FINDINGS_PATH) return jsonResponse(page([]));
      if (request.path === `/api/v1/assets/${ASSET_ID}`) return jsonResponse(makeAsset());
      if (request.path === "/api/v1/reports" && request.method === "POST") return jsonResponse({ id: "report-1" }, 202);
      return undefined;
    });

    render(<ScanDetailView scanId={SCAN_ID} />);
    await user.click(await screen.findByRole("button", { name: "Request report" }));

    const dialog = screen.getByRole("dialog");
    expect(within(dialog).getByLabelText("Assessment")).toHaveValue(SCAN_ID);
    await user.click(within(dialog).getByRole("button", { name: "Request report" }));

    await waitFor(() => expect(router.push).toHaveBeenCalledWith("/reports"));
    expect(requestsTo("/api/v1/reports", "POST")[0].body).toEqual({ scan_id: SCAN_ID });
  });

  it("reads the asset only when the dialog is opened, and names it there", async () => {
    const user = userEvent.setup();
    mockDetail(() => makeScanDetail());

    render(<ScanDetailView scanId={SCAN_ID} />);
    await screen.findByRole("heading", { name: "app.example.com", level: 1 });

    // The page names the scope from the assessment itself. An assessment whose
    // asset was deleted must not make it request a record that cannot exist.
    expect(requestsTo(`/api/v1/assets/${ASSET_ID}`)).toHaveLength(0);

    await user.click(screen.getByRole("button", { name: "Request report" }));

    const dialog = screen.getByRole("dialog");
    await waitFor(() => expect(requestsTo(`/api/v1/assets/${ASSET_ID}`)).toHaveLength(1));
    expect(await within(dialog).findByRole("option", { name: /app\.example\.com/ })).toBeInTheDocument();
  });
});

describe("the findings of an assessment", () => {
  it("says that nothing is stored until the assessment finishes", async () => {
    mockDetail(() => makeScanDetail({ status: "queued", summary: null }), page([]));

    render(<ScanDetailView scanId={SCAN_ID} />);

    expect(await screen.findByText("Nothing is stored until the assessment finishes.")).toBeInTheDocument();
  });

  it("reads the findings again when the assessment finishes", async () => {
    const user = userEvent.setup();
    let finished = false;
    mockApi((request) => {
      if (request.path === SCAN_PATH) {
        return jsonResponse(finished ? makeScanDetail() : makeScanDetail({ status: "running", summary: null }));
      }
      if (request.path === FINDINGS_PATH) return jsonResponse(page(finished ? [makeFindingSummary()] : []));
      return undefined;
    });

    render(<ScanDetailView scanId={SCAN_ID} />);
    expect(await screen.findByText("Nothing is stored until the assessment finishes.")).toBeInTheDocument();

    finished = true;
    await user.click(screen.getByRole("button", { name: "Refresh" }));

    expect(await screen.findByRole("table", { name: "Findings of the assessment" })).toBeInTheDocument();
    expect(await screen.findByRole("link", { name: makeFindingSummary().title })).toBeInTheDocument();
    expect(screen.queryByText("No findings")).not.toBeInTheDocument();
  });

  it("pages through the findings", async () => {
    const user = userEvent.setup();
    mockApi((request) => {
      if (request.path === SCAN_PATH) return jsonResponse(makeScanDetail());
      if (request.path === `/api/v1/assets/${ASSET_ID}`) return jsonResponse(makeAsset());
      if (request.path === FINDINGS_PATH) {
        return jsonResponse(page([makeFindingSummary()], { total: 25, offset: Number(request.query.offset ?? 0) }));
      }
      return undefined;
    });

    render(<ScanDetailView scanId={SCAN_ID} />);

    expect(await screen.findByText("Showing 1–1 of 25 · Page 1 of 2")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Next page" }));

    await waitFor(() => expect(requestsTo(FINDINGS_PATH)).toHaveLength(2));
    expect(requestsTo(FINDINGS_PATH)[1].query).toEqual({ limit: "20", offset: "20" });
    expect(await screen.findByText("Showing 21–21 of 25 · Page 2 of 2")).toBeInTheDocument();
  });
});
