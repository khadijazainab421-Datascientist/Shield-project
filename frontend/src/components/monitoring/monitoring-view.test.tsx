import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it } from "vitest";
import { MonitoringView } from "@/components/monitoring/monitoring-view";
import type { MonitorOut } from "@/lib/api/types";
import { errorResponse, jsonResponse, mockApi, requestsTo, type ApiHandler } from "@/test/api-mock";
import { ASSET_ID, makeAsset, OTHER_SCAN_ID, page, SCAN_ID } from "@/test/fixtures";
import { setLocation } from "@/test/navigation-state";
import { signInAs } from "@/test/session-state";

const MONITOR_PATH = `/api/v1/assets/${ASSET_ID}/monitor`;

const assessment = {
  scan_id: SCAN_ID,
  finished_at: "2026-12-29T10:00:00Z",
  posture_score: 80,
  findings: 4,
  new: 1,
  returned: 0,
  no_longer_detected: 2,
};

function makeMonitor(overrides: Partial<MonitorOut> = {}): MonitorOut {
  return {
    id: "99999999-9999-4999-8999-999999999999",
    asset_id: ASSET_ID,
    asset_name: "App",
    hostname: "app.example.com",
    asset_verified: true,
    frequency: "weekly",
    next_run_at: "2027-01-05T10:00:00Z",
    last_run_at: null,
    last_outcome: null,
    latest: assessment,
    previous: { ...assessment, scan_id: OTHER_SCAN_ID, posture_score: 86 },
    created_at: "2026-12-29T10:00:00Z",
    updated_at: "2026-12-29T10:00:00Z",
    ...overrides,
  };
}

function api(monitors: MonitorOut[], change?: ApiHandler): void {
  mockApi((request) => {
    if (request.path === "/api/v1/monitors") return jsonResponse(page(monitors));
    if (request.path === "/api/v1/assets") return jsonResponse(page([makeAsset()]));
    return change?.(request);
  });
}

beforeEach(() => {
  setLocation("/monitoring");
  signInAs("analyst");
});

describe("the monitoring page", () => {
  it("shows each schedule with what changed since the assessment before", async () => {
    api([makeMonitor()]);
    render(<MonitoringView />);

    expect(await screen.findByRole("link", { name: "app.example.com" })).toHaveAttribute("href", `/assets/${ASSET_ID}`);
    const table = screen.getByRole("table", { name: "Schedules" });
    expect(within(table).getByText("Every week")).toBeInTheDocument();
    expect(within(table).getByText("−6")).toBeInTheDocument();
    expect(within(table).getByText("1 new, 2 no longer detected")).toBeInTheDocument();
  });

  it("says when changes were not recorded, when nothing ran, and why a run was skipped", async () => {
    api([
      makeMonitor({ latest: { ...assessment, returned: null, no_longer_detected: null }, previous: null }),
      makeMonitor({
        id: "88888888-8888-4888-8888-888888888888",
        latest: null,
        previous: null,
        asset_verified: false,
        last_outcome: "asset_not_verified",
      }),
    ]);
    render(<MonitoringView />);

    expect(await screen.findByText("Not assessed yet")).toBeInTheDocument();
    expect(screen.getByText("Last run skipped: the asset was not verified")).toBeInTheDocument();
    expect(screen.getByText("Not verified")).toBeInTheDocument();
    expect(screen.queryByText("No changes")).not.toBeInTheDocument();
  });

  it("schedules a verified asset", async () => {
    const user = userEvent.setup();
    api([], (request) =>
      request.path === MONITOR_PATH && request.method === "PUT" ? jsonResponse(makeMonitor()) : undefined,
    );
    render(<MonitoringView />);

    expect(await screen.findByText("Nothing is scheduled")).toBeInTheDocument();
    await user.click(screen.getAllByRole("button", { name: "Schedule assessments" })[0]);
    const dialog = screen.getByRole("dialog", { name: "Schedule assessments" });
    await user.selectOptions(await within(dialog).findByLabelText("Asset"), ASSET_ID);
    await user.selectOptions(within(dialog).getByLabelText("How often"), "daily");
    await user.click(within(dialog).getByRole("button", { name: "Save schedule" }));

    await waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument());
    expect(requestsTo(MONITOR_PATH, "PUT")[0].body).toEqual({ frequency: "daily" });
    expect(requestsTo("/api/v1/monitors")).toHaveLength(2);
  });

  it("keeps the dialog open with the API's message when a change is refused", async () => {
    const user = userEvent.setup();
    api([makeMonitor()], () => errorResponse(409, "asset_not_verified", "The asset must be verified."));
    render(<MonitoringView />);

    await user.click(await screen.findByRole("button", { name: "Change the schedule of app.example.com" }));
    const dialog = screen.getByRole("dialog", { name: "Change the schedule" });
    expect(within(dialog).getByLabelText("How often")).toHaveValue("weekly");
    await user.click(within(dialog).getByRole("button", { name: "Save schedule" }));
    expect(await within(dialog).findByRole("alert")).toHaveTextContent("The asset must be verified.");
  });

  it("removes a schedule after a confirmation", async () => {
    const user = userEvent.setup();
    api([makeMonitor()], (request) =>
      request.method === "DELETE" ? new Response(null, { status: 204 }) : undefined,
    );
    render(<MonitoringView />);

    await user.click(await screen.findByRole("button", { name: "Remove the schedule of app.example.com" }));
    expect(requestsTo(MONITOR_PATH, "DELETE")).toHaveLength(0);
    await user.click(screen.getByRole("button", { name: "Remove schedule" }));
    await waitFor(() => expect(requestsTo(MONITOR_PATH, "DELETE")).toHaveLength(1));
  });

  it("offers a viewer no change", async () => {
    signInAs("viewer");
    api([makeMonitor()]);
    render(<MonitoringView />);

    await screen.findByRole("link", { name: "app.example.com" });
    expect(screen.queryByRole("button", { name: /schedule/i })).not.toBeInTheDocument();
  });
});
