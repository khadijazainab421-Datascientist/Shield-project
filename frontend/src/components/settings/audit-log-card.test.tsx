import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it } from "vitest";
import SettingsPage from "@/app/(dashboard)/settings/page";
import { AuditLogCard } from "@/components/settings/audit-log-card";
import { dayStart } from "@/lib/audit";
import { errorResponse, jsonResponse, mockApi, requests, requestsTo } from "@/test/api-mock";
import { makeAuditLog, makeMember, page } from "@/test/fixtures";
import { signInAs } from "@/test/session-state";

const PATH = "/api/v1/audit-logs";
const MEMBERS = "/api/v1/organizations/current/members";

function mockLog(answer: () => Response) {
  mockApi((request) => {
    if (request.path === MEMBERS) return jsonResponse(page([makeMember()]));
    return request.path === PATH ? answer() : undefined;
  });
}

const lastQuery = () => requestsTo(PATH).at(-1)?.query;

beforeEach(() => signInAs("owner"));

describe("the audit log", () => {
  it("shows who did what, and the stored details as text", async () => {
    mockLog(() =>
      jsonResponse(
        page([
          makeAuditLog({ metadata: { note: "<img src=x>" } }),
          makeAuditLog({ id: "a", action: "future.action", actor_user_id: null, actor_role: null, source: "worker" }),
          makeAuditLog({ id: "b", actor_user_id: "99999999-9999-4999-8999-999999999999" }),
        ]),
      ),
    );
    render(<AuditLogCard />);

    const rows = within(await screen.findByRole("table", { name: "Audit log" })).getAllByRole("row").slice(1);
    await waitFor(() => expect(rows[0]).toHaveTextContent("Test Analyst"));
    expect(rows[0]).toHaveTextContent("Asset updated");
    expect(rows[0]).toHaveTextContent('note: "<img src=x>"');
    expect(rows[0].querySelector("img")).toBeNull();
    expect(rows[1]).toHaveTextContent("future.action");
    expect(rows[1]).toHaveTextContent("System");
    expect(rows[2]).toHaveTextContent("User 99999999");
    // Nothing on the card writes.
    expect(requests.every((request) => request.method === "GET")).toBe(true);
  });

  it("sends the filters to the API, and starts again from the first page", async () => {
    const user = userEvent.setup();
    mockLog(() => jsonResponse(page([makeAuditLog()], { total: 60, limit: 25 })));
    render(<AuditLogCard />);
    await screen.findByRole("table");
    await user.click(screen.getByRole("button", { name: "Next page" }));
    await waitFor(() => expect(lastQuery()).toEqual({ limit: "25", offset: "25" }));

    await user.selectOptions(screen.getByLabelText("Action"), "auth.login");
    await user.selectOptions(screen.getByLabelText("Member"), "Test Analyst");
    fireEvent.change(screen.getByLabelText("From"), { target: { value: "2026-02-01" } });
    fireEvent.change(screen.getByLabelText("To"), { target: { value: "2026-02-28" } });

    await waitFor(() =>
      expect(lastQuery()).toEqual({
        action: "auth.login",
        actor_user_id: makeMember().user_id,
        // The last day is included: the range ends where the next day starts.
        created_from: new Date(2026, 1, 1).toISOString(),
        created_to: new Date(2026, 2, 1).toISOString(),
        limit: "25",
        offset: "0",
      }),
    );
    await user.click(screen.getByRole("button", { name: "Clear filters" }));
    await waitFor(() => expect(lastQuery()).toEqual({ limit: "25", offset: "0" }));
  });

  it("tells an empty result from a failure", async () => {
    const user = userEvent.setup();
    let fail = true;
    mockLog(() => (fail ? errorResponse(503, "service_unavailable", "Down.") : jsonResponse(page([]))));
    render(<AuditLogCard />);
    expect(await screen.findByRole("alert")).toHaveTextContent("Down.");
    fail = false;
    await user.click(screen.getByRole("button", { name: "Try again" }));
    expect(await screen.findByText("No entries")).toBeInTheDocument();
  });

  it("reads a date as a local day", () => {
    expect(dayStart("2026-01-31", 1)).toBe(new Date(2026, 1, 1).toISOString());
    expect(dayStart("")).toBeUndefined();
  });
});

describe("the settings page", () => {
  it("offers the audit log to a role that may read it, and to no other", async () => {
    const user = userEvent.setup();
    mockLog(() => jsonResponse(page([makeAuditLog()])));
    signInAs("admin");
    const { unmount } = render(<SettingsPage />);
    await user.click(screen.getByRole("button", { name: "Audit log" }));
    expect(await screen.findByRole("table", { name: "Audit log" })).toBeInTheDocument();
    unmount();

    for (const role of ["viewer", "analyst"] as const) {
      signInAs(role);
      const view = render(<SettingsPage />);
      expect(screen.queryByRole("button", { name: "Audit log" })).not.toBeInTheDocument();
      view.unmount();
    }
  });
});
