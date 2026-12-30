import { act, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { NOTIFICATION_POLL_MS, NotificationBell } from "@/components/layout/notification-bell";
import type { NotificationOut } from "@/lib/api/types";
import { notificationHref } from "@/lib/notifications";
import { errorResponse, jsonResponse, mockApi, requestsTo } from "@/test/api-mock";
import { ASSET_ID, makeNotification, SCAN_ID } from "@/test/fixtures";
import { toastCalls } from "@/test/session-state";

const PATH = "/api/v1/notifications";
const READ_ID = "88888888-8888-4888-8888-888888888888";

/** A feed that remembers what was read, like the API. */
function mockFeed(items: NotificationOut[]) {
  const rows = items.map((item) => ({ ...item }));
  mockApi((request) => {
    if (request.path === PATH) {
      const limit = Number(request.query.limit);
      const unread_count = rows.filter((row) => row.read_at === null).length;
      return jsonResponse({ items: rows.slice(0, limit), total: rows.length, limit, offset: 0, unread_count });
    }
    if (request.method !== "POST") return undefined;
    const changed = request.path === `${PATH}/read-all` ? rows : rows.filter((row) => request.path.includes(row.id));
    for (const row of changed) row.read_at ??= "2026-02-01T11:00:00Z";
    return jsonResponse(request.path.endsWith("read-all") ? { updated: changed.length, unread_count: 0 } : changed[0]);
  });
}

beforeEach(() => {
  toastCalls.length = 0;
  document.cookie = "cybershield_csrf=csrf-token; path=/";
});
afterEach(() => vi.useRealTimers());

describe("the notification bell", () => {
  it("counts the unread notifications, and opens a list that links to what each is about", async () => {
    const user = userEvent.setup();
    mockFeed([makeNotification(), makeNotification({ id: READ_ID, title: "Asset verified", payload: { asset_id: ASSET_ID }, read_at: "2026-02-01T10:30:00Z" })]);
    render(<NotificationBell />);

    const bell = await screen.findByRole("button", { name: "Notifications, 1 unread" });
    expect(bell).toHaveAttribute("aria-expanded", "false");
    await user.click(bell);

    const panel = screen.getByRole("dialog", { name: "Notifications" });
    expect(within(panel).getByRole("link", { name: /Unread:\s*Assessment completed/ })).toHaveAttribute(
      "href",
      `/website-scans/${SCAN_ID}`,
    );
    expect(within(panel).getByRole("link", { name: /^Asset verified/ })).toHaveAttribute("href", `/assets/${ASSET_ID}`);

    await user.keyboard("{Escape}");
    expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
    expect(bell).toHaveFocus();
  });

  it("marks a notification as read when it is opened, and only then", async () => {
    const user = userEvent.setup();
    mockFeed([makeNotification()]);
    render(<NotificationBell />);
    await user.click(await screen.findByRole("button", { name: "Notifications, 1 unread" }));
    const link = screen.getByRole("link", { name: /Assessment completed/ });
    link.addEventListener("click", (event) => event.preventDefault());

    await user.click(link);

    expect(await screen.findByRole("button", { name: "Notifications" })).toBeInTheDocument();
    const calls = requestsTo(`${PATH}/${makeNotification().id}/read`, "POST");
    expect(calls).toHaveLength(1);
    expect(calls[0].headers["X-CSRF-Token"]).toBe("csrf-token");
    expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
  });

  it("marks all as read", async () => {
    const user = userEvent.setup();
    mockFeed([makeNotification(), makeNotification({ id: READ_ID })]);
    render(<NotificationBell />);
    await user.click(await screen.findByRole("button", { name: "Notifications, 2 unread" }));
    await user.click(screen.getByRole("button", { name: "Mark all as read" }));

    expect(await screen.findByRole("button", { name: "Notifications" })).toBeInTheDocument();
    await waitFor(() => expect(screen.getByRole("button", { name: "Mark all as read" })).toBeDisabled());
  });

  it("shows older notifications on request", async () => {
    const user = userEvent.setup();
    mockFeed(
      Array.from({ length: 12 }, (_, index) =>
        makeNotification({ id: `${String(index).padStart(8, "0")}-0000-4000-8000-000000000000` }),
      ),
    );
    render(<NotificationBell />);
    await user.click(await screen.findByRole("button", { name: "Notifications, 12 unread" }));
    expect(screen.getAllByRole("listitem")).toHaveLength(10);

    await user.click(screen.getByRole("button", { name: "Show older" }));

    await waitFor(() => expect(screen.getAllByRole("listitem")).toHaveLength(12));
    expect(screen.queryByRole("button", { name: "Show older" })).not.toBeInTheDocument();
  });

  it("says when there is nothing, and when the list or a change failed", async () => {
    const user = userEvent.setup();
    mockFeed([]);
    const { unmount } = render(<NotificationBell />);
    await user.click(screen.getByRole("button", { name: "Notifications" }));
    expect(await screen.findByText("No notifications")).toBeInTheDocument();
    unmount();

    mockApi(() => errorResponse(503, "service_unavailable", "Try again shortly."));
    const failed = render(<NotificationBell />);
    await user.click(screen.getByRole("button", { name: "Notifications" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("Try again shortly.");
    failed.unmount();

    mockApi((request) =>
      request.method === "GET"
        ? jsonResponse({ items: [makeNotification()], total: 1, limit: 10, offset: 0, unread_count: 1 })
        : errorResponse(429, "rate_limited", "Too many requests."),
    );
    render(<NotificationBell />);
    await user.click(await screen.findByRole("button", { name: "Notifications, 1 unread" }));
    await user.click(screen.getByRole("button", { name: "Mark all as read" }));
    await waitFor(() => expect(toastCalls[0]).toMatchObject({ tone: "error", description: "Too many requests." }));
  });

  it("reads the feed again on a timer, and recovers after a failure", async () => {
    vi.useFakeTimers();
    let answers = 0;
    mockApi(() => {
      answers += 1;
      return answers === 2
        ? errorResponse(503, "service_unavailable", "Down.")
        : jsonResponse({ items: [], total: 0, limit: 10, offset: 0, unread_count: answers });
    });
    render(<NotificationBell />);
    await act(async () => vi.advanceTimersByTimeAsync(0));
    expect(screen.getByRole("button", { name: "Notifications, 1 unread" })).toBeInTheDocument();

    await act(async () => vi.advanceTimersByTimeAsync(NOTIFICATION_POLL_MS));
    expect(answers).toBe(2);
    await act(async () => vi.advanceTimersByTimeAsync(NOTIFICATION_POLL_MS));
    expect(screen.getByRole("button", { name: "Notifications, 3 unread" })).toBeInTheDocument();
  });

  it("closes when the pointer goes elsewhere", async () => {
    const user = userEvent.setup();
    mockFeed([]);
    render(<NotificationBell />);
    await user.click(screen.getByRole("button", { name: "Notifications" }));
    expect(await screen.findByText("No notifications")).toBeInTheDocument();
    fireEvent.mouseDown(document.body);
    expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
  });
});

describe("the link of a notification", () => {
  it("prefers the report over its assessment, and never uses a value that is not an identifier", () => {
    const report = "99999999-9999-4999-8999-999999999999";
    expect(notificationHref(makeNotification({ payload: { report_id: report, scan_id: SCAN_ID } }))).toBe(`/reports/${report}`);
    expect(notificationHref(makeNotification({ payload: { finding_id: report, scan_id: SCAN_ID } }))).toBe(`/vulnerabilities/${report}`);
    expect(notificationHref(makeNotification({ payload: { analysis_id: report, scan_id: SCAN_ID } }))).toBe(`/ai-analyst?analysis=${report}`);
    expect(notificationHref(makeNotification({ payload: { scan_id: "../../login" } }))).toBeNull();
    expect(notificationHref(makeNotification({ payload: {} }))).toBeNull();
  });
});
