import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it } from "vitest";
import { FindingDetailView } from "@/components/findings/finding-detail-view";
import { errorResponse, jsonResponse, mockApi, requests, requestsTo } from "@/test/api-mock";
import {
  ASSET_ID,
  FINDING_ID,
  makeFinding,
  makeFindingEvent,
  makeMember,
  page,
  SCAN_ID,
} from "@/test/fixtures";
import { setLocation } from "@/test/navigation-state";
import { OTHER_MEMBER_ID, signInAs, signOut, toastCalls, VIEWER_ID } from "@/test/session-state";
import { hasText } from "@/test/text";

const FINDING_PATH = `/api/v1/findings/${FINDING_ID}`;
const EVENTS_PATH = `${FINDING_PATH}/events`;
const MEMBERS_PATH = "/api/v1/organizations/current/members";

const triaged = () =>
  makeFinding({
    triage_status: "in_progress",
    triage_note: "Assigned for review.",
    triaged_at: "2026-02-03T08:00:00Z",
    triaged_by_user_id: OTHER_MEMBER_ID,
  });

function mockDetail(
  finding: () => ReturnType<typeof makeFinding>,
  events: (query: Record<string, string>) => ReturnType<typeof page> = () => page([]),
) {
  mockApi((request) => {
    if (request.path === FINDING_PATH && request.method === "GET") return jsonResponse(finding());
    if (request.path === EVENTS_PATH) return jsonResponse(events(request.query));
    if (request.path === MEMBERS_PATH) return jsonResponse(page([makeMember()]));
    return undefined;
  });
}

beforeEach(() => {
  setLocation(`/vulnerabilities/${FINDING_ID}`);
  signInAs("analyst");
  toastCalls.length = 0;
  document.cookie = "cybershield_csrf=csrf-token; path=/";
});

describe("the finding page", () => {
  it("shows the facts, the rule texts and the links of a finding", async () => {
    mockDetail(() => makeFinding());

    render(<FindingDetailView findingId={FINDING_ID} />);

    expect(await screen.findByRole("heading", { name: "The certificate chain is incomplete", level: 1 })).toBeInTheDocument();
    expect(screen.getByText("TLS-001 on app.example.com")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "app.example.com" })).toHaveAttribute("href", `/assets/${ASSET_ID}`);
    expect(screen.getByRole("link", { name: "All TLS-001 findings" })).toHaveAttribute(
      "href",
      "/vulnerabilities?rule_id=TLS-001",
    );
    expect(screen.getByText("version 2026.1")).toBeInTheDocument();
    expect(screen.getAllByRole("link", { name: `assessment ${SCAN_ID.slice(0, 8)}` })).toHaveLength(2);
    expect(screen.getAllByRole("link", { name: `assessment ${SCAN_ID.slice(0, 8)}` })[0]).toHaveAttribute(
      "href",
      `/website-scans/${SCAN_ID}`,
    );
    expect(screen.getByText("Not triaged yet")).toBeInTheDocument();

    expect(screen.getByText("The server did not send every certificate needed to build a chain to a trusted root.")).toBeInTheDocument();
    expect(screen.getByText("Configure the server to send the full chain.")).toBeInTheDocument();
    expect(screen.getByText("Run openssl s_client -showcerts and count the certificates.")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "RFC 8446" })).toHaveAttribute(
      "href",
      "https://www.rfc-editor.org/rfc/rfc8446",
    );
    expect(screen.getByText(/CVE intelligence for known/)).toBeInTheDocument();
  });

  it("names the member who triaged the finding", async () => {
    mockDetail(triaged);

    render(<FindingDetailView findingId={FINDING_ID} />);

    expect(
      (await screen.findAllByText(hasText("Feb 3, 2026, 8:00 AM · Test Analyst"))).length,
    ).toBeGreaterThan(0);
  });

  it("keeps the hostname of a deleted asset, without a link to it", async () => {
    mockDetail(() => makeFinding({ asset_deleted: true }));

    render(<FindingDetailView findingId={FINDING_ID} />);

    expect(await screen.findByText("app.example.com (deleted)")).toBeInTheDocument();
    expect(screen.queryByRole("link", { name: "app.example.com" })).not.toBeInTheDocument();
  });

  it("prints the stored evidence as text, never as markup", async () => {
    mockDetail(() =>
      makeFinding({
        evidence: { host: "app.example.com", chain_length: 1, header: '<img src=x onerror="alert(1)">' },
      }),
    );

    const { container } = render(<FindingDetailView findingId={FINDING_ID} />);

    expect(await screen.findByText('chain_length: 1')).toBeInTheDocument();
    expect(screen.getByText('host: "app.example.com"')).toBeInTheDocument();
    expect(screen.getByText('header: "<img src=x onerror=\\"alert(1)\\">"')).toBeInTheDocument();
    expect(container.querySelector("img")).toBeNull();
  });

  it("links a reference only when its address is an absolute http or https one", async () => {
    mockDetail(() =>
      makeFinding({
        references: [
          { name: "RFC 8446", url: "https://www.rfc-editor.org/rfc/rfc8446" },
          { name: "Local", url: "javascript:alert(1)" },
          "A reference without an address",
        ],
      }),
    );

    render(<FindingDetailView findingId={FINDING_ID} />);

    const link = await screen.findByRole("link", { name: "RFC 8446" });
    expect(link).toHaveAttribute("target", "_blank");
    expect(link).toHaveAttribute("rel", "noopener noreferrer");
    expect(screen.queryByRole("link", { name: /Local/ })).not.toBeInTheDocument();
    expect(screen.getByText("javascript:alert(1)")).toBeInTheDocument();
    expect(screen.getByText("A reference without an address")).toBeInTheDocument();
  });

  it("says that a finding of another organization was not found", async () => {
    mockApi((request) => (request.path === FINDING_PATH ? errorResponse(404, "not_found", "Not found.") : undefined));

    render(<FindingDetailView findingId={FINDING_ID} />);

    expect(await screen.findByText("Finding not found")).toBeInTheDocument();
    expect(screen.getByText("This finding does not exist, or it belongs to another organization.")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Try again" })).not.toBeInTheDocument();
  });

  it("shows the message of the API when the finding cannot be read, and reads it again", async () => {
    const user = userEvent.setup();
    let attempts = 0;
    mockApi((request) => {
      if (request.path === FINDING_PATH && request.method === "GET") {
        attempts += 1;
        return attempts === 1
          ? errorResponse(500, "internal_error", "The finding could not be read.")
          : jsonResponse(makeFinding());
      }
      if (request.path === EVENTS_PATH) return jsonResponse(page([]));
      if (request.path === MEMBERS_PATH) return jsonResponse(page([makeMember()]));
      return undefined;
    });

    render(<FindingDetailView findingId={FINDING_ID} />);

    expect(await screen.findByText("The finding could not be loaded")).toBeInTheDocument();
    expect(screen.getByText("The finding could not be read.")).toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: "Try again" }));

    expect(await screen.findByRole("heading", { name: "The certificate chain is incomplete", level: 1 })).toBeInTheDocument();
  });

  it("asks a visitor without a session to sign in", async () => {
    signOut();
    mockApi(() => undefined);

    render(<FindingDetailView findingId={FINDING_ID} />);

    expect(await screen.findByText("Sign in to continue")).toBeInTheDocument();
    expect(requests).toHaveLength(0);
  });
});

describe("the history of a finding", () => {
  it("lists the events newest first and names who made each change", async () => {
    mockDetail(
      () => makeFinding(),
      () =>
        page([
          makeFindingEvent({ actor_user_id: VIEWER_ID, note: "Mine." }),
          makeFindingEvent({
            id: "81818181-8181-4818-8818-818181818181",
            event_type: "evidence_changed",
            previous_status: null,
            new_status: null,
            note: null,
            actor_user_id: OTHER_MEMBER_ID,
          }),
          makeFindingEvent({
            id: "82828282-8282-4828-8828-828282828282",
            actor_user_id: "99999999-9999-4999-8999-999999999999",
          }),
          makeFindingEvent({
            id: "83838383-8383-4838-8838-838383838383",
            event_type: "something_new",
            previous_status: null,
            new_status: null,
            note: null,
          }),
        ]),
    );

    render(<FindingDetailView findingId={FINDING_ID} />);

    const history = await screen.findByRole("list", { name: "History of the finding" });
    const rows = within(history).getAllByRole("listitem");
    expect(rows).toHaveLength(4);
    expect(rows[0]).toHaveTextContent("Triage changed");
    expect(rows[0]).toHaveTextContent("Open → In progress");
    expect(rows[0]).toHaveTextContent("Mine.");
    expect(rows[0]).toHaveTextContent("you");
    expect(rows[1]).toHaveTextContent("Evidence changed");
    expect(rows[1]).toHaveTextContent("Test Analyst");
    expect(rows[2]).toHaveTextContent("another member of your organization");
    expect(rows[3]).toHaveTextContent("something_new");
    expect(rows[3]).toHaveTextContent("not recorded");
    expect(requestsTo(MEMBERS_PATH)[0].query).toEqual({ limit: "100", offset: "0" });
  });

  it("says that there is no history yet", async () => {
    mockDetail(() => makeFinding());

    render(<FindingDetailView findingId={FINDING_ID} />);

    expect(await screen.findByText("No history yet")).toBeInTheDocument();
  });

  it("pages through the events", async () => {
    const user = userEvent.setup();
    mockDetail(
      () => makeFinding(),
      (query) => page([makeFindingEvent()], { total: 25, limit: 20, offset: Number(query.offset ?? 0) }),
    );

    render(<FindingDetailView findingId={FINDING_ID} />);

    expect(await screen.findByText("Showing 1–1 of 25 · Page 1 of 2")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Next page" }));

    await waitFor(() => expect(requestsTo(EVENTS_PATH)).toHaveLength(2));
    expect(requestsTo(EVENTS_PATH)[1].query).toEqual({ limit: "20", offset: "20" });
    expect(await screen.findByText("Showing 21–21 of 25 · Page 2 of 2")).toBeInTheDocument();
  });
});

describe("triaging a finding", () => {
  it("shows the status and the note to a role without finding.triage, and no form", async () => {
    signInAs("viewer");
    mockDetail(triaged);

    render(<FindingDetailView findingId={FINDING_ID} />);

    expect(await screen.findByText("Assigned for review.")).toBeInTheDocument();
    expect(screen.getByText(/Your role cannot change the triage status/)).toBeInTheDocument();
    expect(screen.queryByLabelText("Triage status")).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Save triage" })).not.toBeInTheDocument();
  });

  it("starts the form from the stored values and offers nothing to save until they change", async () => {
    const user = userEvent.setup();
    mockDetail(triaged);

    render(<FindingDetailView findingId={FINDING_ID} />);

    const status = await screen.findByLabelText("Triage status");
    const note = screen.getByLabelText("Note");
    const save = screen.getByRole("button", { name: "Save triage" });
    expect(status).toHaveValue("in_progress");
    expect(note).toHaveValue("Assigned for review.");
    expect(save).toBeDisabled();

    await user.selectOptions(status, "resolved");
    expect(save).toBeEnabled();

    await user.click(screen.getByRole("button", { name: "Reset" }));
    expect(status).toHaveValue("in_progress");
    expect(note).toHaveValue("Assigned for review.");
    expect(save).toBeDisabled();
  });

  it("sends both fields, trimmed, and reads the finding and its history again", async () => {
    const user = userEvent.setup();
    let findingReads = 0;
    let eventReads = 0;
    mockApi((request) => {
      if (request.path === FINDING_PATH && request.method === "GET") {
        findingReads += 1;
        return jsonResponse(findingReads === 1 ? makeFinding() : triaged());
      }
      if (request.path === FINDING_PATH && request.method === "PATCH") return jsonResponse(triaged());
      if (request.path === EVENTS_PATH) {
        eventReads += 1;
        return jsonResponse(
          eventReads === 1
            ? page([])
            : page([makeFindingEvent({ actor_user_id: VIEWER_ID, note: "Assigned for review." })]),
        );
      }
      if (request.path === MEMBERS_PATH) return jsonResponse(page([makeMember()]));
      return undefined;
    });

    render(<FindingDetailView findingId={FINDING_ID} />);
    await screen.findByLabelText("Triage status");
    await user.selectOptions(screen.getByLabelText("Triage status"), "in_progress");
    await user.type(screen.getByLabelText("Note"), "  Assigned for review.  ");
    await user.click(screen.getByRole("button", { name: "Save triage" }));

    await waitFor(() => expect(requestsTo(FINDING_PATH, "PATCH")).toHaveLength(1));
    expect(requestsTo(FINDING_PATH, "PATCH")[0].body).toEqual({
      triage_status: "in_progress",
      triage_note: "Assigned for review.",
    });
    expect(requestsTo(FINDING_PATH, "PATCH")[0].headers["X-CSRF-Token"]).toBe("csrf-token");
    expect(toastCalls[0]).toMatchObject({ tone: "success", title: "Triage saved" });

    await waitFor(() => expect(requestsTo(FINDING_PATH)).toHaveLength(2));
    await waitFor(() => expect(requestsTo(EVENTS_PATH)).toHaveLength(2));
    // The form starts again from what is stored now, and the change is in the history.
    await waitFor(() => expect(screen.getByLabelText("Triage status")).toHaveValue("in_progress"));
    expect(screen.getByLabelText("Note")).toHaveValue("Assigned for review.");
    expect(screen.getByRole("button", { name: "Save triage" })).toBeDisabled();
    const history = await screen.findByRole("list", { name: "History of the finding" });
    expect(within(history).getByText("Open → In progress")).toBeInTheDocument();
    expect(within(history).getByText("Assigned for review.")).toBeInTheDocument();
  });

  it("clears the stored note when the note is emptied", async () => {
    const user = userEvent.setup();
    mockApi((request) => {
      if (request.path === FINDING_PATH && request.method === "GET") return jsonResponse(triaged());
      if (request.path === FINDING_PATH && request.method === "PATCH") return jsonResponse(makeFinding());
      if (request.path === EVENTS_PATH) return jsonResponse(page([]));
      if (request.path === MEMBERS_PATH) return jsonResponse(page([makeMember()]));
      return undefined;
    });

    render(<FindingDetailView findingId={FINDING_ID} />);
    await user.clear(await screen.findByLabelText("Note"));
    await user.click(screen.getByRole("button", { name: "Save triage" }));

    await waitFor(() => expect(requestsTo(FINDING_PATH, "PATCH")).toHaveLength(1));
    expect(requestsTo(FINDING_PATH, "PATCH")[0].body).toEqual({ triage_status: "in_progress", triage_note: null });
  });

  it("requires a note for a status that needs a reason, without asking the API", async () => {
    const user = userEvent.setup();
    mockDetail(() => makeFinding());

    render(<FindingDetailView findingId={FINDING_ID} />);
    await user.selectOptions(await screen.findByLabelText("Triage status"), "false_positive");
    expect(screen.getByText("Required for this status: say why.")).toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: "Save triage" }));

    expect(await screen.findByRole("alert")).toHaveTextContent("A note is required when the status is false positive.");
    expect(requestsTo(FINDING_PATH, "PATCH")).toHaveLength(0);

    await user.type(screen.getByLabelText("Note"), "The scanner read a test page.");
    await user.click(screen.getByRole("button", { name: "Save triage" }));

    await waitFor(() => expect(requestsTo(FINDING_PATH, "PATCH")).toHaveLength(1));
    expect(requestsTo(FINDING_PATH, "PATCH")[0].body).toEqual({
      triage_status: "false_positive",
      triage_note: "The scanner read a test page.",
    });
  });

  it("shows the message of the API when the change is refused, and reads nothing again", async () => {
    const user = userEvent.setup();
    mockApi((request) => {
      if (request.path === FINDING_PATH && request.method === "GET") return jsonResponse(makeFinding());
      if (request.path === FINDING_PATH && request.method === "PATCH") {
        return errorResponse(403, "forbidden", "Your role cannot change the triage status.");
      }
      if (request.path === EVENTS_PATH) return jsonResponse(page([]));
      if (request.path === MEMBERS_PATH) return jsonResponse(page([makeMember()]));
      return undefined;
    });

    render(<FindingDetailView findingId={FINDING_ID} />);
    await user.selectOptions(await screen.findByLabelText("Triage status"), "resolved");
    await user.click(screen.getByRole("button", { name: "Save triage" }));

    expect(await screen.findByRole("alert")).toHaveTextContent("Your role cannot change the triage status.");
    expect(toastCalls).toHaveLength(0);
    expect(requestsTo(FINDING_PATH)).toHaveLength(1);
    expect(requestsTo(EVENTS_PATH)).toHaveLength(1);
  });
});
