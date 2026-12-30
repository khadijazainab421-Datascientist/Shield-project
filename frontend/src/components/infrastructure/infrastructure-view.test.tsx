import { render, screen } from "@testing-library/react";
import { beforeEach, describe, expect, it } from "vitest";
import { InfrastructureView } from "@/components/infrastructure/infrastructure-view";
import type { InfrastructureHostOut } from "@/lib/api/types";
import { jsonResponse, mockApi } from "@/test/api-mock";
import { makeAsset, page, SCAN_ID } from "@/test/fixtures";
import { setLocation } from "@/test/navigation-state";
import { signInAs } from "@/test/session-state";

function makeHost(overrides: Partial<InfrastructureHostOut> = {}): InfrastructureHostOut {
  return {
    asset_id: makeAsset().id,
    asset_name: "Main site",
    hostname: "app.example.com",
    scan_id: SCAN_ID,
    assessed_at: "2026-12-30T10:00:00Z",
    snapshot: {
      addresses: ["192.0.2.1", "2001:db8::1"],
      ports: [
        { port: 80, state: "unknown" },
        { port: 443, state: "open" },
      ],
      certificate: {
        subject: "CN=app.example.com",
        issuer: "CN=Some CA",
        not_before: "2026-10-01T00:00:00Z",
        not_after: "2027-01-15T12:00:00Z",
        fingerprint_sha256: "a".repeat(64),
      },
      tls_versions: ["TLSv1", "TLSv1.3"],
      tls_versions_unknown: ["TLSv1.2"],
    },
    compared_with: null,
    changes: [],
    technologies: [{ category: "web_server", name: "nginx", version: "1.25.3" }],
    ...overrides,
  };
}

function api(hosts: InfrastructureHostOut[]) {
  mockApi((request) => (request.path === "/api/v1/infrastructure" ? jsonResponse(page(hosts)) : undefined));
}

beforeEach(() => {
  setLocation("/infrastructure");
  signInAs("viewer");
});

describe("the infrastructure page", () => {
  it("shows what the assessment saw, and says which ports are checked", async () => {
    api([makeHost()]);
    render(<InfrastructureView />);

    expect(await screen.findByRole("link", { name: "app.example.com" })).toBeInTheDocument();
    for (const text of ["192.0.2.1", "80 not determined", "443 open", "TLS 1.0", "TLS 1.3", "Issued by CN=Some CA", "Not determined: TLS 1.2"]) {
      expect(screen.getByText(text)).toBeInTheDocument();
    }
    expect(screen.getByText(/nginx 1.25.3/)).toBeInTheDocument();
    expect(screen.getByText(/Only ports 80 and 443 are checked/)).toBeInTheDocument();
    expect(screen.queryByText(/Since the assessment of/)).not.toBeInTheDocument();
  });

  it("shows what changed since the assessment before", async () => {
    api([
      makeHost({
        compared_with: "2026-12-29T10:00:00Z",
        changes: [
          { kind: "ports", removed: ["80 open"], added: ["80 closed"] },
          { kind: "addresses", removed: [], added: ["192.0.2.9"] },
        ],
      }),
      makeHost({ asset_id: "other", hostname: "same.example.com", compared_with: "2026-12-29T10:00:00Z" }),
    ]);
    render(<InfrastructureView />);

    expect(await screen.findByText(/was 80 open; now 80 closed/)).toBeInTheDocument();
    expect(screen.getByText(/now 192.0.2.9/)).toBeInTheDocument();
    expect(screen.getByText("Nothing changed.")).toBeInTheDocument();
  });

  it("says why there is nothing to show about a server", async () => {
    api([
      makeHost({ snapshot: null }),
      makeHost({ asset_id: "new", hostname: "new.example.com", scan_id: null, assessed_at: null, snapshot: null }),
    ]);
    render(<InfrastructureView />);

    expect(await screen.findByText(/ran before this page existed/)).toBeInTheDocument();
    expect(screen.getByText(/not assessed yet/)).toBeInTheDocument();
  });

  it("offers to add an asset only to a member who may", async () => {
    api([]);
    const { unmount } = render(<InfrastructureView />);
    expect(await screen.findByText("No assets yet")).toBeInTheDocument();
    expect(screen.queryByRole("link", { name: "Add asset" })).not.toBeInTheDocument();
    unmount();

    signInAs("analyst");
    render(<InfrastructureView />);
    expect(await screen.findByRole("link", { name: "Add asset" })).toBeInTheDocument();
  });
});
