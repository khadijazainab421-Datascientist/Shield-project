import type { ReactElement } from "react";
import { render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import {
  Badge,
  EvidenceBadge,
  RoleBadge,
  ScanJobStatusBadge,
  ScanStatusBadge,
  SeverityBadge,
  SoonBadge,
  TriageBadge,
  VerificationBadge,
  VerificationStateBadge,
} from "@/components/ui/badge";

describe("the badges of the design system", () => {
  it("shows the label of every severity", () => {
    for (const [severity, label] of [
      ["critical", "Critical"],
      ["high", "High"],
      ["medium", "Medium"],
      ["low", "Low"],
      ["info", "Info"],
    ] as const) {
      const { unmount } = render(<SeverityBadge severity={severity} />);
      expect(screen.getByText(label)).toBeInTheDocument();
      unmount();
    }
  });

  it("is never a solid fill, so a severity cannot be mistaken for an action", () => {
    render(<SeverityBadge severity="critical" />);
    const badge = screen.getByText("Critical");
    expect(badge.className).toContain("border");
    expect(badge.className).not.toMatch(/(^|\s)bg-(danger|accent|warn|info|ok)(\s|$)/);
  });

  it("shows the label of every triage status, evidence status, and assessment status", () => {
    const cases: [() => ReactElement, string][] = [
      [() => <TriageBadge status="in_progress" />, "In progress"],
      [() => <TriageBadge status="false_positive" />, "False positive"],
      [() => <EvidenceBadge status="evidence_confirmed" />, "Evidence confirmed"],
      [() => <EvidenceBadge status="version_indicator" />, "Version indicator"],
      [() => <ScanStatusBadge status="queued" />, "Queued"],
      [() => <ScanStatusBadge status="cancelled" />, "Cancelled"],
      [() => <ScanJobStatusBadge status="not_assessed" />, "Not assessed"],
      [() => <ScanJobStatusBadge status="skipped" />, "Skipped"],
      [() => <VerificationBadge status="pending_verification" />, "Pending"],
      [() => <VerificationBadge status="revoked" />, "Revoked"],
      [() => <VerificationStateBadge status="superseded" />, "Superseded"],
      [() => <VerificationStateBadge status="expired" />, "Expired"],
      [() => <RoleBadge role="owner" />, "Owner"],
      [() => <RoleBadge role="analyst" />, "Analyst"],
    ];
    for (const [renderBadge, label] of cases) {
      const { unmount } = render(renderBadge());
      expect(screen.getByText(label)).toBeInTheDocument();
      unmount();
    }
  });

  it("shows the text it is given, with the tone of its choice", () => {
    render(<Badge tone="success">Yes</Badge>);
    expect(screen.getByText("Yes").className).toContain("text-ok");
    render(<SoonBadge />);
    expect(screen.getByText("Coming soon")).toBeInTheDocument();
  });
});
