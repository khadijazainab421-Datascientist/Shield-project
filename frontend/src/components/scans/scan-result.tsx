"use client";

import { Badge, SeverityBadge } from "@/components/ui/badge";
import { Card, CardBody, CardHeader } from "@/components/ui/card";
import { DataTable } from "@/components/ui/data-table";
import { DescriptionList, DescriptionRow } from "@/components/ui/description-list";
import type { StoredHost, StoredSummary } from "@/lib/scan-summary";
import { formatDuration } from "@/lib/format";
import { SEVERITIES } from "@/lib/labels";
import type { DataTableColumn } from "@/lib/table";

function number(value: number | null): string {
  return value === null ? "—" : String(value);
}

function yesNo(value: boolean | null): string {
  if (value === null) return "—";
  return value ? "Yes" : "No";
}

/** What the worker stored when the assessment finished. Nothing here is recalculated. */
export function ScanResultCard({ summary }: { summary: StoredSummary }) {
  const findings = summary.findings;
  return (
    <Card className="mb-6">
      <CardHeader
        title="Result"
        description="What the worker recorded when the assessment finished. The score is the one stored with this assessment."
      />
      <CardBody>
        <DescriptionList>
          <DescriptionRow label="Posture score">{number(summary.postureScore)}</DescriptionRow>
          <DescriptionRow label="Duration">{formatDuration(summary.durationMs)}</DescriptionRow>
          <DescriptionRow label="Findings">
            {findings ? (
              <div className="space-y-2">
                <p>
                  <span className="tabular-nums">{number(findings.total)}</span> recorded ·{" "}
                  <span className="tabular-nums">{number(findings.new)}</span> new ·{" "}
                  <span className="tabular-nums">{number(findings.updated)}</span> updated ·{" "}
                  <span className="tabular-nums">{number(findings.reopened)}</span> reopened
                </p>
                {findings.bySeverity ? (
                  <div className="flex flex-wrap gap-2">
                    {SEVERITIES.map((severity) => (
                      <span key={severity} className="inline-flex items-center gap-1.5">
                        <SeverityBadge severity={severity} />
                        <span className="tabular-nums text-ink-muted">{number(findings.bySeverity?.[severity] ?? null)}</span>
                      </span>
                    ))}
                  </div>
                ) : null}
              </div>
            ) : (
              "—"
            )}
          </DescriptionRow>
          <DescriptionRow label="Requests">
            {summary.requests
              ? `${number(summary.requests.http)} HTTP · ${number(summary.requests.tls)} TLS handshakes · ${number(summary.requests.dns)} DNS queries`
              : "—"}
          </DescriptionRow>
          <DescriptionRow label="Technologies">
            {summary.components === null ? "—" : `${summary.components} detected`}
          </DescriptionRow>
          <DescriptionRow label="Rule catalog">{summary.ruleCatalogVersion ?? "—"}</DescriptionRow>
          {summary.truncatedByDeadline ? (
            <DescriptionRow label="Time limit">
              <Badge tone="warning">The assessment was stopped by its time limit</Badge>
            </DescriptionRow>
          ) : null}
        </DescriptionList>
      </CardBody>
    </Card>
  );
}

const hostColumns: readonly DataTableColumn<StoredHost>[] = [
  {
    key: "hostname",
    header: "Hostname",
    render: (host) => (
      <span className="block max-w-[10rem] truncate font-mono text-xs text-ink sm:max-w-xs" title={host.hostname}>
        {host.hostname}
      </span>
    ),
  },
  { key: "assessed", header: "Assessed", render: (host) => yesNo(host.assessed) },
  { key: "https", header: "HTTPS", render: (host) => yesNo(host.httpsAvailable) },
  {
    key: "final_url",
    header: "Final URL",
    render: (host) =>
      host.finalUrl ? (
        <span className="block max-w-xs break-all font-mono text-xs text-ink-muted">{host.finalUrl}</span>
      ) : (
        <span className="text-ink-faint">—</span>
      ),
  },
  {
    key: "findings",
    header: "Findings",
    align: "right",
    render: (host) => <span className="tabular-nums text-ink">{number(host.findings)}</span>,
  },
  {
    key: "not_assessed",
    header: "Not assessed",
    align: "right",
    render: (host) => <span className="tabular-nums text-ink">{number(host.notAssessed)}</span>,
  },
];

/** The per-host outcome stored with the assessment. */
export function ScanHostsCard({ hosts }: { hosts: readonly StoredHost[] }) {
  if (hosts.length === 0) return null;
  return (
    <Card className="mb-6">
      <CardHeader title="Hosts" description="What was assessed for each hostname of the scope." />
      <DataTable columns={hostColumns} rows={hosts} rowKey={(host) => host.hostname} caption="Hosts of the assessment" />
    </Card>
  );
}
