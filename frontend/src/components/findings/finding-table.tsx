"use client";

import Link from "next/link";
import type { ReactNode } from "react";
import { Badge, EvidenceBadge, SeverityBadge, TriageBadge } from "@/components/ui/badge";
import { DataTable } from "@/components/ui/data-table";
import { useTableSort } from "@/hooks/use-table-sort";
import type { FindingSummaryOut } from "@/lib/api/types";
import { formatDateTime } from "@/lib/format";
import { severityRank } from "@/lib/labels";
import type { DataTableColumn } from "@/lib/table";

const linkClass = "transition-colors hover:text-accent-400";

/** The columns every list of findings shares: the catalog, an assessment, an asset. */
export const findingColumns: readonly DataTableColumn<FindingSummaryOut>[] = [
  {
    key: "asset",
    header: "Asset",
    render: (finding) =>
      finding.asset_deleted ? (
        <span className="block max-w-[10rem] truncate font-mono text-xs text-ink-muted sm:max-w-xs">
          {finding.asset_hostname} (deleted)
        </span>
      ) : (
        <Link
          href={`/assets/${finding.asset_id}`}
          title={finding.asset_hostname}
          className={`block max-w-[10rem] truncate font-mono text-xs text-ink-muted sm:max-w-xs ${linkClass}`}
        >
          {finding.asset_hostname}
        </Link>
      ),
    sortValue: (finding) => finding.asset_hostname,
  },
  {
    key: "finding",
    header: "Finding",
    render: (finding) => (
      <div className="max-w-xs">
        <p className="truncate font-medium text-ink">
          <Link href={`/vulnerabilities/${finding.id}`} className={linkClass}>
            {finding.title}
          </Link>
        </p>
        <p className="truncate font-mono text-[11px] text-ink-faint">{finding.rule_id}</p>
      </div>
    ),
    sortValue: (finding) => finding.title,
  },
  {
    key: "severity",
    header: "Severity",
    render: (finding) => <SeverityBadge severity={finding.severity} />,
    sortValue: (finding) => severityRank[finding.severity],
    defaultDirection: "desc",
  },
  {
    key: "evidence",
    header: "Evidence",
    render: (finding) => <EvidenceBadge status={finding.evidence_status} />,
    sortValue: (finding) => finding.evidence_status,
  },
  {
    key: "triage",
    header: "Triage",
    render: (finding) => <TriageBadge status={finding.triage_status} />,
    sortValue: (finding) => finding.triage_status,
  },
  {
    key: "latest",
    header: "In latest",
    headerLabel: "detected in the latest assessment",
    render: (finding) =>
      finding.detected_in_latest ? <Badge tone="success">Yes</Badge> : <Badge tone="neutral">No</Badge>,
    sortValue: (finding) => (finding.detected_in_latest ? 1 : 0),
  },
  {
    key: "last_seen",
    header: "Last seen",
    render: (finding) => (
      <span className="whitespace-nowrap text-xs text-ink-muted">{formatDateTime(finding.last_seen_at)}</span>
    ),
    sortValue: (finding) => finding.last_seen_at,
  },
];

/**
 * A list of findings. Every row links to the finding, and the asset to its
 * detail page, unless the asset was deleted.
 */
export function FindingTable({
  findings,
  loading = false,
  caption,
  sortNote,
}: {
  findings: readonly FindingSummaryOut[];
  loading?: boolean;
  caption: string;
  sortNote?: ReactNode;
}) {
  const { sortedRows, sort, toggleSort } = useTableSort(findings, findingColumns);
  return (
    <DataTable
      columns={findingColumns}
      rows={sortedRows}
      rowKey={(finding) => finding.id}
      caption={caption}
      loading={loading}
      sort={sort}
      onSort={toggleSort}
      sortNote={sortNote}
    />
  );
}
