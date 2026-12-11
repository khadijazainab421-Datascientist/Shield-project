"use client";

import Link from "next/link";
import type { ReactNode } from "react";
import { ScanStatusBadge } from "@/components/ui/badge";
import { DataTable } from "@/components/ui/data-table";
import { useTableSort } from "@/hooks/use-table-sort";
import type { ScanOut } from "@/lib/api/types";
import { formatDateTime, formatDuration } from "@/lib/format";
import { readStoredSummary, scanHostnames, type StoredSummary } from "@/lib/scan-summary";
import type { DataTableColumn } from "@/lib/table";

const linkClass = "transition-colors hover:text-accent-400";

/** An assessment with the parts of its stored summary the list shows. */
export interface ScanRow {
  scan: ScanOut;
  hostnames: string[];
  summary: StoredSummary | null;
}

export function toScanRow(scan: ScanOut): ScanRow {
  return { scan, hostnames: scanHostnames(scan), summary: readStoredSummary(scan.summary) };
}

function countCell(value: number | null | undefined): ReactNode {
  return <span className="tabular-nums text-ink">{value ?? "—"}</span>;
}

/** The columns of every list of assessments: the list page and an asset's history. */
export const scanColumns: readonly DataTableColumn<ScanRow>[] = [
  {
    key: "scope",
    header: "Scope",
    render: ({ scan, hostnames }) => (
      <div className="max-w-[10rem] sm:max-w-xs">
        <p className="truncate font-mono text-xs text-ink">
          <Link href={`/website-scans/${scan.id}`} title={hostnames[0]} className={linkClass}>
            {hostnames[0] ?? scan.id}
          </Link>
        </p>
        {hostnames.length > 1 ? (
          <p className="text-[11px] text-ink-faint">and {hostnames.length - 1} more</p>
        ) : null}
      </div>
    ),
    sortValue: ({ hostnames }) => hostnames[0] ?? "",
  },
  {
    key: "status",
    header: "Status",
    render: ({ scan }) => (
      <div>
        <ScanStatusBadge status={scan.status} />
        {scan.cancel_requested_at && scan.status === "running" ? (
          <p className="mt-1 text-[11px] text-ink-faint">Cancellation requested</p>
        ) : null}
      </div>
    ),
    sortValue: ({ scan }) => scan.status,
  },
  {
    key: "findings",
    header: "Findings",
    align: "right",
    render: ({ summary }) => countCell(summary?.findings?.total),
    sortValue: ({ summary }) => summary?.findings?.total ?? null,
    defaultDirection: "desc",
  },
  {
    key: "score",
    header: "Score",
    align: "right",
    render: ({ summary }) => countCell(summary?.postureScore),
    sortValue: ({ summary }) => summary?.postureScore ?? null,
    defaultDirection: "desc",
  },
  {
    key: "requested",
    header: "Requested",
    render: ({ scan }) => (
      <span className="whitespace-nowrap text-xs text-ink-muted">{formatDateTime(scan.created_at)}</span>
    ),
    sortValue: ({ scan }) => scan.created_at,
    defaultDirection: "desc",
  },
  {
    key: "finished",
    header: "Finished",
    render: ({ scan }) => (
      <span className="whitespace-nowrap text-xs text-ink-muted">{formatDateTime(scan.finished_at)}</span>
    ),
    sortValue: ({ scan }) => scan.finished_at,
    defaultDirection: "desc",
  },
  {
    key: "duration",
    header: "Duration",
    align: "right",
    render: ({ summary }) => (
      <span className="whitespace-nowrap tabular-nums text-ink-muted">{formatDuration(summary?.durationMs)}</span>
    ),
    sortValue: ({ summary }) => summary?.durationMs ?? null,
    defaultDirection: "desc",
  },
];

/** A list of assessments. Every row links to the assessment. */
export function ScanTable({
  scans,
  loading = false,
  caption,
  sortNote,
}: {
  scans: readonly ScanOut[];
  loading?: boolean;
  caption: string;
  sortNote?: ReactNode;
}) {
  const rows = scans.map(toScanRow);
  const { sortedRows, sort, toggleSort } = useTableSort(rows, scanColumns);
  return (
    <DataTable
      columns={scanColumns}
      rows={sortedRows}
      rowKey={({ scan }) => scan.id}
      caption={caption}
      loading={loading}
      sort={sort}
      onSort={toggleSort}
      sortNote={sortNote}
    />
  );
}
