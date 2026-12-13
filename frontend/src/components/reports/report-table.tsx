"use client";

import Link from "next/link";
import { ButtonLink } from "@/components/ui/button-link";
import { Skeleton } from "@/components/ui/skeleton";
import type { AssetOut, ReportOut } from "@/lib/api/types";
import { formatBytes, formatDateTime, shortId } from "@/lib/format";
import { DownloadButton } from "./download-button";
import { assetLabel, reportErrorText } from "./report-labels";
import { ReportStatusBadge } from "./report-status-badge";

interface ReportTableProps {
  reports: ReportOut[];
  assets: Map<string, AssetOut>;
  loading: boolean;
  canDownload: boolean;
  /** A download was refused: the report may have been marked missing. */
  onDownloadRefused: () => void;
}

export function ReportTable({
  reports,
  assets,
  loading,
  canDownload,
  onDownloadRefused,
}: ReportTableProps) {
  if (loading) {
    return (
      <div className="space-y-3 px-5 py-4" aria-busy="true" aria-label="Loading reports">
        {[0, 1, 2, 3].map((row) => (
          <div key={row} className="flex items-center gap-4">
            <Skeleton className="h-4 w-20" />
            <Skeleton className="h-4 w-48" />
            <Skeleton className="h-5 w-20 rounded-full" />
            <Skeleton className="ml-auto h-8 w-40" />
          </div>
        ))}
      </div>
    );
  }

  return (
    <div className="overflow-x-auto">
      <table className="w-full text-left text-sm">
        <thead>
          <tr className="border-b border-line text-[11px] uppercase tracking-wider text-ink-faint">
            <th className="px-5 py-3 font-medium">Report</th>
            <th className="px-4 py-3 font-medium">Asset</th>
            <th className="px-4 py-3 font-medium">Status</th>
            <th className="px-4 py-3 font-medium">Size</th>
            <th className="px-5 py-3 text-right font-medium">Actions</th>
          </tr>
        </thead>
        <tbody className="divide-y divide-line">
          {reports.map((report) => {
            const reason = reportErrorText(report.error);
            return (
              <tr key={report.id} className="transition-colors hover:bg-navy-700/30">
                <td className="px-5 py-3.5">
                  <Link
                    href={`/reports/${report.id}`}
                    className="font-mono text-xs text-accent-400 transition-colors hover:text-accent"
                  >
                    {shortId(report.id)}
                  </Link>
                  <p className="mt-0.5 text-xs text-ink-muted">
                    Requested {formatDateTime(report.created_at)}
                  </p>
                </td>
                <td className="px-4 py-3.5">
                  <p className="truncate text-ink">{assetLabel(report.asset_id, assets)}</p>
                  <p className="mt-0.5 font-mono text-xs text-ink-faint">
                    Assessment {shortId(report.scan_id)}
                  </p>
                </td>
                <td className="px-4 py-3.5">
                  <ReportStatusBadge status={report.status} />
                  {reason ? (
                    <p className="mt-1 max-w-xs text-xs leading-relaxed text-ink-muted">{reason}</p>
                  ) : null}
                </td>
                <td className="px-4 py-3.5 text-ink-muted">
                  {report.status === "ready" ? formatBytes(report.size_bytes) : "—"}
                </td>
                <td className="px-5 py-3.5">
                  <div className="flex justify-end gap-1">
                    <ButtonLink href={`/reports/${report.id}`} variant="ghost" size="sm">
                      Details
                    </ButtonLink>
                    {report.status === "ready" && canDownload ? (
                      <DownloadButton report={report} onRefused={onDownloadRefused} />
                    ) : null}
                  </div>
                </td>
              </tr>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}
