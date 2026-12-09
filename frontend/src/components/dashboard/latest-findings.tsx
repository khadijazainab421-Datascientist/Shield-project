"use client";

import { Badge, type BadgeTone } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Skeleton } from "@/components/ui/skeleton";
import { EmptyState, ErrorState } from "@/components/ui/states";
import type { AsyncState } from "@/hooks/use-async";
import type {
  EvidenceStatus,
  FindingSummaryOut,
  Page,
  Severity,
  TriageStatus,
} from "@/lib/api/types";
import { formatDateTime } from "@/lib/format";
import { evidenceLabels, triageLabels } from "./labels";
import { SeverityBadge } from "./severity-badge";

const evidenceTones: Record<EvidenceStatus, BadgeTone> = {
  evidence_confirmed: "success",
  version_indicator: "info",
  informational: "neutral",
};

const triageTones: Record<TriageStatus, BadgeTone> = {
  open: "neutral",
  in_progress: "info",
  accepted: "warning",
  false_positive: "neutral",
  resolved: "success",
};

interface LatestFindingsProps {
  state: AsyncState<Page<FindingSummaryOut>> & { reload: () => void };
  /** The severity the table is filtered by, if any. */
  severity: Severity | "";
  onClearSeverity: () => void;
  offset: number;
  onOffsetChange: (offset: number) => void;
  pageSize: number;
}

/**
 * The findings detected in the latest assessment of their asset, read from
 * `GET /findings`. There is no row link: the finding pages are not built yet.
 */
export function LatestFindings({
  state,
  severity,
  onClearSeverity,
  offset,
  onOffsetChange,
  pageSize,
}: LatestFindingsProps) {
  const page = state.data;

  if (state.status === "loading" || state.status === "idle") {
    return (
      <div className="space-y-3 px-5 py-4" aria-busy="true" aria-label="Loading findings">
        {[0, 1, 2, 3, 4].map((row) => (
          <Skeleton key={row} className="h-10 w-full" />
        ))}
      </div>
    );
  }
  if (state.status === "error") {
    return <ErrorState title="Could not load the findings" error={state.error} onRetry={state.reload} />;
  }
  if (!page || page.total === 0) {
    return severity ? (
      <EmptyState
        title="No findings of this severity"
        description="The latest assessment of each asset found none with this severity."
        action={
          <Button variant="secondary" size="sm" onClick={onClearSeverity}>
            Clear filter
          </Button>
        }
      />
    ) : (
      <EmptyState
        title="No findings yet"
        description="Findings detected in the latest assessment of an asset appear here."
      />
    );
  }

  return (
    <>
      <div className="overflow-x-auto">
        <table className="w-full text-left text-sm">
          <thead>
            <tr className="border-b border-line text-[11px] uppercase tracking-wider text-ink-faint">
              <th className="px-5 py-3 font-medium">Asset</th>
              <th className="px-4 py-3 font-medium">Finding</th>
              <th className="px-4 py-3 font-medium">Severity</th>
              <th className="px-4 py-3 font-medium">Evidence</th>
              <th className="px-4 py-3 font-medium">Triage</th>
              <th className="px-5 py-3 font-medium">Last seen</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-line">
            {page.items.map((finding) => (
              <tr key={finding.id} className="transition-colors hover:bg-navy-700/30">
                <td className="px-5 py-3.5 font-mono text-xs text-ink-muted">
                  {finding.asset_hostname}
                  {finding.asset_deleted ? " (deleted)" : ""}
                </td>
                <td className="max-w-xs px-4 py-3.5">
                  <p className="truncate font-medium text-ink">{finding.title}</p>
                  <p className="truncate font-mono text-[11px] text-ink-faint">{finding.rule_id}</p>
                </td>
                <td className="px-4 py-3.5">
                  <SeverityBadge severity={finding.severity} />
                </td>
                <td className="px-4 py-3.5">
                  <Badge tone={evidenceTones[finding.evidence_status]}>
                    {evidenceLabels[finding.evidence_status]}
                  </Badge>
                </td>
                <td className="px-4 py-3.5">
                  <Badge tone={triageTones[finding.triage_status]}>
                    {triageLabels[finding.triage_status]}
                  </Badge>
                </td>
                <td className="px-5 py-3.5 whitespace-nowrap text-xs text-ink-muted">
                  {formatDateTime(finding.last_seen_at)}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      <div className="flex items-center justify-between border-t border-line px-5 py-3 text-xs text-ink-muted">
        <span>
          Showing {page.offset + 1}–{page.offset + page.items.length} of {page.total}
        </span>
        <div className="flex gap-2">
          <Button
            variant="secondary"
            size="sm"
            disabled={offset === 0}
            onClick={() => onOffsetChange(Math.max(0, offset - pageSize))}
          >
            Previous
          </Button>
          <Button
            variant="secondary"
            size="sm"
            disabled={offset + pageSize >= page.total}
            onClick={() => onOffsetChange(offset + pageSize)}
          >
            Next
          </Button>
        </div>
      </div>
    </>
  );
}
