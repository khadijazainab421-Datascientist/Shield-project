"use client";

import { ScanJobStatusBadge } from "@/components/ui/badge";
import { Card, CardBody, CardHeader } from "@/components/ui/card";
import { DataTable } from "@/components/ui/data-table";
import { Progress } from "@/components/ui/progress";
import type { ScanDetailOut, ScanJobOut } from "@/lib/api/types";
import { formatDateTime, formatDuration } from "@/lib/format";
import { checkGroupLabels } from "@/lib/labels";
import type { DataTableColumn } from "@/lib/table";

const jobColumns: readonly DataTableColumn<ScanJobOut>[] = [
  {
    key: "hostname",
    header: "Hostname",
    render: (job) => (
      <span className="block max-w-[10rem] truncate font-mono text-xs text-ink sm:max-w-xs" title={job.hostname}>
        {job.hostname}
      </span>
    ),
  },
  {
    key: "group",
    header: "Check group",
    render: (job) => <span className="text-ink">{checkGroupLabels[job.check_group]}</span>,
  },
  {
    key: "status",
    header: "Status",
    render: (job) => <ScanJobStatusBadge status={job.status} />,
  },
  {
    key: "attempt",
    header: "Attempt",
    align: "right",
    render: (job) => <span className="tabular-nums text-ink-muted">{job.attempt}</span>,
  },
  {
    key: "started",
    header: "Started",
    render: (job) => (
      <span className="whitespace-nowrap text-xs text-ink-muted">{formatDateTime(job.started_at)}</span>
    ),
  },
  {
    key: "duration",
    header: "Duration",
    align: "right",
    render: (job) => (
      <span className="whitespace-nowrap tabular-nums text-ink-muted">{formatDuration(job.duration_ms)}</span>
    ),
  },
  {
    key: "error",
    header: "Reason",
    render: (job) =>
      job.error ? <span className="font-mono text-xs text-ink-muted">{job.error}</span> : <span className="text-ink-faint">—</span>,
  },
];

/**
 * The check groups of an assessment, in the order they were planned, and how
 * many of them have finished. Every number is a count the API returns.
 */
export function ScanJobsCard({ scan }: { scan: ScanDetailOut }) {
  const { progress } = scan;
  const finished = progress.total - progress.queued - progress.running;
  const tone = progress.failed > 0 ? "warn" : scan.status === "completed" ? "ok" : "info";

  const counts: [string, number][] = [
    ["Queued", progress.queued],
    ["Running", progress.running],
    ["Completed", progress.completed],
    ["Failed", progress.failed],
    ["Skipped", progress.skipped],
    ["Not assessed", progress.not_assessed],
  ];

  return (
    <Card className="mb-6">
      <CardHeader
        title="Check groups"
        description="Each hostname of the scope is checked for HTTPS, TLS, headers, cookies, content, metadata and DNS."
      />
      <CardBody className="space-y-3">
        <Progress value={finished} max={progress.total} label="Check groups finished" tone={tone} />
        <div className="flex flex-wrap gap-x-4 gap-y-1 text-xs text-ink-muted">
          <span className="text-ink">
            {finished} of {progress.total} finished
          </span>
          {counts.map(([label, value]) => (
            <span key={label}>
              {label} <span className="tabular-nums text-ink">{value}</span>
            </span>
          ))}
        </div>
      </CardBody>
      <DataTable
        columns={jobColumns}
        rows={scan.jobs}
        rowKey={(job) => job.id}
        caption="Check groups of the assessment"
        stickyHeader
      />
    </Card>
  );
}
