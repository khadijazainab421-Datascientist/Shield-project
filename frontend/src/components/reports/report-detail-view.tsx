"use client";

import { useMemo, type ReactNode } from "react";
import { ArrowLeft, RefreshCw } from "lucide-react";
import { useSession } from "@/components/providers/session-provider";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { ButtonLink } from "@/components/ui/button-link";
import { Card, CardBody, CardHeader } from "@/components/ui/card";
import { PageHeader } from "@/components/ui/page-header";
import { Skeleton } from "@/components/ui/skeleton";
import { AuthRequired, ErrorState } from "@/components/ui/states";
import { useAssets } from "@/hooks/use-assets";
import {
  REPORT_POLL_INTERVAL_MS,
  isPending,
  usePendingReportsPoll,
  useReport,
} from "@/hooks/use-reports";
import { ApiError } from "@/lib/api/client";
import { formatBytes, formatDateTime, shortId } from "@/lib/format";
import { DownloadButton } from "./download-button";
import { assetLabel, reportErrorText } from "./report-labels";
import { ReportStatusBadge } from "./report-status-badge";

/** The asset register is read for the hostname behind the report. */
const ASSET_LOOKUP_SIZE = 100;

const NOT_FOUND = new ApiError(404, {
  error: {
    code: "not_found",
    message: "This report does not exist, or it belongs to another organization.",
  },
});

function Detail({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="grid gap-1 border-b border-line py-3 last:border-b-0 sm:grid-cols-[10rem_1fr] sm:gap-4">
      <dt className="text-xs font-medium uppercase tracking-wider text-ink-faint">{label}</dt>
      <dd className="min-w-0 text-sm text-ink">{children}</dd>
    </div>
  );
}

export function ReportDetailView({ reportId }: { reportId: string }) {
  const { status, can, me } = useSession();
  const signedIn = status === "authenticated";
  const canDownload = can("report.download");

  const report = useReport(reportId, signedIn);
  const data = report.data;
  const polling = usePendingReportsPoll(report, data !== null && isPending(data));

  const assets = useAssets(
    { search: "", type: "", status: "", limit: ASSET_LOOKUP_SIZE, offset: 0 },
    signedIn,
  );
  const assetIndex = useMemo(
    () => new Map((assets.data?.items ?? []).map((asset) => [asset.id, asset])),
    [assets.data],
  );

  const notFound = report.error instanceof ApiError && report.error.status === 404;

  const header = (
    <PageHeader
      title="Report"
      badge={<Badge tone="neutral">{shortId(reportId)}</Badge>}
      description="One assessment, as it was when the report was generated."
      actions={
        signedIn ? (
          <>
            <ButtonLink href="/reports" variant="ghost">
              <ArrowLeft className="h-4 w-4" />
              All reports
            </ButtonLink>
            <Button
              variant="secondary"
              icon={<RefreshCw className="h-4 w-4" />}
              onClick={report.reload}
              loading={report.refreshing}
            >
              Refresh
            </Button>
            {data?.status === "ready" && canDownload ? (
              <DownloadButton report={data} onRefused={report.reload} size="md" />
            ) : null}
          </>
        ) : undefined
      }
    />
  );

  if (!signedIn) {
    return (
      <>
        {header}
        <Card>
          <AuthRequired feature="Reports" />
        </Card>
      </>
    );
  }

  if (report.status === "error") {
    return (
      <>
        {header}
        <Card>
          <ErrorState
            title={notFound ? "Report not found" : "The report could not be loaded"}
            error={notFound ? NOT_FOUND : report.error}
            onRetry={notFound ? undefined : report.reload}
          />
        </Card>
      </>
    );
  }

  if (!data) {
    return (
      <>
        {header}
        <Card>
          <CardBody className="space-y-3" aria-busy="true" aria-label="Loading the report">
            {[0, 1, 2, 3, 4, 5].map((row) => (
              <Skeleton key={row} className="h-6 w-full" />
            ))}
          </CardBody>
        </Card>
      </>
    );
  }

  const reason = reportErrorText(data.error);
  const requestedBy =
    data.requested_by_user_id === null
      ? "not recorded"
      : data.requested_by_user_id === me?.user.id
        ? "you"
        : "another member of your organization";

  return (
    <>
      {header}

      {polling ? (
        <p className="mb-4 inline-flex items-center gap-2 text-xs text-ink">
          <span className="relative flex h-2 w-2 shrink-0" aria-hidden>
            <span className="absolute inset-0 animate-ping rounded-full bg-info opacity-60 motion-reduce:animate-none" />
            <span className="relative h-2 w-2 rounded-full bg-info" />
          </span>
          The report is being generated · refreshing every {REPORT_POLL_INTERVAL_MS / 1000} seconds
        </p>
      ) : null}

      <Card>
        <CardHeader
          title="Details"
          description="The file itself is downloaded through this page and is never shown here."
        />
        <CardBody>
          <dl>
            <Detail label="Status">
              <ReportStatusBadge status={data.status} />
              {reason ? (
                <p className="mt-1.5 text-xs leading-relaxed text-ink-muted">{reason}</p>
              ) : null}
            </Detail>
            <Detail label="Asset">{assetLabel(data.asset_id, assetIndex)}</Detail>
            <Detail label="Assessment">
              <span className="font-mono text-xs">{data.scan_id}</span>
            </Detail>
            <Detail label="Requested">
              {formatDateTime(data.created_at)} · {requestedBy}
            </Detail>
            <Detail label="Generated">{formatDateTime(data.generated_at)}</Detail>
            <Detail label="Size">
              {data.status === "ready" ? formatBytes(data.size_bytes) : "—"}
            </Detail>
            <Detail label="SHA-256">
              {data.sha256 ? (
                <span className="break-all font-mono text-xs">{data.sha256}</span>
              ) : (
                "—"
              )}
            </Detail>
            <Detail label="Retention">{formatDateTime(data.retention_until)}</Detail>
            <Detail label="Generator">
              {data.generator === "reportlab" ? "ReportLab" : data.generator}
            </Detail>
          </dl>
        </CardBody>
      </Card>
    </>
  );
}
