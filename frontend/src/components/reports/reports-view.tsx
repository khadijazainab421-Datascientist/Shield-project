"use client";

import { useMemo, useState } from "react";
import { FilePlus2, RefreshCw } from "lucide-react";
import { useSession } from "@/components/providers/session-provider";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { Select } from "@/components/ui/input";
import { PageHeader } from "@/components/ui/page-header";
import { AuthRequired, EmptyState, ErrorState } from "@/components/ui/states";
import { useAssets } from "@/hooks/use-assets";
import {
  REPORT_POLL_INTERVAL_MS,
  isPending,
  useCompletedScans,
  usePendingReportsPoll,
  useReports,
} from "@/hooks/use-reports";
import type { ReportStatus } from "@/lib/api/types";
import { ReportTable } from "./report-table";
import { RequestReportDialog } from "./request-report-dialog";

const PAGE_SIZE = 20;
/** The asset register is read for the hostnames behind the rows. */
const ASSET_LOOKUP_SIZE = 100;

export function ReportsView() {
  const { status, can } = useSession();
  const signedIn = status === "authenticated";
  const canCreate = can("report.create");
  const canDownload = can("report.download");

  const [reportStatus, setReportStatus] = useState<ReportStatus | "">("");
  const [offset, setOffset] = useState(0);
  const [requestOpen, setRequestOpen] = useState(false);

  const reports = useReports({ status: reportStatus, limit: PAGE_SIZE, offset }, signedIn);
  const page = reports.data;
  const polling = usePendingReportsPoll(reports, page?.items.some(isPending) ?? false);

  // A report carries the asset id only; the register on screen names it.
  const assets = useAssets(
    { search: "", type: "", status: "", limit: ASSET_LOOKUP_SIZE, offset: 0 },
    signedIn,
  );
  const assetIndex = useMemo(
    () => new Map((assets.data?.items ?? []).map((asset) => [asset.id, asset])),
    [assets.data],
  );

  // The assessments the dialog offers are read while it is open only.
  const scans = useCompletedScans(signedIn && requestOpen);

  const requested = () => {
    // The new report is queued: show it whatever the status filter was.
    setReportStatus("");
    setOffset(0);
    void reports.reload();
  };

  return (
    <>
      <PageHeader
        title="Reports"
        description="PDF reports of completed assessments, generated in the background and stored privately. A report is not a penetration test, and its posture score is provisional."
        actions={
          signedIn ? (
            <>
              <Button
                variant="secondary"
                icon={<RefreshCw className="h-4 w-4" />}
                onClick={reports.reload}
                loading={reports.refreshing}
              >
                Refresh
              </Button>
              <Button
                icon={<FilePlus2 className="h-4 w-4" />}
                onClick={() => setRequestOpen(true)}
                disabled={!canCreate}
                title={canCreate ? undefined : "Your role cannot request reports"}
              >
                Request report
              </Button>
            </>
          ) : undefined
        }
      />

      {!signedIn ? (
        <Card>
          <AuthRequired feature="Reports" />
        </Card>
      ) : (
        <>
          <div className="mb-4 flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
            <Select
              value={reportStatus}
              onChange={(event) => {
                setReportStatus(event.target.value as ReportStatus | "");
                setOffset(0);
              }}
              aria-label="Filter by status"
              className="sm:w-48"
            >
              <option value="">All statuses</option>
              <option value="queued">Queued</option>
              <option value="generating">Generating</option>
              <option value="ready">Ready</option>
              <option value="failed">Failed</option>
              <option value="missing">File missing</option>
            </Select>
            {polling ? (
              <span className="inline-flex items-center gap-2 text-xs text-ink">
                <span className="relative flex h-2 w-2 shrink-0" aria-hidden>
                  <span className="absolute inset-0 animate-ping rounded-full bg-info opacity-60 motion-reduce:animate-none" />
                  <span className="relative h-2 w-2 rounded-full bg-info" />
                </span>
                A report is being generated · refreshing every {REPORT_POLL_INTERVAL_MS / 1000}{" "}
                seconds
              </span>
            ) : null}
          </div>

          <Card>
            {reports.status === "error" ? (
              <ErrorState
                title="The reports could not be loaded"
                error={reports.error}
                onRetry={reports.reload}
              />
            ) : reports.status === "loading" || reports.status === "idle" ? (
              <ReportTable
                reports={[]}
                assets={assetIndex}
                loading
                canDownload={false}
                onDownloadRefused={() => undefined}
              />
            ) : page && page.items.length === 0 ? (
              <EmptyState
                title={reportStatus ? "No reports match this status" : "No reports yet"}
                description={
                  reportStatus
                    ? "Try another status, or show every report."
                    : "Request a report of a completed assessment. It is generated in the background and appears here when it is ready."
                }
                action={
                  reportStatus ? (
                    <Button
                      variant="secondary"
                      size="sm"
                      onClick={() => {
                        setReportStatus("");
                        setOffset(0);
                      }}
                    >
                      Show every report
                    </Button>
                  ) : canCreate ? (
                    <Button
                      size="sm"
                      icon={<FilePlus2 className="h-4 w-4" />}
                      onClick={() => setRequestOpen(true)}
                    >
                      Request report
                    </Button>
                  ) : undefined
                }
              />
            ) : (
              <ReportTable
                reports={page?.items ?? []}
                assets={assetIndex}
                loading={false}
                canDownload={canDownload}
                onDownloadRefused={reports.reload}
              />
            )}

            {page && page.total > 0 ? (
              <div className="flex items-center justify-between border-t border-line px-5 py-3 text-xs text-ink-muted">
                <span>
                  Showing {page.offset + 1}–{page.offset + page.items.length} of {page.total}
                </span>
                <div className="flex gap-2">
                  <Button
                    variant="secondary"
                    size="sm"
                    disabled={offset === 0}
                    onClick={() => setOffset(Math.max(0, offset - PAGE_SIZE))}
                  >
                    Previous
                  </Button>
                  <Button
                    variant="secondary"
                    size="sm"
                    disabled={offset + PAGE_SIZE >= page.total}
                    onClick={() => setOffset(offset + PAGE_SIZE)}
                  >
                    Next
                  </Button>
                </div>
              </div>
            ) : null}
          </Card>
        </>
      )}

      <RequestReportDialog
        open={requestOpen}
        onClose={() => setRequestOpen(false)}
        onRequested={requested}
        scans={scans.data?.items ?? []}
        assets={assetIndex}
        loading={scans.status === "loading" || scans.status === "idle"}
        error={scans.status === "error" ? scans.error : null}
        onRetry={scans.reload}
      />
    </>
  );
}
