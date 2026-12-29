"use client";

import { useState } from "react";
import Link from "next/link";
import { useRouter } from "next/navigation";
import { ArrowLeft, FileText, RefreshCw, XCircle } from "lucide-react";
import { FindingTable } from "@/components/findings/finding-table";
import { RequestReportDialog } from "@/components/reports/request-report-dialog";
import { ScanJobsCard } from "@/components/scans/scan-jobs";
import { ScanObservationsCard } from "@/components/scans/scan-observations";
import { ScanHostsCard, ScanResultCard } from "@/components/scans/scan-result";
import { useSession } from "@/components/providers/session-provider";
import { useToast } from "@/components/providers/toast-provider";
import { Badge, ScanStatusBadge } from "@/components/ui/badge";
import { Breadcrumb } from "@/components/ui/breadcrumb";
import { Button } from "@/components/ui/button";
import { ButtonLink } from "@/components/ui/button-link";
import { Card, CardBody, CardHeader } from "@/components/ui/card";
import { DescriptionList, DescriptionRow } from "@/components/ui/description-list";
import { Dialog } from "@/components/ui/dialog";
import { PageHeader } from "@/components/ui/page-header";
import { Pagination } from "@/components/ui/pagination";
import { PollingNotice } from "@/components/ui/polling-notice";
import { Skeleton } from "@/components/ui/skeleton";
import { AuthRequired, EmptyState, ErrorState } from "@/components/ui/states";
import { useAsset } from "@/hooks/use-assets";
import { usePoll } from "@/hooks/use-poll";
import { isActiveScan, useScan, useScanFindings } from "@/hooks/use-scans";
import { scansApi } from "@/lib/api/scans";
import { ApiError } from "@/lib/api/client";
import type { AssetOut, ScanDetailOut } from "@/lib/api/types";
import { formatDateTime, shortId } from "@/lib/format";
import { scanErrorText } from "@/lib/labels";
import { notFoundError } from "@/lib/not-found";
import { readStoredSummary } from "@/lib/scan-summary";
import { PAGE_SORT_NOTE } from "@/lib/table";

const FINDINGS_PAGE_SIZE = 20;

/** The facts of the assessment, as the API returns them. */
function ScanDetailsCard({ scan, viewerId }: { scan: ScanDetailOut; viewerId: string | null }) {
  const requestedBy =
    scan.requested_by_user_id === null
      ? "not recorded"
      : scan.requested_by_user_id === viewerId
        ? "you"
        : "another member of your organization";
  return (
    <Card className="mb-6">
      <CardHeader title="Details" />
      <CardBody>
        <DescriptionList>
          <DescriptionRow label="Status">
            <div className="flex flex-wrap items-center gap-2">
              <ScanStatusBadge status={scan.status} />
              {scan.cancel_requested_at && scan.status === "running" ? (
                <Badge tone="warning">Cancellation requested</Badge>
              ) : null}
            </div>
            {scan.status === "failed" ? (
              <p className="mt-1.5 text-xs leading-relaxed text-ink-muted">{scanErrorText(scan.error)}</p>
            ) : null}
          </DescriptionRow>
          <DescriptionRow label="Scope">
            <ul className="space-y-1">
              {scan.scope.map((entry) => (
                <li key={entry.asset_id} className="flex flex-wrap items-center gap-2">
                  <Link
                    href={`/assets/${entry.asset_id}`}
                    className="font-mono text-xs text-ink transition-colors hover:text-accent-400"
                  >
                    {entry.hostname}
                  </Link>
                  <Badge tone={entry.role === "primary" ? "accent" : "neutral"}>
                    {entry.role === "primary" ? "Primary" : "Additional"}
                  </Badge>
                </li>
              ))}
            </ul>
          </DescriptionRow>
          <DescriptionRow label="Requested">
            {formatDateTime(scan.created_at)} · {requestedBy}
          </DescriptionRow>
          <DescriptionRow label="Started">{formatDateTime(scan.started_at)}</DescriptionRow>
          <DescriptionRow label="Finished">{formatDateTime(scan.finished_at)}</DescriptionRow>
          {scan.cancel_requested_at ? (
            <DescriptionRow label="Cancellation">{formatDateTime(scan.cancel_requested_at)}</DescriptionRow>
          ) : null}
        </DescriptionList>
      </CardBody>
    </Card>
  );
}

/**
 * `/website-scans/[id]`: one assessment with its scope, the progress of its
 * check groups, what it recorded, and the findings whose most recent
 * observation it is. The page follows the assessment while it is queued or
 * running.
 */
export function ScanDetailView({ scanId }: { scanId: string }) {
  const router = useRouter();
  const toast = useToast();
  const { status, can, me } = useSession();
  const signedIn = status === "authenticated";
  const canCancel = can("scan.cancel");
  const canRequestReport = can("report.create");

  const [reportOpen, setReportOpen] = useState(false);

  const scan = useScan(scanId, signedIn);
  const data = scan.data;
  const active = data !== null && isActiveScan(data);
  const polling = usePoll(scan, signedIn && active);
  // The asset is read only to name it in the report dialog, so it is read
  // only when that dialog is opened. A scan whose asset was deleted then
  // leaves the page free of a request that could only answer 404.
  const asset = useAsset(data?.asset_id ?? "", signedIn && data !== null && reportOpen);

  const [offset, setOffset] = useState(0);
  const findings = useScanFindings(scanId, { limit: FINDINGS_PAGE_SIZE, offset }, active, signedIn && data !== null);

  const [cancelOpen, setCancelOpen] = useState(false);
  const [cancelling, setCancelling] = useState(false);
  const [cancelError, setCancelError] = useState<string | null>(null);

  const notFound = scan.error instanceof ApiError && scan.error.status === 404;
  const summary = data ? readStoredSummary(data.summary) : null;
  const cancellable = data !== null && active && data.cancel_requested_at === null;
  const hostnames = data?.scope.map((entry) => entry.hostname) ?? [];

  const cancel = async () => {
    setCancelling(true);
    setCancelError(null);
    try {
      await scansApi.cancel(scanId);
      await scan.reload();
      setCancelOpen(false);
      toast.push({
        tone: "info",
        title: data?.status === "queued" ? "Assessment cancelled" : "Cancellation requested",
        description: "Nothing the assessment has seen is stored.",
      });
    } catch (cause) {
      setCancelError(cause instanceof ApiError ? cause.message : "An unexpected error occurred.");
    } finally {
      setCancelling(false);
    }
  };

  const header = (
    <>
      <Breadcrumb items={[{ label: "Website Scans", href: "/website-scans" }, { label: shortId(scanId) }]} />
      <PageHeader
        title={hostnames[0] ?? "Assessment"}
        badge={data ? <ScanStatusBadge status={data.status} /> : <Badge tone="neutral">{shortId(scanId)}</Badge>}
        description={
          data
            ? `Assessment ${shortId(scanId)}${hostnames.length > 1 ? ` and ${hostnames.length - 1} more hostnames` : ""} · requested ${formatDateTime(data.created_at)}`
            : `Assessment ${shortId(scanId)}`
        }
        actions={
          signedIn ? (
            <>
              <ButtonLink href="/website-scans" variant="ghost">
                <ArrowLeft className="h-4 w-4" />
                All assessments
              </ButtonLink>
              <Button
                variant="secondary"
                icon={<RefreshCw className="h-4 w-4" />}
                onClick={scan.reload}
                loading={scan.refreshing}
                disabled={scan.status === "loading"}
              >
                Refresh
              </Button>
              {cancellable && canCancel ? (
                <Button variant="danger" icon={<XCircle className="h-4 w-4" />} onClick={() => setCancelOpen(true)}>
                  Cancel assessment
                </Button>
              ) : null}
              {data?.status === "completed" && canRequestReport ? (
                <Button icon={<FileText className="h-4 w-4" />} onClick={() => setReportOpen(true)}>
                  Request report
                </Button>
              ) : null}
            </>
          ) : undefined
        }
      />
    </>
  );

  if (!signedIn) {
    return (
      <>
        {header}
        <Card>
          <AuthRequired feature="Assessments" />
        </Card>
      </>
    );
  }

  if (scan.status === "error") {
    return (
      <>
        {header}
        <Card>
          <ErrorState
            title={notFound ? "Assessment not found" : "The assessment could not be loaded"}
            error={notFound ? notFoundError("assessment") : scan.error}
            onRetry={notFound ? undefined : scan.reload}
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
          <CardBody className="space-y-3" aria-busy="true" aria-label="Loading the assessment">
            {[0, 1, 2, 3, 4, 5].map((row) => (
              <Skeleton key={row} className="h-6 w-full" />
            ))}
          </CardBody>
        </Card>
      </>
    );
  }

  const findingPage = findings.data;
  const assets = new Map<string, AssetOut>();
  if (asset.data) assets.set(asset.data.id, asset.data);

  return (
    <>
      {header}

      {polling ? <PollingNotice>The assessment is in progress</PollingNotice> : null}
      {cancelError ? (
        <p className="mb-4 text-xs text-danger" role="alert">
          {cancelError}
        </p>
      ) : null}

      <ScanDetailsCard scan={data} viewerId={me?.user.id ?? null} />

      {active ? <ScanJobsCard scan={data} /> : null}
      {summary ? <ScanResultCard summary={summary} /> : null}

      <Card className="mb-6">
        <CardHeader
          title="Findings"
          description="The findings whose most recent observation is this assessment. A finding that a later assessment of the same asset did not detect is not listed here."
        />
        {findings.status === "error" ? (
          <ErrorState title="The findings could not be loaded" error={findings.error} onRetry={findings.reload} />
        ) : findings.status === "loading" || findings.status === "idle" ? (
          <FindingTable findings={[]} loading caption="Findings of the assessment" />
        ) : findingPage && findingPage.total === 0 ? (
          <EmptyState
            title="No findings"
            description={
              active
                ? "Nothing is stored until the assessment finishes."
                : "This assessment recorded no finding that is still current for its assets."
            }
          />
        ) : (
          <FindingTable findings={findingPage?.items ?? []} caption="Findings of the assessment" sortNote={PAGE_SORT_NOTE} />
        )}
        {findingPage && findingPage.total > 0 ? (
          <Pagination
            offset={offset}
            limit={FINDINGS_PAGE_SIZE}
            total={findingPage.total}
            count={findingPage.items.length}
            onOffsetChange={setOffset}
          />
        ) : null}
      </Card>

      {summary ? <ScanHostsCard hosts={summary.hosts} /> : null}
      {!active ? <ScanJobsCard scan={data} /> : null}
      <ScanObservationsCard observations={data.observations} />

      <Dialog
        open={cancelOpen}
        onClose={() => setCancelOpen(false)}
        title="Cancel this assessment?"
        description="A queued assessment is cancelled at once. A running assessment stops between two check groups. Nothing it has seen is stored."
      >
        {cancelError ? (
          <p className="text-xs text-danger" role="alert">
            {cancelError}
          </p>
        ) : null}
        <div className="mt-5 flex justify-end gap-2">
          <Button variant="ghost" onClick={() => setCancelOpen(false)}>
            Keep it running
          </Button>
          <Button variant="danger" onClick={cancel} loading={cancelling}>
            Cancel assessment
          </Button>
        </div>
      </Dialog>

      {reportOpen ? (
        <RequestReportDialog
          open
          onClose={() => setReportOpen(false)}
          onRequested={() => router.push("/reports")}
          scans={[data]}
          assets={assets}
          loading={false}
          error={null}
          onRetry={scan.reload}
          initialScanId={data.id}
        />
      ) : null}
    </>
  );
}
