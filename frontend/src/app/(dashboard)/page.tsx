"use client";

import dynamic from "next/dynamic";
import Link from "next/link";
import { useState } from "react";
import { ArrowRight, RefreshCw } from "lucide-react";
import { useSession } from "@/components/providers/session-provider";
import { Badge, VerificationBadge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardBody, CardHeader } from "@/components/ui/card";
import { PageHeader } from "@/components/ui/page-header";
import { Skeleton } from "@/components/ui/skeleton";
import { AuthRequired, EmptyState, ErrorState } from "@/components/ui/states";
import { ChartFrame, LegendSwatch } from "@/components/dashboard/chart-frame";
import {
  ASSESSMENT_SERIES,
  CURRENT_SCORE_COLOR,
  POSTURE_LINE_COLOR,
  formatUtcDate,
  formatUtcDateTime,
} from "@/components/dashboard/chart-config";
import { LatestFindings } from "@/components/dashboard/latest-findings";
import { OverviewCards } from "@/components/dashboard/overview-cards";
import { RangeSelect, rangeLabel } from "@/components/dashboard/range-select";
import { RecentActivity } from "@/components/dashboard/recent-activity";
import { RiskDistribution } from "@/components/dashboard/risk-distribution";
import { useRecentAssets } from "@/hooks/use-assets";
import { useDashboard, useSummaryPoll } from "@/hooks/use-dashboard";
import { useFindings } from "@/hooks/use-findings";
import type { DashboardRange, Severity } from "@/lib/api/types";
import { assetTypeLabel, formatDate, formatDateTime, titleCase } from "@/lib/format";

const FINDINGS_PAGE_SIZE = 10;

// The two charts are the only components that use the charting library. They
// are loaded when they first render, so the library is a separate chunk.
const PostureTrendChart = dynamic(() => import("@/components/dashboard/posture-trend-chart"), {
  ssr: false,
  loading: () => <Skeleton className="h-64 w-full" />,
});
const AssessmentHistoryChart = dynamic(() => import("@/components/dashboard/assessment-history-chart"), {
  ssr: false,
  loading: () => <Skeleton className="h-64 w-full" />,
});

function ProvisionalBadge() {
  return <Badge tone="warning">Provisional</Badge>;
}

function ListSkeleton({ rows = 4 }: { rows?: number }) {
  return (
    <div className="space-y-3 px-5 py-4" aria-busy="true">
      {[0, 1, 2, 3, 4].slice(0, rows).map((row) => (
        <Skeleton key={row} className="h-10 w-full" />
      ))}
    </div>
  );
}

export default function OverviewPage() {
  const { status, me, error: sessionError, refresh: retrySession } = useSession();
  const signedIn = status === "authenticated";

  const [range, setRange] = useState<DashboardRange>("30d");
  const [severity, setSeverity] = useState<Severity | "">("");
  const [offset, setOffset] = useState(0);

  const dashboard = useDashboard(range, signedIn);
  const findings = useFindings(
    { severity, detectedInLatest: true, limit: FINDINGS_PAGE_SIZE, offset },
    signedIn,
  );
  const recentAssets = useRecentAssets(signedIn);

  // D14: the summary is polled while an assessment runs; a change in the
  // polled summary reloads the requests that were not polled.
  const polling = useSummaryPoll(dashboard.summary, () => {
    dashboard.reloadOthers();
    findings.reload();
  });

  // The manual refresh reloads the four dashboard requests at once. Its
  // spinner follows the manual refresh only, not the background poll.
  const [refreshing, setRefreshing] = useState(false);
  const refresh = async () => {
    setRefreshing(true);
    await Promise.all([dashboard.reload(), findings.reload()]);
    setRefreshing(false);
  };

  const summary = dashboard.summary.data;
  const trends = dashboard.trends.data;
  const distribution = dashboard.severity.data;
  const running = summary?.assessments.by_status.running ?? 0;

  const selectSeverity = (next: Severity | "") => {
    setSeverity(next);
    setOffset(0);
  };

  const description = me
    ? `${me.organization.name} · signed in as ${me.user.email}`
    : status === "anonymous"
      ? "Sign in to see your organization's security posture."
      : "Checking your session…";

  const header = (
    <PageHeader
      title="Overview"
      badge={signedIn ? <Badge tone="neutral">{rangeLabel(range)}</Badge> : undefined}
      description={description}
      actions={
        signedIn ? (
          <>
            <RangeSelect value={range} onChange={setRange} />
            <Button
              variant="secondary"
              icon={<RefreshCw className="h-4 w-4" />}
              onClick={refresh}
              loading={refreshing}
            >
              Refresh
            </Button>
          </>
        ) : undefined
      }
    />
  );

  if (status === "anonymous") {
    return (
      <>
        {header}
        <Card>
          <AuthRequired feature="The dashboard" />
        </Card>
      </>
    );
  }
  if (status === "error") {
    return (
      <>
        {header}
        <Card>
          <ErrorState title="Could not check your session" error={sessionError} onRetry={retrySession} />
        </Card>
      </>
    );
  }

  // The history's empty state is the API's own `in_range` count, so it waits
  // for the summary as well as for the trends.
  const historyStatus =
    dashboard.trends.status === "success" && dashboard.summary.status === "loading"
      ? "loading"
      : dashboard.trends.status;

  return (
    <>
      {header}

      {summary ? (
        <div className="mb-4 flex flex-wrap items-center gap-x-4 gap-y-1 text-xs text-ink-muted">
          <span>Last updated {formatDateTime(summary.generated_at)}</span>
          <span>
            Window {formatUtcDateTime(summary.from)} to {formatUtcDateTime(summary.to)}
          </span>
          {polling ? (
            <span className="inline-flex items-center gap-2 text-ink">
              <span className="relative flex h-2 w-2 shrink-0" aria-hidden>
                <span className="absolute inset-0 animate-ping rounded-full bg-info opacity-60 motion-reduce:animate-none" />
                <span className="relative h-2 w-2 rounded-full bg-info" />
              </span>
              {running} assessment{running === 1 ? "" : "s"} running · refreshing every 15 seconds
            </span>
          ) : null}
        </div>
      ) : null}

      {dashboard.summary.status === "error" ? (
        <Card>
          <ErrorState
            title="Could not load the dashboard summary"
            error={dashboard.summary.error}
            onRetry={dashboard.summary.reload}
          />
        </Card>
      ) : (
        <OverviewCards summary={summary} />
      )}

      <div className="mt-6 grid gap-6 lg:grid-cols-3">
        <ChartFrame
          className="min-w-0 lg:col-span-2"
          title="Security posture"
          description="The score stored with each completed assessment. It is never recalculated."
          action={trends?.posture.current.provisional ? <ProvisionalBadge /> : undefined}
          legend={
            <div className="flex flex-wrap gap-x-5 gap-y-1">
              <LegendSwatch color={POSTURE_LINE_COLOR} line>
                Score stored with the assessment
              </LegendSwatch>
              <LegendSwatch color={CURRENT_SCORE_COLOR} line dashed>
                Current provisional score
              </LegendSwatch>
            </div>
          }
          status={dashboard.trends.status}
          error={dashboard.trends.error}
          onRetry={dashboard.trends.reload}
          empty={!trends || trends.posture.points.length === 0}
          emptyTitle={
            summary?.has_assessments === false
              ? "No assessment yet"
              : "No completed assessment in this range"
          }
          emptyDescription="The trend appears once an assessment has finished."
          table={
            trends
              ? {
                  caption: "Posture score stored with each completed assessment",
                  columns: ["Finished", "Asset", "Score"],
                  rows: trends.posture.points.map((point) => [
                    formatDateTime(point.finished_at),
                    point.asset_deleted ? `${point.asset_hostname} (deleted)` : point.asset_hostname,
                    point.score,
                  ]),
                }
              : undefined
          }
        >
          {trends ? (
            <>
              <div className="mb-4 flex flex-wrap items-baseline gap-x-3 gap-y-1">
                <span className="text-[11px] font-medium uppercase tracking-wider text-ink-faint">
                  Current score
                </span>
                <span className="text-2xl font-semibold tracking-tight text-white">
                  {trends.posture.current.score}
                </span>
                {trends.posture.current.provisional ? <ProvisionalBadge /> : null}
              </div>
              <PostureTrendChart
                points={trends.posture.points}
                currentScore={trends.posture.current.score}
              />
              <p className="mt-3 text-[11px] leading-relaxed text-ink-faint">
                {trends.posture.current.formula}
              </p>
              <p className="mt-1 text-[11px] leading-relaxed text-ink-faint">
                Triage changes the current score, not the score stored with an earlier assessment.
              </p>
              {trends.posture.truncated ? (
                <p className="mt-1 text-[11px] text-ink-faint">
                  Only the most recent completed assessments are shown; older ones are omitted.
                </p>
              ) : null}
            </>
          ) : null}
        </ChartFrame>

        <Card className="min-w-0">
          <CardHeader
            title="Risk distribution"
            description="Open findings by severity, from the latest assessment of each asset."
            action={distribution?.provisional ? <ProvisionalBadge /> : undefined}
          />
          <CardBody>
            {dashboard.severity.status === "loading" || dashboard.severity.status === "idle" ? (
              <div className="space-y-3" aria-busy="true" aria-label="Loading the risk distribution">
                {[0, 1, 2, 3, 4].map((row) => (
                  <Skeleton key={row} className="h-11 w-full" />
                ))}
              </div>
            ) : dashboard.severity.status === "error" ? (
              <ErrorState
                title="Could not load the risk distribution"
                error={dashboard.severity.error}
                onRetry={dashboard.severity.reload}
              />
            ) : distribution && distribution.total > 0 ? (
              <RiskDistribution
                rows={distribution.rows}
                total={distribution.total}
                selected={severity}
                onSelect={selectSeverity}
              />
            ) : (
              <EmptyState
                title="No open risk"
                description="Open findings of the latest assessment appear here by severity."
              />
            )}
          </CardBody>
        </Card>
      </div>

      <div className="mt-6 grid gap-6 lg:grid-cols-3">
        <div className="min-w-0 space-y-6 lg:col-span-2">
          <ChartFrame
            title="Assessment history"
            description={
              trends
                ? trends.assessments.bucket === "day"
                  ? "One bar per day (UTC), by current status."
                  : "One bar per Monday-to-Sunday week (UTC), by current status."
                : "Assessments by creation time and current status."
            }
            legend={
              <div className="flex flex-wrap gap-x-5 gap-y-1">
                {ASSESSMENT_SERIES.map((series) => (
                  <LegendSwatch key={series.status} color={series.color}>
                    {series.label}
                  </LegendSwatch>
                ))}
              </div>
            }
            status={historyStatus}
            error={dashboard.trends.error}
            onRetry={dashboard.trends.reload}
            empty={summary?.assessments.in_range === 0}
            emptyTitle={
              summary?.has_assessments === false ? "No assessment yet" : "No assessment in this range"
            }
            emptyDescription="Assessments created inside the selected range appear here."
            table={
              trends
                ? {
                    caption: "Assessments by period and current status",
                    columns: ["Period start", "Queued", "Running", "Completed", "Failed", "Cancelled"],
                    rows: trends.assessments.buckets.map((bucket) => [
                      formatUtcDate(bucket.start),
                      bucket.queued,
                      bucket.running,
                      bucket.completed,
                      bucket.failed,
                      bucket.cancelled,
                    ]),
                  }
                : undefined
            }
          >
            {trends ? (
              <>
                <AssessmentHistoryChart
                  buckets={trends.assessments.buckets}
                  bucketSize={trends.assessments.bucket}
                />
                {trends.assessments.truncated ? (
                  <p className="mt-3 text-[11px] text-ink-faint">
                    Only the most recent periods are shown; older ones are omitted.
                  </p>
                ) : null}
              </>
            ) : null}
          </ChartFrame>
          <Card className="min-w-0">
            <CardHeader
              title="Recent assets"
              description="The latest additions to the asset register."
              action={
                <Link
                  href="/assets"
                  className="inline-flex items-center gap-1 text-xs text-accent-400 transition-colors hover:text-accent"
                >
                  All assets
                  <ArrowRight className="h-3.5 w-3.5" />
                </Link>
              }
            />
            <CardBody className="p-0">
              {recentAssets.status === "loading" || recentAssets.status === "idle" ? (
                <ListSkeleton rows={3} />
              ) : recentAssets.status === "error" ? (
                <ErrorState
                  title="Could not load assets"
                  error={recentAssets.error}
                  onRetry={recentAssets.reload}
                />
              ) : recentAssets.data && recentAssets.data.items.length > 0 ? (
                <ul className="divide-y divide-line">
                  {recentAssets.data.items.map((asset) => (
                    <li
                      key={asset.id}
                      className="flex items-center gap-4 px-5 py-3.5 transition-colors hover:bg-navy-700/30"
                    >
                      <div className="min-w-0 flex-1">
                        <p className="truncate text-sm font-medium text-ink">
                          <Link href={`/assets/${asset.id}`} className="transition-colors hover:text-accent-400">
                            {asset.name}
                          </Link>
                        </p>
                        <p className="truncate font-mono text-xs text-ink-muted">
                          {asset.scheme}://{asset.hostname} · {assetTypeLabel(asset.type)}
                        </p>
                      </div>
                      <span className="hidden text-xs text-ink-faint sm:block">
                        {formatDate(asset.created_at)}
                      </span>
                      <VerificationBadge status={asset.verification_status} />
                    </li>
                  ))}
                </ul>
              ) : (
                <EmptyState title="No assets yet" description="Add a hostname your organization owns." />
              )}
            </CardBody>
          </Card>
        </div>

        <Card className="min-w-0">
          <CardHeader title="Recent activity" description="The latest assessments and finding events." />
          <CardBody className="p-0">
            {dashboard.summary.status === "loading" || dashboard.summary.status === "idle" ? (
              <ListSkeleton />
            ) : dashboard.summary.status === "error" ? (
              <ErrorState
                title="Could not load the recent activity"
                error={dashboard.summary.error}
                onRetry={dashboard.summary.reload}
              />
            ) : summary && summary.recent_activity.length > 0 ? (
              <RecentActivity items={summary.recent_activity} />
            ) : (
              <EmptyState
                title="No activity yet"
                description="Assessments and finding events appear here as they happen."
              />
            )}
          </CardBody>
        </Card>
      </div>

      <div className="mt-6">
        <Card className="min-w-0">
          <CardHeader
            title="Latest findings"
            description="Findings detected in the latest assessment of each asset."
            action={
              <div className="flex flex-wrap items-center gap-2">
                {severity ? (
                  <Button variant="ghost" size="sm" onClick={() => selectSeverity("")}>
                    Clear filter: {titleCase(severity)}
                  </Button>
                ) : null}
                {/* The catalog keeps the filter of this table (WP10, D10). */}
                <Link
                  href={`/vulnerabilities?detected_in_latest=true${severity ? `&severity=${severity}` : ""}`}
                  className="inline-flex items-center gap-1 text-xs text-accent-400 transition-colors hover:text-accent"
                >
                  See all
                  <ArrowRight className="h-3.5 w-3.5" />
                </Link>
              </div>
            }
          />
          <CardBody className="p-0">
            <LatestFindings
              state={findings}
              severity={severity}
              onClearSeverity={() => selectSeverity("")}
              offset={offset}
              onOffsetChange={setOffset}
              pageSize={FINDINGS_PAGE_SIZE}
            />
          </CardBody>
        </Card>
      </div>
    </>
  );
}
