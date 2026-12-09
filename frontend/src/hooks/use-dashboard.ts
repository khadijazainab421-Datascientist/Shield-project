"use client";

import { useCallback, useEffect, useRef } from "react";
import { dashboardApi } from "@/lib/api/dashboard";
import type {
  DashboardRange,
  DashboardSummaryOut,
  DashboardTrendsOut,
  SeverityDistributionOut,
} from "@/lib/api/types";
import { useAsync, type AsyncState } from "./use-async";

/** How often the summary is polled while an assessment is running (D14). */
export const POLL_INTERVAL_MS = 15_000;

type Reloadable<T> = AsyncState<T> & { reload: () => Promise<void> };

export interface DashboardState {
  summary: Reloadable<DashboardSummaryOut>;
  trends: Reloadable<DashboardTrendsOut>;
  severity: Reloadable<SeverityDistributionOut>;
  /** Reloads the three dashboard requests at once; resolves when all three have answered. */
  reload: () => Promise<void>;
  /** Reloads the trends and the severity distribution, but not the summary. */
  reloadOthers: () => Promise<void>;
}

/**
 * The three dashboard requests. The summary and the trends follow the range;
 * the severity distribution is a current-state number and takes no parameter.
 * A reload keeps the data on screen, so a refresh does not flash skeletons.
 */
export function useDashboard(range: DashboardRange, enabled: boolean): DashboardState {
  const summary = useAsync<DashboardSummaryOut>(
    (signal) => dashboardApi.summary(range, signal),
    [range],
    enabled,
    { keepPreviousData: true },
  );
  const trends = useAsync<DashboardTrendsOut>(
    (signal) => dashboardApi.trends(range, signal),
    [range],
    enabled,
    { keepPreviousData: true },
  );
  const severity = useAsync<SeverityDistributionOut>(
    (signal) => dashboardApi.severityDistribution(signal),
    [],
    enabled,
    { keepPreviousData: true },
  );

  const { reload: reloadSummary } = summary;
  const { reload: reloadTrends } = trends;
  const { reload: reloadSeverity } = severity;

  const reload = useCallback(
    async () => {
      await Promise.all([reloadSummary(), reloadTrends(), reloadSeverity()]);
    },
    [reloadSummary, reloadTrends, reloadSeverity],
  );

  const reloadOthers = useCallback(async () => {
    await Promise.all([reloadTrends(), reloadSeverity()]);
  }, [reloadTrends, reloadSeverity]);

  return { summary, trends, severity, reload, reloadOthers };
}

/** What a poll compares: everything but the three fields that change on every answer. */
function comparable(summary: DashboardSummaryOut): string {
  return JSON.stringify({
    range: summary.range,
    has_assessments: summary.has_assessments,
    assets: summary.assets,
    assessments: summary.assessments,
    findings: summary.findings,
    recent_activity: summary.recent_activity,
  });
}

/**
 * The 15-second poll of the summary while an assessment is running (D14).
 *
 * One timer, armed only while the latest summary says an assessment is
 * running. A tick is skipped while a request is in flight, so requests never
 * overlap. When a polled summary differs from the one on screen in anything
 * but `generated_at`, `from`, and `to`, `onChange` reloads the requests that
 * were not polled. The timer is cleared when no assessment is running, when a
 * poll fails (the summary then shows its error state and nothing retries on
 * its own), and when the page is left.
 *
 * Returns whether the timer is armed.
 */
export function useSummaryPoll(summary: Reloadable<DashboardSummaryOut>, onChange: () => void): boolean {
  const { data, status, refreshing, reload } = summary;
  const running = data?.assessments.by_status.running ?? 0;
  const inFlight = status === "loading" || refreshing;
  const latest = useRef({ inFlight, onChange });
  useEffect(() => {
    latest.current = { inFlight, onChange };
  });

  // The latest summary the page has shown, whatever asked for it, and whether
  // the answer on screen is the one a poll tick asked for.
  const seen = useRef<DashboardSummaryOut | null>(null);
  const polled = useRef(false);

  useEffect(() => {
    if (status !== "success" || !data) {
      // A new request replaced the answer, or it failed: there is nothing to compare.
      if (status !== "success") polled.current = false;
      return;
    }
    const previous = seen.current;
    const fromPoll = polled.current;
    polled.current = false;
    seen.current = data;
    if (fromPoll && previous && comparable(previous) !== comparable(data)) {
      latest.current.onChange();
    }
  }, [status, data]);

  useEffect(() => {
    if (running <= 0) return;
    const timer = window.setInterval(() => {
      if (latest.current.inFlight) return;
      polled.current = true;
      reload();
    }, POLL_INTERVAL_MS);
    return () => window.clearInterval(timer);
  }, [running, reload]);

  return running > 0;
}
