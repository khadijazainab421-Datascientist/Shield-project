"use client";

import { useEffect, useRef } from "react";
import { reportsApi } from "@/lib/api/reports";
import { scansApi } from "@/lib/api/scans";
import type { Page, ReportOut, ReportStatus, ScanOut } from "@/lib/api/types";
import { useAsync, type AsyncState } from "./use-async";

/** How often a report that is queued or generating is polled. */
export const REPORT_POLL_INTERVAL_MS = 5_000;

/** The number of completed assessments the request dialog offers. */
const COMPLETED_SCANS_LIMIT = 50;

export interface ReportFilters {
  status: ReportStatus | "";
  limit: number;
  offset: number;
}

/** The page of reports the table shows, newest first. */
export function useReports(filters: ReportFilters, enabled: boolean) {
  return useAsync<Page<ReportOut>>(
    (signal) =>
      reportsApi.list({
        status: filters.status,
        limit: filters.limit,
        offset: filters.offset,
        signal,
      }),
    [filters.status, filters.limit, filters.offset],
    enabled,
    { keepPreviousData: true },
  );
}

/** One report, read again while it is queued or generating. */
export function useReport(reportId: string, enabled: boolean) {
  return useAsync<ReportOut>(
    (signal) => reportsApi.get(reportId, signal),
    [reportId],
    enabled,
    { keepPreviousData: true },
  );
}

/** The completed assessments a report can be requested for. */
export function useCompletedScans(enabled: boolean) {
  return useAsync<Page<ScanOut>>(
    (signal) => scansApi.list({ status: "completed", limit: COMPLETED_SCANS_LIMIT, offset: 0, signal }),
    [],
    enabled,
  );
}

/** Whether a report is still being worked on. */
export function isPending(report: ReportOut): boolean {
  return report.status === "queued" || report.status === "generating";
}

type Pollable = Pick<AsyncState<unknown>, "status" | "refreshing"> & { reload: () => Promise<void> };

/**
 * Polls a request while one of its reports is queued or generating.
 *
 * One timer, armed only while such a report is on screen. A tick is skipped
 * while a request is in flight, so requests never overlap. The timer is
 * cleared when nothing is pending, when a poll fails (the request then shows
 * its error and nothing retries on its own), and when the page is left.
 *
 * Returns whether the timer is armed.
 */
export function usePendingReportsPoll(state: Pollable, pending: boolean): boolean {
  const { status, refreshing, reload } = state;
  const inFlight = status === "loading" || refreshing;
  const latest = useRef(inFlight);
  useEffect(() => {
    latest.current = inFlight;
  });

  useEffect(() => {
    if (!pending) return;
    const timer = window.setInterval(() => {
      if (latest.current) return;
      void reload();
    }, REPORT_POLL_INTERVAL_MS);
    return () => window.clearInterval(timer);
  }, [pending, reload]);

  return pending;
}
