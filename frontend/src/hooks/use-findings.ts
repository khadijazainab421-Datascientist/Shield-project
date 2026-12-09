"use client";

import { findingsApi } from "@/lib/api/findings";
import type { FindingSummaryOut, Page, Severity } from "@/lib/api/types";
import { useAsync } from "./use-async";

export interface FindingFilters {
  severity: Severity | "";
  /** Only the findings detected in the latest assessment of their asset. */
  detectedInLatest: boolean;
  limit: number;
  offset: number;
}

/** The page of findings the dashboard's table shows. */
export function useFindings(filters: FindingFilters, enabled: boolean) {
  return useAsync<Page<FindingSummaryOut>>(
    (signal) =>
      findingsApi.list({
        severity: filters.severity,
        detected_in_latest: filters.detectedInLatest,
        limit: filters.limit,
        offset: filters.offset,
        signal,
      }),
    [filters.severity, filters.detectedInLatest, filters.limit, filters.offset],
    enabled,
    { keepPreviousData: true },
  );
}
