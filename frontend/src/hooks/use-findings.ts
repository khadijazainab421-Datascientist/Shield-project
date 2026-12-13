"use client";

import { findingsApi } from "@/lib/api/findings";
import type { CatalogFilters } from "@/lib/finding-filters";
import type {
  FindingCountsOut,
  FindingEventOut,
  FindingOut,
  FindingSummaryOut,
  Page,
  Severity,
} from "@/lib/api/types";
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

export type { CatalogFilters };

/** The page of findings the catalog shows. */
export function useFindingCatalog(filters: CatalogFilters, enabled: boolean) {
  return useAsync<Page<FindingSummaryOut>>(
    (signal) =>
      findingsApi.list({
        severity: filters.severity,
        triage_status: filters.triageStatus,
        asset_id: filters.assetId,
        detected_in_latest: filters.detectedInLatest === "" ? undefined : filters.detectedInLatest === "true",
        rule_id: filters.ruleId.trim() || undefined,
        limit: filters.limit,
        offset: filters.offset,
        signal,
      }),
    [
      filters.severity,
      filters.triageStatus,
      filters.assetId,
      filters.detectedInLatest,
      filters.ruleId,
      filters.limit,
      filters.offset,
    ],
    enabled,
    { keepPreviousData: true },
  );
}

/** One finding with its evidence, its rule texts, and its triage state. */
export function useFinding(findingId: string, enabled: boolean) {
  return useAsync<FindingOut>((signal) => findingsApi.get(findingId, signal), [findingId], enabled, {
    keepPreviousData: true,
  });
}

/** The triage and evidence history of one finding, newest first. */
export function useFindingEvents(findingId: string, page: { limit: number; offset: number }, enabled: boolean) {
  return useAsync<Page<FindingEventOut>>(
    (signal) => findingsApi.events(findingId, { limit: page.limit, offset: page.offset }, signal),
    [findingId, page.limit, page.offset],
    enabled,
    { keepPreviousData: true },
  );
}

/** The organization's current counts and provisional score. */
export function useFindingSummary(assetId: string, enabled: boolean) {
  return useAsync<FindingCountsOut>((signal) => findingsApi.summary(assetId || undefined, signal), [assetId], enabled);
}
