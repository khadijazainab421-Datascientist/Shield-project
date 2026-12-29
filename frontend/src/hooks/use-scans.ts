"use client";

import { scansApi } from "@/lib/api/scans";
import type { FindingSummaryOut, Page, ScanDetailOut, ScanOut, ScanStatus } from "@/lib/api/types";
import { useAsync } from "./use-async";

export interface ScanFilters {
  status: ScanStatus | "";
  assetId: string;
  limit: number;
  offset: number;
}

export interface PagePosition {
  limit: number;
  offset: number;
}

/** One page of the organization's assessments, newest first. */
export function useScans(filters: ScanFilters, enabled: boolean) {
  return useAsync<Page<ScanOut>>(
    (signal) =>
      scansApi.list({
        status: filters.status,
        asset_id: filters.assetId,
        limit: filters.limit,
        offset: filters.offset,
        signal,
      }),
    [filters.status, filters.assetId, filters.limit, filters.offset],
    enabled,
    { keepPreviousData: true },
  );
}

/** One assessment with its scope, its check groups, and their progress. */
export function useScan(scanId: string, enabled: boolean) {
  return useAsync<ScanDetailOut>((signal) => scansApi.get(scanId, signal), [scanId], enabled, {
    keepPreviousData: true,
  });
}

/** The findings whose most recent observation is the assessment. */
export function useScanFindings(scanId: string, page: PagePosition, active: boolean, enabled: boolean) {
  return useAsync<Page<FindingSummaryOut>>(
    (signal) => scansApi.findings(scanId, { limit: page.limit, offset: page.offset }, signal),
    // The worker stores the findings when the assessment ends, so a list that
    // was read while it was active is read again at that point.
    [scanId, page.limit, page.offset, active],
    enabled,
    { keepPreviousData: true },
  );
}

/** Every assessment whose approved scope contains the asset. */
export function useAssetScans(assetId: string, page: PagePosition, enabled: boolean) {
  return useAsync<Page<ScanOut>>(
    (signal) => scansApi.listForAsset(assetId, { limit: page.limit, offset: page.offset }, signal),
    [assetId, page.limit, page.offset],
    enabled,
    { keepPreviousData: true },
  );
}

/** Whether an assessment is still to be run, or being run. */
export function isActiveScan(scan: Pick<ScanOut, "status">): boolean {
  return scan.status === "queued" || scan.status === "running";
}
