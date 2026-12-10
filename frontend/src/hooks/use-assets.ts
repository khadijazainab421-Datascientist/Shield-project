"use client";

import { assetsApi } from "@/lib/api/assets";
import type { AssetOut, AssetType, Page, VerificationStatus } from "@/lib/api/types";
import { useAsync } from "./use-async";

export interface AssetFilters {
  search: string;
  type: AssetType | "";
  status: VerificationStatus | "";
  limit: number;
  offset: number;
}

export function useAssets(filters: AssetFilters, enabled: boolean) {
  return useAsync<Page<AssetOut>>(
    (signal) =>
      assetsApi.list({
        search: filters.search,
        type: filters.type,
        status: filters.status,
        limit: filters.limit,
        offset: filters.offset,
        signal,
      }),
    [filters.search, filters.type, filters.status, filters.limit, filters.offset],
    enabled,
  );
}

/** The latest additions to the asset register, in one request. */
export function useRecentAssets(enabled: boolean, limit = 5) {
  return useAsync<Page<AssetOut>>((signal) => assetsApi.list({ limit, offset: 0, signal }), [limit], enabled);
}
