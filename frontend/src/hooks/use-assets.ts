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

export interface AssetSummary {
  total: number;
  verified: number;
  pending: number;
  revoked: number;
  recent: AssetOut[];
}

/** Counts by verification status, taken from the API's own totals. */
export function useAssetSummary(enabled: boolean) {
  return useAsync<AssetSummary>(
    async (signal) => {
      const [all, verified, pending, revoked] = await Promise.all([
        assetsApi.list({ limit: 5, offset: 0, signal }),
        assetsApi.list({ limit: 1, status: "verified", signal }),
        assetsApi.list({ limit: 1, status: "pending_verification", signal }),
        assetsApi.list({ limit: 1, status: "revoked", signal }),
      ]);
      return {
        total: all.total,
        verified: verified.total,
        pending: pending.total,
        revoked: revoked.total,
        recent: all.items,
      };
    },
    [],
    enabled,
  );
}
