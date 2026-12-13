"use client";

import { assetsApi } from "@/lib/api/assets";
import type {
  AssetComponentOut,
  AssetOut,
  AssetType,
  Page,
  VerificationOut,
  VerificationStatus,
} from "@/lib/api/types";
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

/** One asset of the organization. */
export function useAsset(assetId: string, enabled: boolean) {
  return useAsync<AssetOut>((signal) => assetsApi.get(assetId, signal), [assetId], enabled, {
    keepPreviousData: true,
  });
}

/** The technologies detected on the asset; `current` narrows to the latest assessment. */
export function useAssetComponents(
  assetId: string,
  page: { current: boolean; limit: number; offset: number },
  enabled: boolean,
) {
  return useAsync<Page<AssetComponentOut>>(
    (signal) =>
      assetsApi.components(assetId, { current: page.current, limit: page.limit, offset: page.offset }, signal),
    [assetId, page.current, page.limit, page.offset],
    enabled,
    { keepPreviousData: true },
  );
}

/** The ownership challenges issued for the asset, newest first. */
export function useAssetVerifications(
  assetId: string,
  page: { limit: number; offset: number },
  enabled: boolean,
) {
  return useAsync<Page<VerificationOut>>(
    (signal) => assetsApi.verifications(assetId, { limit: page.limit, offset: page.offset }, signal),
    [assetId, page.limit, page.offset],
    enabled,
    { keepPreviousData: true },
  );
}
