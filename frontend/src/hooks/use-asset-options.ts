"use client";

import { useMemo } from "react";
import type { AssetOut } from "@/lib/api/types";
import { useAsset, useAssets } from "./use-assets";

/** The most assets the API returns in one page, and so the most a filter lists. */
export const ASSET_LOOKUP_SIZE = 100;

/**
 * The assets a filter offers: the first page of the organization's assets, plus
 * the selected asset when it is not on that page, so that a link to a filtered
 * list always shows what it is filtered by.
 */
export function useAssetOptions(enabled: boolean, selectedId: string) {
  const list = useAssets({ search: "", type: "", status: "", limit: ASSET_LOOKUP_SIZE, offset: 0 }, enabled);
  const items = useMemo(() => list.data?.items ?? [], [list.data]);
  const missing = enabled && selectedId !== "" && !items.some((asset) => asset.id === selectedId);
  const selected = useAsset(selectedId, missing);

  const options: AssetOut[] = useMemo(() => {
    const extra = selected.data;
    if (missing && extra && !items.some((asset) => asset.id === extra.id)) return [extra, ...items];
    return items;
  }, [items, missing, selected.data]);

  return { options, total: list.data?.total ?? null, status: list.status, error: list.error, reload: list.reload };
}
