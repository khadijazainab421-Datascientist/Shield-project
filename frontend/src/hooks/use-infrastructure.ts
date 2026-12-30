"use client";

import { infrastructureApi } from "@/lib/api/infrastructure";
import type { InfrastructureHostOut, Page } from "@/lib/api/types";
import { useAsync } from "./use-async";

/** One page of the organization's servers, by hostname. */
export function useInfrastructure(limit: number, offset: number, enabled: boolean) {
  return useAsync<Page<InfrastructureHostOut>>(
    (signal) => infrastructureApi.list({ limit, offset }, signal),
    [limit, offset],
    enabled,
    { keepPreviousData: true },
  );
}
