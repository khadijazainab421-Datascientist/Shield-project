"use client";

import { monitoringApi } from "@/lib/api/monitoring";
import type { MonitorOut, Page } from "@/lib/api/types";
import { useAsync } from "./use-async";

/** One page of the organization's schedules, by hostname. */
export function useMonitors(limit: number, offset: number, enabled: boolean) {
  return useAsync<Page<MonitorOut>>((signal) => monitoringApi.list({ limit, offset }, signal), [limit, offset], enabled, {
    keepPreviousData: true,
  });
}
