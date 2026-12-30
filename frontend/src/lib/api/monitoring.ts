import { apiRequest } from "./client";
import type { MonitorFrequency, MonitorOut, Page } from "./types";

/** The schedules API (`/api/v1/monitors` and `/api/v1/assets/{id}/monitor`). */
export const monitoringApi = {
  list: (params: { limit?: number; offset?: number } = {}, signal?: AbortSignal) =>
    apiRequest<Page<MonitorOut>>("/api/v1/monitors", { query: params, signal }),
  set: (assetId: string, frequency: MonitorFrequency) =>
    apiRequest<MonitorOut>(`/api/v1/assets/${assetId}/monitor`, { method: "PUT", body: { frequency } }),
  remove: (assetId: string) => apiRequest<void>(`/api/v1/assets/${assetId}/monitor`, { method: "DELETE" }),
};
