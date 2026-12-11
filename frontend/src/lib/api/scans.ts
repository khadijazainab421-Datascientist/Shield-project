import { apiRequest } from "./client";
import type {
  CreateScanRequest,
  FindingSummaryOut,
  Page,
  ScanDetailOut,
  ScanOut,
  ScanStatus,
} from "./types";

export interface ScanListParams {
  status?: ScanStatus | "";
  asset_id?: string;
  limit?: number;
  offset?: number;
  signal?: AbortSignal;
}

export type PageParams = {
  limit?: number;
  offset?: number;
};

/** The assessments API (`/api/v1/scans` and `/api/v1/assets/{id}/scans`). */
export const scansApi = {
  list: ({ signal, ...params }: ScanListParams) =>
    apiRequest<Page<ScanOut>>("/api/v1/scans", { query: params, signal }),
  create: (payload: CreateScanRequest) =>
    apiRequest<ScanOut>("/api/v1/scans", { method: "POST", body: payload }),
  get: (scanId: string, signal?: AbortSignal) =>
    apiRequest<ScanDetailOut>(`/api/v1/scans/${scanId}`, { signal }),
  cancel: (scanId: string) =>
    apiRequest<ScanDetailOut>(`/api/v1/scans/${scanId}/cancel`, { method: "POST" }),
  /** The findings whose most recent observation is this assessment. */
  findings: (scanId: string, params: PageParams = {}, signal?: AbortSignal) =>
    apiRequest<Page<FindingSummaryOut>>(`/api/v1/scans/${scanId}/findings`, { query: params, signal }),
  /** Every assessment whose approved scope contains the asset. */
  listForAsset: (assetId: string, params: PageParams = {}, signal?: AbortSignal) =>
    apiRequest<Page<ScanOut>>(`/api/v1/assets/${assetId}/scans`, { query: params, signal }),
};
