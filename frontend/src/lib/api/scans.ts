import { apiRequest } from "./client";
import type { Page, ScanOut, ScanStatus } from "./types";

export interface ScanListParams {
  status?: ScanStatus | "";
  asset_id?: string;
  limit?: number;
  offset?: number;
  signal?: AbortSignal;
}

/** `GET /scans`, the list the report request dialog reads. */
export const scansApi = {
  list: ({ signal, ...params }: ScanListParams) =>
    apiRequest<Page<ScanOut>>("/api/v1/scans", { query: params, signal }),
};
