import { apiRequest } from "./client";
import type { FindingSummaryOut, Page, Severity } from "./types";

export interface FindingListParams {
  severity?: Severity | "";
  detected_in_latest?: boolean;
  limit?: number;
  offset?: number;
  signal?: AbortSignal;
}

/** `GET /findings`, the existing list route the dashboard's table reads. */
export const findingsApi = {
  list: ({ signal, ...params }: FindingListParams) =>
    apiRequest<Page<FindingSummaryOut>>("/api/v1/findings", { query: params, signal }),
};
