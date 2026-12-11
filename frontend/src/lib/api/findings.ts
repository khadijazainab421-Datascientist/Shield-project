import { apiRequest } from "./client";
import type {
  FindingCountsOut,
  FindingEventOut,
  FindingOut,
  FindingSummaryOut,
  Page,
  Severity,
  TriageFindingRequest,
  TriageStatus,
} from "./types";

export interface FindingListParams {
  severity?: Severity | "";
  triage_status?: TriageStatus | "";
  asset_id?: string;
  detected_in_latest?: boolean;
  rule_id?: string;
  limit?: number;
  offset?: number;
  signal?: AbortSignal;
}

export type PageParams = {
  limit?: number;
  offset?: number;
};

/** The findings API (WP6). */
export const findingsApi = {
  /** `GET /findings`, the list the dashboard's table and the catalog read. */
  list: ({ signal, ...params }: FindingListParams) =>
    apiRequest<Page<FindingSummaryOut>>("/api/v1/findings", { query: params, signal }),
  /** The organization's current counts, optionally narrowed to one asset. */
  summary: (assetId?: string, signal?: AbortSignal) =>
    apiRequest<FindingCountsOut>("/api/v1/findings/summary", { query: { asset_id: assetId }, signal }),
  get: (findingId: string, signal?: AbortSignal) =>
    apiRequest<FindingOut>(`/api/v1/findings/${findingId}`, { signal }),
  events: (findingId: string, params: PageParams = {}, signal?: AbortSignal) =>
    apiRequest<Page<FindingEventOut>>(`/api/v1/findings/${findingId}/events`, { query: params, signal }),
  /** Both fields are always sent; `triage_note: null` clears the note. */
  triage: (findingId: string, payload: TriageFindingRequest) =>
    apiRequest<FindingOut>(`/api/v1/findings/${findingId}`, { method: "PATCH", body: payload }),
};
