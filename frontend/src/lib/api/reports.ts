import { apiBlob, apiRequest } from "./client";
import type { CreateReportRequest, Page, ReportOut, ReportStatus } from "./types";

export interface ReportListParams {
  scan_id?: string;
  status?: ReportStatus | "";
  limit?: number;
  offset?: number;
  signal?: AbortSignal;
}

const REPORTS_URL = "/api/v1/reports";

/**
 * The four report endpoints (WP9). None takes an organization id: the API
 * reads the caller's own. The identifier is encoded, so a value from the
 * address bar can never add a path segment.
 */
export const reportsApi = {
  list: ({ signal, ...params }: ReportListParams) =>
    apiRequest<Page<ReportOut>>(REPORTS_URL, { query: params, signal }),
  get: (reportId: string, signal?: AbortSignal) =>
    apiRequest<ReportOut>(`${REPORTS_URL}/${encodeURIComponent(reportId)}`, { signal }),
  create: (payload: CreateReportRequest) =>
    apiRequest<ReportOut>(REPORTS_URL, { method: "POST", body: payload }),
  /**
   * The stored PDF. The API answers an error as JSON; `apiBlob` turns that
   * into an `ApiError`, so a refused download is reported in the page.
   */
  download: (reportId: string) => apiBlob(`${REPORTS_URL}/${encodeURIComponent(reportId)}/download`),
};
