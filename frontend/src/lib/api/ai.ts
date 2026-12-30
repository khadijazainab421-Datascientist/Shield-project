import { apiRequest } from "./client";
import type { AiStatusOut, AnalysisOut, AnalysisSummaryOut, Page } from "./types";

const ANALYSES_URL = "/api/v1/ai/analyses";

/** The AI analyst API. The identifier is encoded: it can come from the address bar. */
export const aiApi = {
  status: (signal?: AbortSignal) => apiRequest<AiStatusOut>("/api/v1/ai/status", { signal }),
  list: (params: { limit?: number; offset?: number } = {}, signal?: AbortSignal) =>
    apiRequest<Page<AnalysisSummaryOut>>(ANALYSES_URL, { query: params, signal }),
  get: (id: string, signal?: AbortSignal) =>
    apiRequest<AnalysisOut>(`${ANALYSES_URL}/${encodeURIComponent(id)}`, { signal }),
  create: (scanId: string) => apiRequest<AnalysisOut>(ANALYSES_URL, { method: "POST", body: { scan_id: scanId } }),
};
