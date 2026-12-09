import { apiRequest } from "./client";
import type {
  DashboardRange,
  DashboardSummaryOut,
  DashboardTrendsOut,
  SeverityDistributionOut,
} from "./types";

/** The three read-only dashboard endpoints (WP8). Each takes no organization id. */
export const dashboardApi = {
  summary: (range: DashboardRange, signal?: AbortSignal) =>
    apiRequest<DashboardSummaryOut>("/api/v1/dashboard/summary", { query: { range }, signal }),
  trends: (range: DashboardRange, signal?: AbortSignal) =>
    apiRequest<DashboardTrendsOut>("/api/v1/dashboard/trends", { query: { range }, signal }),
  severityDistribution: (signal?: AbortSignal) =>
    apiRequest<SeverityDistributionOut>("/api/v1/dashboard/severity-distribution", { signal }),
};
