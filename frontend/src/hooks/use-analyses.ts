"use client";

import { aiApi } from "@/lib/api/ai";
import type { AiStatusOut, AnalysisOut, AnalysisSummaryOut, Page } from "@/lib/api/types";
import { useAsync } from "./use-async";

export function useAiStatus(enabled: boolean) {
  return useAsync<AiStatusOut>((signal) => aiApi.status(signal), [], enabled);
}

/** One page of the organization's analyses, newest first. */
export function useAnalyses(limit: number, offset: number, enabled: boolean) {
  return useAsync<Page<AnalysisSummaryOut>>((signal) => aiApi.list({ limit, offset }, signal), [limit, offset], enabled, {
    keepPreviousData: true,
  });
}

export function useAnalysis(id: string | null, enabled: boolean) {
  return useAsync<AnalysisOut>((signal) => aiApi.get(id ?? "", signal), [id], enabled && id !== null, {
    keepPreviousData: true,
  });
}
