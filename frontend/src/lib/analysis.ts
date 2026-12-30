import type { BadgeTone } from "@/components/ui/badge";
import type { AnalysisStatus } from "@/lib/api/types";

export const analysisStatuses: Record<AnalysisStatus, { label: string; tone: BadgeTone }> = {
  queued: { label: "Queued", tone: "neutral" },
  running: { label: "Analysing", tone: "info" },
  ready: { label: "Ready", tone: "success" },
  failed: { label: "Failed", tone: "danger" },
};

export function isAnalysisPending(analysis: { status: AnalysisStatus }): boolean {
  return analysis.status === "queued" || analysis.status === "running";
}

const ERRORS: Record<string, string> = {
  enqueue_failed: "The queue could not be reached when the analysis was requested. Request it again.",
  worker_lost: "The worker stopped answering. Request the analysis again.",
  not_configured: "The AI service did not accept the platform's credentials, or none are set. Ask your operator to check them.",
  no_open_findings: "The assessment has no open findings any more.",
  provider_busy: "The AI service is busy or its usage limit is reached. Try again later.",
  provider_unavailable: "The AI service could not be reached. Try again later.",
  provider_rejected:
    "The AI service rejected the request. The configured model or the balance of its account may be the reason. Ask your operator to check them.",
  refused: "The AI service declined to answer. Requesting the analysis again may help.",
  invalid_answer: "The answer did not match the findings, so it was discarded. Request the analysis again.",
  time_limit_exceeded: "The AI service took longer than the time limit allows. Request the analysis again.",
  internal_error: "The analysis failed because of an internal error.",
};

export function analysisErrorText(error: string | null): string {
  return (error && ERRORS[error]) || "The analysis failed.";
}
