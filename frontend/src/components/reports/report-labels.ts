import type { BadgeTone } from "@/components/ui/badge";
import type { AssetOut, ReportStatus } from "@/lib/api/types";

export const REPORT_STATUS: Record<ReportStatus, { label: string; tone: BadgeTone }> = {
  queued: { label: "Queued", tone: "neutral" },
  generating: { label: "Generating", tone: "info" },
  ready: { label: "Ready", tone: "success" },
  failed: { label: "Failed", tone: "danger" },
  missing: { label: "File missing", tone: "warning" },
};

/** The machine-readable reason of a failed or missing report, in words. */
const REPORT_ERRORS: Record<string, string> = {
  enqueue_failed: "The report queue could not be reached when the report was requested.",
  worker_lost: "The worker generating this report stopped answering. Request the report again.",
  worker_unavailable: "No worker could take the report. Request the report again once a worker is running.",
  scan_not_completed: "The assessment is no longer completed.",
  report_too_large: "The report would be larger than the size limit.",
  storage_error: "The report file could not be written to storage.",
  time_limit_exceeded: "The report took longer than the time limit allows.",
  internal_error: "The report could not be generated because of an internal error.",
  file_missing: "The stored file is gone. Request the report again.",
  integrity_check_failed: "The stored file no longer matches the report. Request the report again.",
};

export function reportErrorText(error: string | null): string | null {
  if (!error) return null;
  return REPORT_ERRORS[error] ?? `The report ended with the reason ${error}.`;
}

/** The hostname behind an asset id, when the asset register on screen holds it. */
export function assetLabel(assetId: string, assets: Map<string, AssetOut>): string {
  const asset = assets.get(assetId);
  return asset ? asset.hostname : `Asset ${assetId.slice(0, 8)}`;
}
