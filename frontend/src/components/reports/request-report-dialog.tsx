"use client";

import { useState, type FormEvent } from "react";
import { useToast } from "@/components/providers/toast-provider";
import { Button } from "@/components/ui/button";
import { Dialog } from "@/components/ui/dialog";
import { Field, Select } from "@/components/ui/input";
import { ApiError } from "@/lib/api/client";
import { reportsApi } from "@/lib/api/reports";
import type { AssetOut, ReportOut, ScanOut } from "@/lib/api/types";
import { formatDateTime } from "@/lib/format";
import { assetLabel } from "./report-labels";

interface RequestReportDialogProps {
  open: boolean;
  onClose: () => void;
  onRequested: (report: ReportOut) => void;
  /** The completed assessments, newest first. */
  scans: ScanOut[];
  assets: Map<string, AssetOut>;
  loading: boolean;
  error: unknown;
  onRetry: () => void;
  /** The assessment to preselect. A caller that opens the dialog for one assessment mounts it while it is open. */
  initialScanId?: string;
}

/** The refusal of a request, with the limit the API named when it named one. */
function refusalText(cause: unknown): string {
  if (!(cause instanceof ApiError)) return "An unexpected error occurred.";
  const limit = cause.details?.limit;
  if (cause.status === 429 && typeof limit === "number") {
    return `The limit of ${limit} report requests per hour for your organization is reached. Try again later.`;
  }
  return cause.message;
}

export function RequestReportDialog({
  open,
  onClose,
  onRequested,
  scans,
  assets,
  loading,
  error,
  onRetry,
  initialScanId = "",
}: RequestReportDialogProps) {
  const toast = useToast();
  const [scanId, setScanId] = useState(initialScanId);
  const [submitting, setSubmitting] = useState(false);
  const [failure, setFailure] = useState<string | null>(null);

  const submit = async (event: FormEvent) => {
    event.preventDefault();
    if (!scanId) return;
    setSubmitting(true);
    setFailure(null);
    try {
      const report = await reportsApi.create({ scan_id: scanId });
      toast.push({
        tone: "success",
        title: "Report requested",
        description: "The report is generated in the background. The list follows its progress.",
      });
      setScanId("");
      onRequested(report);
      onClose();
    } catch (cause) {
      setFailure(refusalText(cause));
    } finally {
      setSubmitting(false);
    }
  };

  const canSubmit = !loading && !error && scans.length > 0 && scanId !== "";

  return (
    <Dialog
      open={open}
      onClose={onClose}
      title="Request a report"
      description="A report is a PDF of one completed assessment, generated in the background."
    >
      <form onSubmit={submit} className="space-y-4">
        {error ? (
          <div className="space-y-3">
            <p className="text-xs text-danger" role="alert">
              {error instanceof ApiError
                ? error.message
                : "The completed assessments could not be loaded."}
            </p>
            <Button variant="secondary" size="sm" onClick={onRetry}>
              Try again
            </Button>
          </div>
        ) : loading ? (
          <p className="text-xs text-ink-muted">Loading the completed assessments…</p>
        ) : scans.length === 0 ? (
          <p className="text-xs leading-relaxed text-ink-muted">
            No assessment has completed yet. A report can be requested only for an assessment
            that has finished.
          </p>
        ) : (
          <Field
            label="Assessment"
            htmlFor="report-scan"
            hint="The newest completed assessment is listed first."
          >
            <Select
              id="report-scan"
              value={scanId}
              onChange={(event) => setScanId(event.target.value)}
              required
            >
              <option value="">Select an assessment</option>
              {scans.map((scan) => (
                <option key={scan.id} value={scan.id}>
                  {assetLabel(scan.asset_id, assets)} · finished {formatDateTime(scan.finished_at)}
                </option>
              ))}
            </Select>
          </Field>
        )}

        {failure ? (
          <p className="text-xs text-danger" role="alert">
            {failure}
          </p>
        ) : null}

        <div className="flex justify-end gap-2 pt-1">
          <Button variant="ghost" onClick={onClose}>
            Cancel
          </Button>
          <Button type="submit" loading={submitting} disabled={!canSubmit}>
            Request report
          </Button>
        </div>
      </form>
    </Dialog>
  );
}
