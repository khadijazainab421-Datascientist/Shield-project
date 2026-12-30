"use client";

import { useMemo, useState, type FormEvent } from "react";
import { assetLabel } from "@/components/reports/report-labels";
import { Button } from "@/components/ui/button";
import { Dialog } from "@/components/ui/dialog";
import { Field, Select } from "@/components/ui/input";
import { useAssets } from "@/hooks/use-assets";
import { useCompletedScans } from "@/hooks/use-reports";
import { aiApi } from "@/lib/api/ai";
import { ApiError } from "@/lib/api/client";
import type { AnalysisOut } from "@/lib/api/types";
import { formatDateTime } from "@/lib/format";

interface RequestAnalysisDialogProps {
  onClose: () => void;
  onRequested: (analysis: AnalysisOut) => void;
}

/** Mounted while it is open. Offers the latest completed assessment of each asset. */
export function RequestAnalysisDialog({ onClose, onRequested }: RequestAnalysisDialogProps) {
  const scans = useCompletedScans(true);
  const assets = useAssets({ search: "", type: "", status: "", limit: 100, offset: 0 }, true);
  const [scanId, setScanId] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const [failure, setFailure] = useState<string | null>(null);

  const assetIndex = useMemo(
    () => new Map((assets.data?.items ?? []).map((asset) => [asset.id, asset])),
    [assets.data],
  );
  // Newest first, so the first one of an asset is its latest.
  const offered = useMemo(() => {
    const seen = new Set<string>();
    return (scans.data?.items ?? []).filter((scan) => !seen.has(scan.asset_id) && seen.add(scan.asset_id));
  }, [scans.data]);

  const submit = async (event: FormEvent) => {
    event.preventDefault();
    setSubmitting(true);
    setFailure(null);
    try {
      onRequested(await aiApi.create(scanId));
      onClose();
    } catch (cause) {
      setFailure(cause instanceof ApiError ? cause.message : "An unexpected error occurred.");
      setSubmitting(false);
    }
  };

  return (
    <Dialog
      open
      onClose={onClose}
      title="Explain findings"
      description="The AI analyst explains the open findings of an asset's latest assessment and puts them in order."
    >
      <form onSubmit={submit} className="space-y-4">
        {scans.status === "error" ? (
          <p className="text-xs text-danger" role="alert">
            The completed assessments could not be loaded.
          </p>
        ) : scans.data && offered.length === 0 ? (
          <p className="text-xs leading-relaxed text-ink-muted">
            No assessment has completed yet. Assess an asset first.
          </p>
        ) : (
          <Field label="Assessment" htmlFor="analysis-scan">
            <Select
              id="analysis-scan"
              value={scanId}
              onChange={(event) => setScanId(event.target.value)}
              disabled={!scans.data}
              required
            >
              <option value="">{scans.data ? "Select an assessment" : "Loading…"}</option>
              {offered.map((scan) => (
                <option key={scan.id} value={scan.id}>
                  {assetLabel(scan.asset_id, assetIndex)} · finished {formatDateTime(scan.finished_at)}
                </option>
              ))}
            </Select>
          </Field>
        )}
        <p className="rounded-lg border border-line bg-navy-700/40 px-3 py-2 text-xs leading-relaxed text-ink-muted">
          The titles, severities, descriptions, and remediation texts of the findings are sent to Anthropic, the company
          behind the Claude models. Hostnames, evidence, notes, and account data are not.
        </p>
        {failure ? (
          <p className="text-xs text-danger" role="alert">
            {failure}
          </p>
        ) : null}
        <div className="flex justify-end gap-2 pt-1">
          <Button variant="ghost" onClick={onClose}>
            Cancel
          </Button>
          <Button type="submit" loading={submitting} disabled={!scanId}>
            Explain findings
          </Button>
        </div>
      </form>
    </Dialog>
  );
}
