"use client";

import { useState, type FormEvent } from "react";
import { useToast } from "@/components/providers/toast-provider";
import { Button } from "@/components/ui/button";
import { Dialog } from "@/components/ui/dialog";
import { Field, Select } from "@/components/ui/input";
import { useAssets } from "@/hooks/use-assets";
import { ApiError } from "@/lib/api/client";
import { monitoringApi } from "@/lib/api/monitoring";
import type { MonitorFrequency, MonitorOut } from "@/lib/api/types";
import { formatDateTime } from "@/lib/format";
import { MONITOR_FREQUENCIES, monitorFrequencyLabels } from "@/lib/monitoring";

const ASSET_LOOKUP_SIZE = 100;

/**
 * Schedules the assessments of a verified asset, or changes the schedule of
 * `monitor`. It is mounted only while it is open.
 */
export function ScheduleDialog({
  monitor,
  onClose,
  onSaved,
}: {
  monitor: MonitorOut | null;
  onClose: () => void;
  onSaved: () => void;
}) {
  const toast = useToast();
  const assets = useAssets(
    { search: "", type: "", status: "verified", limit: ASSET_LOOKUP_SIZE, offset: 0 },
    monitor === null,
  );
  const [assetId, setAssetId] = useState(monitor?.asset_id ?? "");
  const [frequency, setFrequency] = useState<MonitorFrequency>(monitor?.frequency ?? "weekly");
  const [submitting, setSubmitting] = useState(false);
  const [failure, setFailure] = useState<string | null>(null);
  const items = assets.data?.items ?? [];

  const submit = async (event: FormEvent) => {
    event.preventDefault();
    if (!assetId) return;
    setSubmitting(true);
    setFailure(null);
    try {
      const saved = await monitoringApi.set(assetId, frequency);
      toast.push({
        tone: "success",
        title: "Schedule saved",
        description: `Next assessment of ${saved.hostname}: ${formatDateTime(saved.next_run_at)}.`,
      });
      onSaved();
      onClose();
    } catch (cause) {
      setFailure(cause instanceof ApiError ? cause.message : "An unexpected error occurred.");
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <Dialog
      open
      onClose={onClose}
      title={monitor ? "Change the schedule" : "Schedule assessments"}
      description="The first scheduled assessment runs one full period from now. You are notified when something changes."
    >
      <form onSubmit={submit} className="space-y-4">
        {monitor ? (
          <p className="font-mono text-xs text-ink">{monitor.hostname}</p>
        ) : assets.status === "error" ? (
          <div className="space-y-3">
            <p className="text-xs text-danger" role="alert">
              {assets.error instanceof ApiError ? assets.error.message : "The verified assets could not be loaded."}
            </p>
            <Button variant="secondary" size="sm" onClick={assets.reload}>
              Try again
            </Button>
          </div>
        ) : assets.status !== "success" ? (
          <p className="text-xs text-ink-muted">Loading the verified assets…</p>
        ) : items.length === 0 ? (
          <p className="text-xs leading-relaxed text-ink-muted">
            No verified asset is available. An asset must pass ownership verification before it can be assessed.
          </p>
        ) : (
          <Field
            label="Asset"
            htmlFor="monitor-asset"
            hint={
              assets.data && assets.data.total > items.length
                ? `The first ${items.length} of ${assets.data.total} verified assets are listed.`
                : undefined
            }
          >
            <Select id="monitor-asset" value={assetId} onChange={(event) => setAssetId(event.target.value)} required>
              <option value="">Select an asset</option>
              {items.map((asset) => (
                <option key={asset.id} value={asset.id}>
                  {asset.hostname}
                </option>
              ))}
            </Select>
          </Field>
        )}

        <Field label="How often" htmlFor="monitor-frequency">
          <Select
            id="monitor-frequency"
            value={frequency}
            onChange={(event) => setFrequency(event.target.value as MonitorFrequency)}
          >
            {MONITOR_FREQUENCIES.map((value) => (
              <option key={value} value={value}>
                {monitorFrequencyLabels[value]}
              </option>
            ))}
          </Select>
        </Field>

        {failure ? (
          <p className="text-xs text-danger" role="alert">
            {failure}
          </p>
        ) : null}

        <div className="flex justify-end gap-2 pt-1">
          <Button variant="ghost" onClick={onClose}>
            Cancel
          </Button>
          <Button type="submit" loading={submitting} disabled={!assetId}>
            Save schedule
          </Button>
        </div>
      </form>
    </Dialog>
  );
}
