"use client";

import { useState, type FormEvent } from "react";
import { useToast } from "@/components/providers/toast-provider";
import { Button } from "@/components/ui/button";
import { Dialog } from "@/components/ui/dialog";
import { Field, Select } from "@/components/ui/input";
import { useAssets } from "@/hooks/use-assets";
import { scansApi } from "@/lib/api/scans";
import { ApiError } from "@/lib/api/client";
import type { AssetOut, ScanOut } from "@/lib/api/types";
import { assetTypeLabel } from "@/lib/format";

/** The most verified assets the API returns in one page, and so the most the dialog offers. */
const ASSET_LOOKUP_SIZE = 100;
/** The most additional assets the API accepts with a primary asset. */
const MAX_ADDITIONAL_ASSETS = 3;

interface StartScanDialogProps {
  onClose: () => void;
  onStarted: (scan: ScanOut) => void;
  /** The asset to preselect, when the dialog is opened from an asset. */
  initialAssetId?: string;
}

/**
 * Starts an assessment of one verified asset, with up to three further
 * verified assets of the same type. The API decides whether the request is
 * allowed (verified email, verified assets, no assessment already running for
 * a hostname, the hourly limit), and its message is shown as it is.
 *
 * It is mounted only while it is open, so every opening starts afresh.
 */
export function StartScanDialog({ onClose, onStarted, initialAssetId = "" }: StartScanDialogProps) {
  const toast = useToast();
  const assets = useAssets({ search: "", type: "", status: "verified", limit: ASSET_LOOKUP_SIZE, offset: 0 }, true);
  const [assetId, setAssetId] = useState(initialAssetId);
  const [additional, setAdditional] = useState<string[]>([]);
  const [submitting, setSubmitting] = useState(false);
  const [failure, setFailure] = useState<string | null>(null);

  const items = assets.data?.items ?? [];
  const primary: AssetOut | null = items.find((asset) => asset.id === assetId) ?? null;
  const candidates = primary ? items.filter((asset) => asset.type === primary.type && asset.id !== primary.id) : [];
  const atLimit = additional.length >= MAX_ADDITIONAL_ASSETS;

  const choosePrimary = (nextId: string) => {
    setAssetId(nextId);
    // The additional assets must be of the primary's type and must not be the
    // primary itself; the API checks both as well.
    const next = items.find((asset) => asset.id === nextId);
    setAdditional((current) =>
      current.filter((id) => {
        if (id === nextId) return false;
        const asset = items.find((candidate) => candidate.id === id);
        return asset !== undefined && asset.type === next?.type;
      }),
    );
    setFailure(null);
  };

  const toggleAdditional = (id: string) => {
    setFailure(null);
    setAdditional((current) =>
      current.includes(id) ? current.filter((item) => item !== id) : [...current, id],
    );
  };

  const submit = async (event: FormEvent) => {
    event.preventDefault();
    if (!assetId) return;
    setSubmitting(true);
    setFailure(null);
    try {
      const scan = await scansApi.create({ asset_id: assetId, additional_asset_ids: additional });
      toast.push({
        tone: "success",
        title: "Assessment queued",
        description: "The page follows its progress until it finishes.",
      });
      onStarted(scan);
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
      title="Start an assessment"
      description="An assessment requests the website, its TLS certificate and its DNS records, and records the configuration it finds. Only verified assets can be assessed."
    >
      <form onSubmit={submit} className="space-y-4">
        {assets.status === "error" ? (
          <div className="space-y-3">
            <p className="text-xs text-danger" role="alert">
              {assets.error instanceof ApiError ? assets.error.message : "The verified assets could not be loaded."}
            </p>
            <Button variant="secondary" size="sm" onClick={assets.reload}>
              Try again
            </Button>
          </div>
        ) : assets.status === "loading" || assets.status === "idle" ? (
          <p className="text-xs text-ink-muted">Loading the verified assets…</p>
        ) : items.length === 0 ? (
          <p className="text-xs leading-relaxed text-ink-muted">
            No verified asset is available. An asset must pass ownership verification before it can be assessed.
          </p>
        ) : (
          <>
            <Field
              label="Primary asset"
              htmlFor="scan-primary"
              hint={
                assets.data && assets.data.total > items.length
                  ? `The first ${items.length} of ${assets.data.total} verified assets are listed.`
                  : undefined
              }
            >
              <Select
                id="scan-primary"
                value={assetId}
                onChange={(event) => choosePrimary(event.target.value)}
                required
              >
                <option value="">Select an asset</option>
                {items.map((asset) => (
                  <option key={asset.id} value={asset.id}>
                    {asset.hostname} · {assetTypeLabel(asset.type)}
                  </option>
                ))}
              </Select>
            </Field>

            {candidates.length > 0 ? (
              <fieldset className="space-y-2">
                <legend className="text-xs font-medium text-ink-muted">
                  Additional hostnames (optional)
                </legend>
                <p className="text-xs text-ink-faint">
                  Up to {MAX_ADDITIONAL_ASSETS} further verified {assetTypeLabel(primary?.type ?? "website").toLowerCase()}{" "}
                  assets are assessed with the primary asset. {additional.length} of {MAX_ADDITIONAL_ASSETS} selected.
                </p>
                <div className="max-h-44 space-y-1 overflow-y-auto rounded-lg border border-line bg-navy-900/50 p-2">
                  {candidates.map((asset) => {
                    const checked = additional.includes(asset.id);
                    return (
                      <label
                        key={asset.id}
                        className="flex items-center gap-2.5 rounded-md px-2 py-1.5 text-xs text-ink-muted hover:bg-navy-700/40"
                      >
                        <input
                          type="checkbox"
                          checked={checked}
                          disabled={!checked && atLimit}
                          onChange={() => toggleAdditional(asset.id)}
                          className="h-4 w-4 shrink-0 accent-accent disabled:opacity-50"
                        />
                        <span className="truncate font-mono">{asset.hostname}</span>
                      </label>
                    );
                  })}
                </div>
              </fieldset>
            ) : null}
          </>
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
          <Button type="submit" loading={submitting} disabled={!assetId || assets.status !== "success"}>
            Start assessment
          </Button>
        </div>
      </form>
    </Dialog>
  );
}
