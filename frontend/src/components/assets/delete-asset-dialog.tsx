"use client";

import { useState } from "react";
import { useToast } from "@/components/providers/toast-provider";
import { Button } from "@/components/ui/button";
import { Dialog } from "@/components/ui/dialog";
import { assetsApi } from "@/lib/api/assets";
import { ApiError } from "@/lib/api/client";
import type { AssetOut } from "@/lib/api/types";

interface DeleteAssetDialogProps {
  asset: AssetOut | null;
  onClose: () => void;
  onDeleted: () => void;
}

export function DeleteAssetDialog({ asset, onClose, onDeleted }: DeleteAssetDialogProps) {
  const toast = useToast();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  if (!asset) return null;

  const remove = async () => {
    setBusy(true);
    setError(null);
    try {
      await assetsApi.remove(asset.id);
      toast.push({ tone: "info", title: "Asset deleted", description: asset.hostname });
      onDeleted();
      onClose();
    } catch (cause) {
      setError(cause instanceof ApiError ? cause.message : "An unexpected error occurred.");
    } finally {
      setBusy(false);
    }
  };

  return (
    <Dialog
      open
      onClose={onClose}
      title="Delete this asset?"
      description="The asset, its verification history and its PDF reports are removed. This cannot be undone."
    >
      <p className="text-sm text-ink-muted">
        <span className="font-medium text-ink">{asset.name}</span>{" "}
        <span className="font-mono text-xs">{asset.hostname}</span>
      </p>
      {error ? (
        <p className="mt-3 text-xs text-danger" role="alert">
          {error}
        </p>
      ) : null}
      <div className="mt-5 flex justify-end gap-2">
        <Button variant="ghost" onClick={onClose}>
          Cancel
        </Button>
        <Button variant="danger" onClick={remove} loading={busy}>
          Delete asset
        </Button>
      </div>
    </Dialog>
  );
}
