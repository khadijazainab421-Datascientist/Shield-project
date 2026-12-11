"use client";

import { useToast } from "@/components/providers/toast-provider";
import { Dialog } from "@/components/ui/dialog";
import type { AssetOut } from "@/lib/api/types";
import { AssetForm } from "./asset-form";

interface CreateAssetDialogProps {
  open: boolean;
  onClose: () => void;
  onCreated: (asset: AssetOut) => void;
}

export function CreateAssetDialog({ open, onClose, onCreated }: CreateAssetDialogProps) {
  const toast = useToast();

  return (
    <Dialog
      open={open}
      onClose={onClose}
      title="Add an asset"
      description="Only add hostnames your organization owns or is authorized to assess."
    >
      <AssetForm
        idPrefix="dialog-asset"
        onCancel={onClose}
        onCreated={(asset) => {
          toast.push({
            tone: "success",
            title: "Asset added",
            description: `${asset.hostname} is pending ownership verification.`,
          });
          onCreated(asset);
          onClose();
        }}
      />
    </Dialog>
  );
}
