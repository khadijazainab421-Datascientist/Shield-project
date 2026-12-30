"use client";

import { useState } from "react";
import { useToast } from "@/components/providers/toast-provider";
import { Button } from "@/components/ui/button";
import { Dialog } from "@/components/ui/dialog";
import { ApiError } from "@/lib/api/client";
import { monitoringApi } from "@/lib/api/monitoring";
import type { MonitorOut } from "@/lib/api/types";

export function RemoveScheduleDialog({
  monitor,
  onClose,
  onRemoved,
}: {
  monitor: MonitorOut;
  onClose: () => void;
  onRemoved: () => void;
}) {
  const toast = useToast();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const remove = async () => {
    setBusy(true);
    setError(null);
    try {
      await monitoringApi.remove(monitor.asset_id);
      toast.push({ tone: "info", title: "Schedule removed", description: monitor.hostname });
      onRemoved();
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
      title="Remove this schedule?"
      description="No further assessment starts by itself. The asset and its past assessments stay."
    >
      <p className="font-mono text-xs text-ink">{monitor.hostname}</p>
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
          Remove schedule
        </Button>
      </div>
    </Dialog>
  );
}
