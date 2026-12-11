"use client";

import { useState } from "react";
import { Download } from "lucide-react";
import { useToast } from "@/components/providers/toast-provider";
import { Button, type ButtonSize, type ButtonVariant } from "@/components/ui/button";
import { ApiError } from "@/lib/api/client";
import { reportsApi } from "@/lib/api/reports";
import type { ReportOut } from "@/lib/api/types";

interface DownloadButtonProps {
  report: ReportOut;
  /** The API refused the download: the report may have been marked missing. */
  onRefused?: () => void;
  variant?: ButtonVariant;
  size?: ButtonSize;
}

/**
 * Saves the stored PDF through the API. The file is fetched, not opened in a
 * tab, so that a refused download is reported here; the blob address is
 * revoked once the browser has taken the file.
 */
export function DownloadButton({
  report,
  onRefused,
  variant = "secondary",
  size = "sm",
}: DownloadButtonProps) {
  const toast = useToast();
  const [loading, setLoading] = useState(false);

  const download = async () => {
    setLoading(true);
    try {
      const { blob, filename } = await reportsApi.download(report.id);
      const url = URL.createObjectURL(blob);
      const link = document.createElement("a");
      link.href = url;
      link.download = filename ?? `cybershield-report-${report.id}.pdf`;
      document.body.appendChild(link);
      link.click();
      link.remove();
      window.setTimeout(() => URL.revokeObjectURL(url), 10_000);
    } catch (cause) {
      toast.push({
        tone: "error",
        title: "The report could not be downloaded",
        description: cause instanceof ApiError ? cause.message : "An unexpected error occurred.",
      });
      onRefused?.();
    } finally {
      setLoading(false);
    }
  };

  return (
    <Button
      variant={variant}
      size={size}
      icon={<Download className="h-4 w-4" />}
      loading={loading}
      onClick={download}
      aria-label={`Download report ${report.id.slice(0, 8)}`}
    >
      Download
    </Button>
  );
}
