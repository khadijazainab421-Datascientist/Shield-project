"use client";

import Link from "next/link";
import { Globe, Lock, ShieldCheck, Trash2 } from "lucide-react";
import { Badge, VerificationBadge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Skeleton } from "@/components/ui/skeleton";
import type { AssetOut } from "@/lib/api/types";
import { assetTypeLabel, formatDate } from "@/lib/format";

interface AssetTableProps {
  assets: AssetOut[];
  loading: boolean;
  canVerify: boolean;
  canDelete: boolean;
  onVerify: (asset: AssetOut) => void;
  onDelete: (asset: AssetOut) => void;
}

export function AssetTable({
  assets,
  loading,
  canVerify,
  canDelete,
  onVerify,
  onDelete,
}: AssetTableProps) {
  if (loading) {
    return (
      <div className="space-y-3 px-5 py-4" aria-busy="true" aria-label="Loading assets">
        {[0, 1, 2, 3].map((row) => (
          <div key={row} className="flex items-center gap-4">
            <Skeleton className="h-8 w-8 rounded-lg" />
            <Skeleton className="h-4 w-48" />
            <Skeleton className="ml-auto h-4 w-24" />
          </div>
        ))}
      </div>
    );
  }

  return (
    <div className="overflow-x-auto">
      <table className="w-full text-left text-sm">
        <thead>
          <tr className="border-b border-line text-[11px] uppercase tracking-wider text-ink-faint">
            <th className="px-5 py-3 font-medium">Asset</th>
            <th className="px-4 py-3 font-medium">Type</th>
            <th className="px-4 py-3 font-medium">Ownership</th>
            <th className="px-4 py-3 font-medium">Scannable</th>
            <th className="px-4 py-3 font-medium">Added</th>
            <th className="px-5 py-3 text-right font-medium">Actions</th>
          </tr>
        </thead>
        <tbody className="divide-y divide-line">
          {assets.map((asset) => (
            <tr key={asset.id} className="transition-colors hover:bg-navy-700/30">
              <td className="px-5 py-3.5">
                <div className="flex items-center gap-3">
                  <span className="flex h-8 w-8 shrink-0 items-center justify-center rounded-lg border border-line bg-navy-700/50 text-ink-muted">
                    {asset.scheme === "https" ? (
                      <Lock className="h-4 w-4 text-ok" />
                    ) : (
                      <Globe className="h-4 w-4" />
                    )}
                  </span>
                  <div className="min-w-0">
                    <p className="truncate font-medium text-ink">
                      <Link href={`/assets/${asset.id}`} className="transition-colors hover:text-accent-400">
                        {asset.name}
                      </Link>
                    </p>
                    <p className="truncate font-mono text-xs text-ink-muted">
                      {asset.scheme}://{asset.hostname}
                    </p>
                  </div>
                </div>
              </td>
              <td className="px-4 py-3.5 text-ink-muted">{assetTypeLabel(asset.type)}</td>
              <td className="px-4 py-3.5">
                <VerificationBadge status={asset.verification_status} />
              </td>
              <td className="px-4 py-3.5">
                {asset.scannable ? <Badge tone="info">Yes</Badge> : <Badge tone="neutral">No</Badge>}
              </td>
              <td className="px-4 py-3.5 text-ink-muted">{formatDate(asset.created_at)}</td>
              <td className="px-5 py-3.5">
                <div className="flex justify-end gap-1">
                  {asset.verification_status !== "verified" && canVerify ? (
                    <Button
                      variant="ghost"
                      size="sm"
                      icon={<ShieldCheck className="h-4 w-4" />}
                      onClick={() => onVerify(asset)}
                    >
                      Verify
                    </Button>
                  ) : null}
                  {canDelete ? (
                    <Button
                      variant="ghost"
                      size="sm"
                      onClick={() => onDelete(asset)}
                      aria-label={`Delete ${asset.name}`}
                      className="text-ink-faint hover:text-danger"
                    >
                      <Trash2 className="h-4 w-4" />
                    </Button>
                  ) : null}
                  {!canVerify && !canDelete ? <span className="text-xs text-ink-faint">View only</span> : null}
                </div>
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
