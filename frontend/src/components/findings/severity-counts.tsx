import { SeverityBadge } from "@/components/ui/badge";
import type { SeverityCounts } from "@/lib/api/types";
import { SEVERITIES } from "@/lib/labels";

/** One count per severity, in the order of the severity list. The counts are the API's. */
export function SeverityCountsRow({ counts }: { counts: SeverityCounts }) {
  return (
    <div className="flex flex-wrap gap-x-4 gap-y-2">
      {SEVERITIES.map((severity) => (
        <span key={severity} className="inline-flex items-center gap-1.5">
          <SeverityBadge severity={severity} />
          <span className="tabular-nums text-sm text-ink">{counts[severity]}</span>
        </span>
      ))}
    </div>
  );
}
