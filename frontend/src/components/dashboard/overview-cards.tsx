import { Flame, Globe, ScanLine, ShieldAlert } from "lucide-react";
import { Skeleton } from "@/components/ui/skeleton";
import { StatCard } from "@/components/ui/stat-card";
import type { DashboardSummaryOut } from "@/lib/api/types";

interface OverviewCardsProps {
  /** `null` while the summary is loading: the cards show a skeleton, never a number. */
  summary: DashboardSummaryOut | null;
}

/**
 * The four numbers of the overview, each one a field of the summary response.
 * An organization without an assessment gets the empty state of every card
 * (a dash, no number), as the API's zeros describe a state that does not
 * exist yet (D12).
 */
export function OverviewCards({ summary }: OverviewCardsProps) {
  const loading = summary === null;
  const empty = summary !== null && !summary.has_assessments;
  const value = (text: string) => (summary ? (empty ? "—" : text) : "");
  return (
    <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
      <StatCard
        tone="accent"
        label="Total assets"
        value={value(String(summary?.assets.total ?? ""))}
        hint={
          summary ? (
            empty ? (
              "No assessment yet"
            ) : (
              `${summary.assets.verified} verified · ${summary.assets.pending_verification} pending · ${summary.assets.revoked} revoked`
            )
          ) : (
            <Skeleton className="h-3 w-44" />
          )
        }
        icon={<Globe className="h-4 w-4" />}
        loading={loading}
      />
      <StatCard
        label="Total assessments"
        value={value(String(summary?.assessments.total ?? ""))}
        hint={
          summary ? (
            empty ? (
              "No assessment yet"
            ) : (
              `${summary.assessments.in_range} created in this range`
            )
          ) : (
            <Skeleton className="h-3 w-36" />
          )
        }
        icon={<ScanLine className="h-4 w-4" />}
        loading={loading}
      />
      <StatCard
        label="Confirmed findings"
        value={value(String(summary?.findings.confirmed ?? ""))}
        hint={
          empty
            ? "No assessment yet"
            : "Evidence confirmed, open or in progress, in the latest assessment"
        }
        icon={<ShieldAlert className="h-4 w-4" />}
        loading={loading}
      />
      <StatCard
        label="Critical risks"
        value={value(String(summary?.findings.critical_risks ?? ""))}
        hint={empty ? "No assessment yet" : "Open critical findings in the latest assessment"}
        icon={<Flame className="h-4 w-4" />}
        loading={loading}
      />
    </div>
  );
}
