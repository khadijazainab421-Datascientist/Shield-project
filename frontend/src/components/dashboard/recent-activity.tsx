import Link from "next/link";
import { SeverityBadge } from "@/components/ui/badge";
import { cn } from "@/lib/cn";
import type { ActivityItem, ActivityKind } from "@/lib/api/types";
import { formatDateTime } from "@/lib/format";
import { activityKindLabels, triageLabels } from "@/lib/labels";

const kindDots: Record<ActivityKind, string> = {
  assessment_requested: "bg-ink-faint",
  assessment_started: "bg-info",
  assessment_completed: "bg-ok",
  assessment_failed: "bg-danger",
  assessment_cancelled: "bg-warn",
  finding_triaged: "bg-accent",
  finding_evidence_changed: "bg-info",
};

/** The triage status change of a finding event, or `null` for an assessment. */
function statusChange(item: ActivityItem): string | null {
  if (item.kind !== "finding_triaged" && item.kind !== "finding_evidence_changed") return null;
  const previous = item.previous_status ? triageLabels[item.previous_status] : null;
  const next = item.new_status ? triageLabels[item.new_status] : null;
  if (previous && next) return `${previous} → ${next}`;
  if (next) return `Now ${next.toLowerCase()}`;
  if (previous) return `Was ${previous.toLowerCase()}`;
  return null;
}

/**
 * The ten most recent assessments and finding events, newest first. An item
 * has no note and no actor, so neither is shown. Each item links to the
 * assessment or the finding it names (WP8 decision D13, completed in WP10).
 */
function itemHref(item: ActivityItem): string | null {
  if (item.finding_id) return `/vulnerabilities/${item.finding_id}`;
  if (item.scan_id) return `/website-scans/${item.scan_id}`;
  return null;
}

const linkClass = "transition-colors hover:text-accent-400";
export function RecentActivity({ items }: { items: ActivityItem[] }) {
  return (
    <ul className="divide-y divide-line">
      {items.map((item, index) => {
        const change = statusChange(item);
        const href = itemHref(item);
        return (
          <li key={`${item.kind}-${item.scan_id ?? item.finding_id}-${item.at}-${index}`} className="flex gap-3 px-5 py-3.5">
            <span className={cn("mt-1.5 h-2 w-2 shrink-0 rounded-full", kindDots[item.kind])} aria-hidden />
            <div className="min-w-0 flex-1">
              <p className="text-sm text-ink">
                {href ? (
                  <Link href={href} className={linkClass}>
                    {activityKindLabels[item.kind]}
                  </Link>
                ) : (
                  activityKindLabels[item.kind]
                )}
              </p>
              <p className="truncate font-mono text-xs text-ink-muted">
                {item.asset_hostname}
                {item.asset_deleted ? " (deleted)" : ""}
              </p>
              {item.finding_title ? (
                <p className="mt-1 truncate text-xs text-ink-muted">
                  {item.finding_id ? (
                    <Link href={`/vulnerabilities/${item.finding_id}`} className={linkClass}>
                      {item.finding_title}
                    </Link>
                  ) : (
                    item.finding_title
                  )}
                </p>
              ) : null}
              {change ? <p className="mt-1 text-xs text-ink-faint">{change}</p> : null}
            </div>
            <div className="flex shrink-0 flex-col items-end gap-1.5">
              <time dateTime={item.at} className="text-xs text-ink-faint">
                {formatDateTime(item.at)}
              </time>
              {item.severity ? <SeverityBadge severity={item.severity} /> : null}
            </div>
          </li>
        );
      })}
    </ul>
  );
}
