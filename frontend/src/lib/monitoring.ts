import type { MonitorAssessmentOut, MonitorFrequency, MonitorOut, MonitorOutcome } from "@/lib/api/types";

export const MONITOR_FREQUENCIES: readonly MonitorFrequency[] = ["daily", "weekly", "monthly"];

export const monitorFrequencyLabels: Record<MonitorFrequency, string> = {
  daily: "Every day",
  weekly: "Every week",
  monthly: "Every month",
};

/** What the last due date led to, when it was not an assessment. */
export const monitorOutcomeNotes: Record<MonitorOutcome, string | null> = {
  queued: null,
  already_active: "Last run skipped: an assessment was already in progress",
  asset_not_verified: "Last run skipped: the asset was not verified",
};

/** What changed in an assessment against the one before it, or `null` when that was not recorded. */
export function describeChanges(assessment: MonitorAssessmentOut | null): string | null {
  if (!assessment || assessment.returned === null || assessment.no_longer_detected === null) return null;
  const parts = [
    assessment.new ? `${assessment.new} new` : null,
    assessment.returned ? `${assessment.returned} detected again` : null,
    assessment.no_longer_detected ? `${assessment.no_longer_detected} no longer detected` : null,
  ].filter((part) => part !== null);
  return parts.length > 0 ? parts.join(", ") : "No changes";
}

/** How far the posture score moved between the two latest assessments. */
export function scoreChange(monitor: Pick<MonitorOut, "latest" | "previous">): number | null {
  const latest = monitor.latest?.posture_score ?? null;
  const previous = monitor.previous?.posture_score ?? null;
  return latest === null || previous === null ? null : latest - previous;
}
