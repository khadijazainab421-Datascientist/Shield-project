import type { ActivityKind, EvidenceStatus, TriageStatus } from "@/lib/api/types";

/** The words the interface uses for the API's status values. */
export const triageLabels: Record<TriageStatus, string> = {
  open: "Open",
  in_progress: "In progress",
  accepted: "Accepted",
  false_positive: "False positive",
  resolved: "Resolved",
};

export const evidenceLabels: Record<EvidenceStatus, string> = {
  evidence_confirmed: "Evidence confirmed",
  version_indicator: "Version indicator",
  informational: "Informational",
};

export const activityKindLabels: Record<ActivityKind, string> = {
  assessment_requested: "Assessment requested",
  assessment_started: "Assessment started",
  assessment_completed: "Assessment completed",
  assessment_failed: "Assessment failed",
  assessment_cancelled: "Assessment cancelled",
  finding_triaged: "Finding triaged",
  finding_evidence_changed: "Finding evidence changed",
};
