import type {
  ActivityKind,
  CheckGroup,
  EvidenceStatus,
  ScanJobStatus,
  ScanStatus,
  Severity,
  TriageStatus,
  VerificationMethod,
  VerificationState,
} from "@/lib/api/types";

/** The words the interface uses for the API's status values. */

export const SEVERITIES: readonly Severity[] = ["critical", "high", "medium", "low", "info"];

export const severityLabels: Record<Severity, string> = {
  critical: "Critical",
  high: "High",
  medium: "Medium",
  low: "Low",
  info: "Info",
};

/** The order of a severity list: the most severe first. */
export const severityRank: Record<Severity, number> = {
  critical: 5,
  high: 4,
  medium: 3,
  low: 2,
  info: 1,
};

export const TRIAGE_STATUSES: readonly TriageStatus[] = [
  "open",
  "in_progress",
  "accepted",
  "false_positive",
  "resolved",
];

export const triageLabels: Record<TriageStatus, string> = {
  open: "Open",
  in_progress: "In progress",
  accepted: "Accepted",
  false_positive: "False positive",
  resolved: "Resolved",
};

/** The statuses whose decision needs a written reason, as the API requires. */
export const NOTE_REQUIRED_STATUSES: readonly TriageStatus[] = ["false_positive", "accepted"];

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

export const SCAN_STATUSES: readonly ScanStatus[] = [
  "queued",
  "running",
  "completed",
  "failed",
  "cancelled",
];

export const scanStatusLabels: Record<ScanStatus, string> = {
  queued: "Queued",
  running: "Running",
  completed: "Completed",
  failed: "Failed",
  cancelled: "Cancelled",
};

export const scanJobStatusLabels: Record<ScanJobStatus, string> = {
  queued: "Queued",
  running: "Running",
  completed: "Completed",
  failed: "Failed",
  skipped: "Skipped",
  not_assessed: "Not assessed",
};

export const checkGroupLabels: Record<CheckGroup, string> = {
  https: "HTTPS",
  tls: "TLS",
  headers: "Headers",
  cookies: "Cookies",
  content: "Content",
  metadata: "Metadata",
  dns: "DNS",
};

/** The event types the API writes; an unknown type is shown as it is stored. */
export const findingEventLabels: Record<string, string> = {
  triage_changed: "Triage changed",
  evidence_changed: "Evidence changed",
};

/** The machine-readable reason of a failed assessment, in words. */
const SCAN_ERRORS: Record<string, string> = {
  enqueue_failed: "The assessment could not be queued, so it never ran.",
  worker_lost: "The worker running this assessment stopped answering. Start a new assessment.",
  worker_unavailable: "No worker could take the assessment. Start it again once a worker is running.",
  time_limit_exceeded: "The assessment took longer than the time limit allows.",
  asset_not_scannable:
    "An asset of the scope was no longer verified when the assessment started, so nothing was requested.",
  internal_error: "The assessment ended because of an internal error.",
};

export function scanErrorText(error: string | null): string | null {
  if (!error) return null;
  return SCAN_ERRORS[error] ?? `The assessment ended with the reason ${error}.`;
}

export const verificationMethodLabels: Record<VerificationMethod, string> = {
  dns_txt: "DNS TXT record",
  http_file: "File on the website",
};

export const verificationStateLabels: Record<VerificationState, string> = {
  pending: "Pending",
  verified: "Verified",
  failed: "Failed",
  expired: "Expired",
  superseded: "Superseded",
  cancelled: "Cancelled",
};
