/** Shapes returned by the CyberShield API (`GET /api/openapi.json`). */

export type Role = "viewer" | "analyst" | "admin" | "owner";

export interface UserOut {
  id: string;
  email: string;
  full_name: string | null;
  email_verified: boolean;
  created_at: string;
}

export interface OrganizationOut {
  id: string;
  name: string;
  slug: string;
  created_at: string;
  updated_at: string;
}

export interface MeOut {
  user: UserOut;
  organization: OrganizationOut;
  role: Role;
  permissions: string[];
  session_id: string;
  csrf_token: string;
}

export interface Page<T> {
  items: T[];
  total: number;
  limit: number;
  offset: number;
}

export type AssetType = "website" | "web_application";
export type AssetScheme = "http" | "https";
export type VerificationStatus = "pending_verification" | "verified" | "revoked";

export interface AssetOut {
  id: string;
  type: AssetType;
  name: string;
  hostname: string;
  scheme: AssetScheme;
  notes: string | null;
  verification_status: VerificationStatus;
  verification_method: VerificationMethod | null;
  verified_at: string | null;
  verification_id: string | null;
  scannable: boolean;
  attested_by_user_id: string | null;
  attested_at: string | null;
  attestation_version: string | null;
  created_at: string;
  updated_at: string;
}

export interface CreateAssetRequest {
  type: AssetType;
  hostname: string;
  scheme: AssetScheme;
  name?: string | null;
  notes?: string | null;
  authorization_attestation: boolean;
}

export interface UpdateAssetRequest {
  name?: string | null;
  type?: AssetType | null;
  notes?: string | null;
  hostname?: string | null;
  scheme?: AssetScheme | null;
}

export type VerificationMethod = "dns_txt" | "http_file";
export type VerificationState =
  | "pending"
  | "verified"
  | "failed"
  | "expired"
  | "superseded"
  | "cancelled";

export interface ChallengeOut {
  id: string;
  asset_id: string;
  method: VerificationMethod;
  status: VerificationState;
  record_name: string | null;
  file_url: string | null;
  value: string;
  issued_at: string;
  expires_at: string;
  instructions: string;
}

export interface VerificationOut {
  id: string;
  asset_id: string;
  method: VerificationMethod;
  status: VerificationState;
  record_name: string | null;
  file_url: string | null;
  issued_at: string;
  expires_at: string;
  verified_at: string | null;
  attempt_count: number;
  attempts_remaining: number;
  failure_reason: string | null;
  evidence: Record<string, unknown> | null;
}

export interface VerificationAttemptOut {
  outcome: string;
  asset: AssetOut;
  verification: VerificationOut;
}

export interface SessionOut {
  id: string;
  created_at: string;
  last_seen_at: string;
  expires_at: string;
  ip_address: string | null;
  user_agent: string | null;
  current: boolean;
}

export interface SessionListOut {
  items: SessionOut[];
}

export interface MemberOut {
  user_id: string;
  email: string;
  full_name: string | null;
  role: Role;
  joined_at: string;
}

export interface UpdateOrganizationRequest {
  name?: string | null;
  slug?: string | null;
}

export interface MessageOut {
  message: string;
}

export interface DeleteOrganizationRequest {
  password: string;
  slug: string;
}

export interface NotificationOut {
  id: string;
  type: string;
  title: string;
  body: string | null;
  payload: Record<string, unknown>;
  read_at: string | null;
  created_at: string;
}

export interface NotificationPage extends Page<NotificationOut> {
  /** Every unread notification of the caller, whatever the page. */
  unread_count: number;
}

export interface NotificationsReadOut {
  updated: number;
  unread_count: number;
}

export interface AuditLogOut {
  id: string;
  action: string;
  actor_user_id: string | null;
  actor_role: string | null;
  resource_type: string | null;
  resource_id: string | null;
  ip_address: string | null;
  user_agent: string | null;
  metadata: Record<string, unknown>;
  source: string;
  created_at: string;
}

/* Dashboard (WP8) and the findings list it shows. */

export type DashboardRange = "7d" | "30d" | "90d" | "all";
export type ScanStatus = "queued" | "running" | "completed" | "failed" | "cancelled";
export type Severity = "critical" | "high" | "medium" | "low" | "info";
export type EvidenceStatus = "evidence_confirmed" | "version_indicator" | "informational";
export type TriageStatus = "open" | "in_progress" | "accepted" | "false_positive" | "resolved";
export type ActivityKind =
  | "assessment_requested"
  | "assessment_started"
  | "assessment_completed"
  | "assessment_failed"
  | "assessment_cancelled"
  | "finding_triaged"
  | "finding_evidence_changed";

export interface AssetCounts {
  total: number;
  verified: number;
  pending_verification: number;
  revoked: number;
}

export interface AssessmentCounts {
  total: number;
  in_range: number;
  by_status: Record<ScanStatus, number>;
}

export interface FindingOverview {
  confirmed: number;
  critical_risks: number;
  open_risk_total: number;
  posture_score: number;
  provisional: boolean;
  formula: string;
}

/** One assessment or one finding event. There is no note and no actor. */
export interface ActivityItem {
  kind: ActivityKind;
  at: string;
  scan_id: string | null;
  asset_id: string;
  asset_hostname: string;
  asset_deleted: boolean;
  finding_id: string | null;
  finding_title: string | null;
  severity: Severity | null;
  previous_status: TriageStatus | null;
  new_status: TriageStatus | null;
}

export interface DashboardSummaryOut {
  range: DashboardRange;
  from: string;
  to: string;
  generated_at: string;
  has_assessments: boolean;
  assets: AssetCounts;
  assessments: AssessmentCounts;
  findings: FindingOverview;
  recent_activity: ActivityItem[];
}

export interface CurrentPosture {
  score: number;
  provisional: boolean;
  formula: string;
}

/** The score stored with one completed assessment; it is never recalculated. */
export interface PosturePoint {
  scan_id: string;
  finished_at: string;
  asset_id: string;
  asset_hostname: string;
  asset_deleted: boolean;
  score: number;
}

export interface PostureTrend {
  current: CurrentPosture;
  points: PosturePoint[];
  truncated: boolean;
}

/** One day or one Monday-to-Sunday week (UTC) of assessments, by current status. */
export interface AssessmentBucket {
  start: string;
  end: string;
  queued: number;
  running: number;
  completed: number;
  failed: number;
  cancelled: number;
}

export interface AssessmentHistory {
  bucket: "day" | "week";
  buckets: AssessmentBucket[];
  truncated: boolean;
}

export interface DashboardTrendsOut {
  range: DashboardRange;
  from: string;
  to: string;
  posture: PostureTrend;
  assessments: AssessmentHistory;
}

export interface SeverityRow {
  severity: Severity;
  count: number;
  /** A percentage of the total, rounded to one decimal by the API. */
  share: number;
}

export interface SeverityDistributionOut {
  total: number;
  rows: SeverityRow[];
  provisional: boolean;
}

/** A row of `GET /findings`: no evidence and no triage note. */
export interface FindingSummaryOut {
  id: string;
  asset_id: string;
  asset_hostname: string;
  asset_deleted: boolean;
  rule_id: string;
  rule_version: string;
  severity: Severity;
  evidence_status: EvidenceStatus;
  triage_status: TriageStatus;
  title: string;
  detected_in_latest: boolean;
  first_seen_at: string;
  last_seen_at: string;
  triaged_at: string | null;
}

/** The detail of one finding: the summary, the rule texts, and the evidence. */
export interface FindingOut extends FindingSummaryOut {
  description: string;
  /** The evidence exactly as the scanner stored it; rendered as text only. */
  evidence: Record<string, unknown>;
  remediation: string;
  verification_steps: string;
  references: unknown[];
  triage_note: string | null;
  triaged_by_user_id: string | null;
  first_scan_id: string;
  last_scan_id: string;
  created_at: string;
  updated_at: string;
}

export interface TriageFindingRequest {
  triage_status: TriageStatus;
  /** Always sent; `null` clears the note. */
  triage_note: string | null;
}

/** One row of `GET /findings/{id}/events`. */
export interface FindingEventOut {
  id: string;
  finding_id: string;
  event_type: string;
  previous_status: TriageStatus | null;
  new_status: TriageStatus | null;
  note: string | null;
  actor_user_id: string | null;
  created_at: string;
}

/** One technology detected on an asset; informational, never a finding. */
export interface AssetComponentOut {
  id: string;
  asset_id: string;
  scan_id: string;
  category: string;
  name: string;
  version: string | null;
  detection_source: string;
  evidence: Record<string, unknown>;
  first_seen_at: string;
  last_seen_at: string;
  current: boolean;
}

export interface SeverityCounts {
  critical: number;
  high: number;
  medium: number;
  low: number;
  info: number;
}

/** `GET /findings/summary`: the organization's current counts and score. */
export interface FindingCountsOut {
  by_triage_status: Record<TriageStatus, SeverityCounts>;
  open_risk: SeverityCounts;
  not_detected_in_latest: SeverityCounts;
  from_deleted_assets: number;
  posture_score: number;
  provisional: boolean;
  formula: string;
}

/* Reports (WP9). */

export type ReportStatus = "queued" | "generating" | "ready" | "failed" | "missing";

/** A row of `GET /reports`. The storage key is never returned. */
export interface ReportOut {
  id: string;
  organization_id: string;
  scan_id: string;
  asset_id: string;
  requested_by_user_id: string | null;
  type: "assessment";
  status: ReportStatus;
  size_bytes: number | null;
  sha256: string | null;
  generator: string;
  error: string | null;
  retention_until: string | null;
  generated_at: string | null;
  created_at: string;
  updated_at: string;
}

export interface CreateReportRequest {
  scan_id: string;
}

/** A row of `GET /scans`, the list the report request dialog reads. */
export interface ScanOut {
  id: string;
  organization_id: string;
  asset_id: string;
  requested_by_user_id: string | null;
  status: ScanStatus;
  cancel_requested_at: string | null;
  configuration: Record<string, unknown>;
  summary: Record<string, unknown> | null;
  observations: unknown[];
  error: string | null;
  started_at: string | null;
  finished_at: string | null;
  created_at: string;
  updated_at: string;
}

export interface ApiErrorEnvelope {
  error: {
    code: string;
    message: string;
    details?: Record<string, unknown>;
    request_id?: string;
  };
}

/* The detail of an assessment (WP5-B). */

export type ScanJobStatus = "queued" | "running" | "completed" | "failed" | "skipped" | "not_assessed";
export type CheckGroup = "https" | "tls" | "headers" | "cookies" | "content" | "metadata" | "dns";
export type ScopeRole = "primary" | "additional";

export interface CreateScanRequest {
  asset_id: string;
  additional_asset_ids: string[];
}

export interface ScanScopeOut {
  asset_id: string;
  hostname: string;
  role: ScopeRole;
}

export interface ScanJobOut {
  id: string;
  hostname: string;
  check_group: CheckGroup;
  status: ScanJobStatus;
  attempt: number;
  started_at: string | null;
  finished_at: string | null;
  duration_ms: number | null;
  error: string | null;
}

/** How many check groups are in each state. */
export interface ScanProgress {
  total: number;
  queued: number;
  running: number;
  completed: number;
  failed: number;
  skipped: number;
  not_assessed: number;
}

/** `GET /scans/{id}`: the scan, its approved scope, and its check groups. */
export interface ScanDetailOut extends ScanOut {
  scope: ScanScopeOut[];
  jobs: ScanJobOut[];
  progress: ScanProgress;
}

// Monitoring

export type MonitorFrequency = "daily" | "weekly" | "monthly";
export type MonitorOutcome = "queued" | "already_active" | "asset_not_verified";

/** What one completed assessment stored, and how it differs from the one before it. */
export interface MonitorAssessmentOut {
  scan_id: string;
  finished_at: string | null;
  posture_score: number | null;
  findings: number | null;
  new: number | null;
  /** Null, like `no_longer_detected`, for an assessment stored before these were recorded. */
  returned: number | null;
  no_longer_detected: number | null;
}

export interface MonitorOut {
  id: string;
  asset_id: string;
  asset_name: string;
  hostname: string;
  asset_verified: boolean;
  frequency: MonitorFrequency;
  next_run_at: string;
  last_run_at: string | null;
  last_outcome: MonitorOutcome | null;
  latest: MonitorAssessmentOut | null;
  previous: MonitorAssessmentOut | null;
  created_at: string;
  updated_at: string;
}

// AI analyst

export interface AiStatusOut {
  available: boolean;
}

export type AnalysisStatus = "queued" | "running" | "ready" | "failed";

export interface AnalysisSummaryOut {
  id: string;
  scan_id: string;
  asset_id: string;
  hostname: string;
  status: AnalysisStatus;
  error: string | null;
  model: string | null;
  created_at: string;
  completed_at: string | null;
}

/** The title, severity, and hostname are the finding's own; the rest was written by the model. */
export interface AnalysisItem {
  finding_id: string;
  title: string;
  severity: Severity;
  hostname: string;
  explanation: string;
  impact: string;
  steps: string[];
}

export interface AnalysisOut extends AnalysisSummaryOut {
  result: { summary: string; findings_total: number; findings: AnalysisItem[] } | null;
}

// Infrastructure

export type PortState = "open" | "closed" | "unknown";

/** What one assessment saw of the server of one hostname. */
export interface InfrastructureSnapshot {
  addresses: string[];
  ports: { port: number; state: PortState }[];
  certificate: {
    subject: string;
    issuer: string;
    not_before: string;
    not_after: string;
    fingerprint_sha256: string;
  } | null;
  tls_versions: string[];
  tls_versions_unknown: string[];
}

export interface InfrastructureChange {
  kind: "addresses" | "ports" | "certificate" | "tls_versions";
  removed: string[];
  added: string[];
}

export interface InfrastructureHostOut {
  asset_id: string;
  asset_name: string;
  hostname: string;
  scan_id: string | null;
  assessed_at: string | null;
  snapshot: InfrastructureSnapshot | null;
  compared_with: string | null;
  changes: InfrastructureChange[];
  technologies: { category: string; name: string; version: string | null }[];
}
