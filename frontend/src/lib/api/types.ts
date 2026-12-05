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

export interface ApiErrorEnvelope {
  error: {
    code: string;
    message: string;
    details?: Record<string, unknown>;
    request_id?: string;
  };
}
