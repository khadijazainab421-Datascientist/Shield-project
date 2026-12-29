import type {
  AssetComponentOut,
  AssetOut,
  AuditLogOut,
  FindingCountsOut,
  FindingEventOut,
  FindingOut,
  FindingSummaryOut,
  MemberOut,
  NotificationOut,
  Page,
  ScanDetailOut,
  ScanOut,
  SeverityCounts,
  VerificationOut,
} from "@/lib/api/types";

/**
 * Objects shaped like the API's answers, for the tests. They are test data,
 * never shown by the application: every test mocks the API with them.
 */

export const ORG_ID = "33333333-3333-4333-8333-333333333333";
export const ASSET_ID = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
export const OTHER_ASSET_ID = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb";
export const SCAN_ID = "cccccccc-cccc-4ccc-8ccc-cccccccccccc";
export const OTHER_SCAN_ID = "dddddddd-dddd-4ddd-8ddd-dddddddddddd";
export const FINDING_ID = "eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee";
export const OTHER_FINDING_ID = "ffffffff-ffff-4fff-8fff-ffffffffffff";

export function page<T>(items: T[], overrides: Partial<Page<T>> = {}): Page<T> {
  return { items, total: items.length, limit: 20, offset: 0, ...overrides };
}

export function makeAsset(overrides: Partial<AssetOut> = {}): AssetOut {
  return {
    id: ASSET_ID,
    type: "website",
    name: "Customer portal",
    hostname: "app.example.com",
    scheme: "https",
    notes: null,
    verification_status: "verified",
    verification_method: "dns_txt",
    verified_at: "2026-02-01T10:00:00Z",
    verification_id: "55555555-5555-4555-8555-555555555555",
    scannable: true,
    attested_by_user_id: null,
    attested_at: "2026-01-31T09:00:00Z",
    attestation_version: "1",
    created_at: "2026-01-31T09:00:00Z",
    updated_at: "2026-02-01T10:00:00Z",
    ...overrides,
  };
}

export function makeScan(overrides: Partial<ScanOut> = {}): ScanOut {
  return {
    id: SCAN_ID,
    organization_id: ORG_ID,
    asset_id: ASSET_ID,
    requested_by_user_id: null,
    status: "completed",
    cancel_requested_at: null,
    configuration: {
      hostnames: ["app.example.com"],
      asset_ids: [ASSET_ID],
      limits: { base_timeout_seconds: 300, extra_host_timeout_seconds: 120, max_redirects: 5, max_body_bytes: 262144 },
    },
    summary: {
      rule_catalog_version: "2026.1",
      started_at: "2026-02-02T10:00:00Z",
      finished_at: "2026-02-02T10:01:12Z",
      duration_ms: 72000,
      truncated_by_deadline: false,
      requests: { http: 4, tls: 2, dns: 9 },
      hosts: [
        {
          hostname: "app.example.com",
          assessed: true,
          https_available: true,
          final_url: "https://app.example.com/",
          findings: 2,
          not_assessed: 1,
        },
      ],
      findings: { total: 2, new: 2, updated: 0, reopened: 0, by_severity: { critical: 0, high: 1, medium: 1, low: 0, info: 0 } },
      components: 3,
      posture_score: 86,
    },
    observations: [
      { host: "app.example.com", kind: "observation", detail: { kind: "robots_txt", status_code: 200 } },
      {
        host: "app.example.com",
        kind: "not_assessed",
        detail: { check_group: "dns", reason: "caa_lookup_timeout", rules: ["DNS-006"] },
      },
    ],
    error: null,
    started_at: "2026-02-02T10:00:00Z",
    finished_at: "2026-02-02T10:01:12Z",
    created_at: "2026-02-02T09:59:58Z",
    updated_at: "2026-02-02T10:01:12Z",
    ...overrides,
  };
}

export function makeScanDetail(overrides: Partial<ScanDetailOut> = {}): ScanDetailOut {
  const scan = makeScan(overrides);
  return {
    ...scan,
    scope: overrides.scope ?? [{ asset_id: ASSET_ID, hostname: "app.example.com", role: "primary" }],
    jobs: overrides.jobs ?? [
      {
        id: "66666666-6666-4666-8666-666666666666",
        hostname: "app.example.com",
        check_group: "https",
        status: "completed",
        attempt: 1,
        started_at: "2026-02-02T10:00:01Z",
        finished_at: "2026-02-02T10:00:09Z",
        duration_ms: 8000,
        error: null,
      },
      {
        id: "77777777-7777-4777-8777-777777777777",
        hostname: "app.example.com",
        check_group: "dns",
        status: "not_assessed",
        attempt: 1,
        started_at: "2026-02-02T10:00:09Z",
        finished_at: "2026-02-02T10:00:10Z",
        duration_ms: 1000,
        error: "caa_lookup_timeout",
      },
    ],
    progress: overrides.progress ?? {
      total: 2,
      queued: 0,
      running: 0,
      completed: 1,
      failed: 0,
      skipped: 0,
      not_assessed: 1,
    },
  };
}

export function makeFinding(overrides: Partial<FindingOut> = {}): FindingOut {
  return {
    id: FINDING_ID,
    asset_id: ASSET_ID,
    asset_hostname: "app.example.com",
    asset_deleted: false,
    rule_id: "TLS-001",
    rule_version: "2026.1",
    severity: "high",
    evidence_status: "evidence_confirmed",
    triage_status: "open",
    title: "The certificate chain is incomplete",
    detected_in_latest: true,
    first_seen_at: "2026-02-02T10:01:00Z",
    last_seen_at: "2026-02-02T10:01:00Z",
    triaged_at: null,
    description: "The server did not send every certificate needed to build a chain to a trusted root.",
    evidence: { host: "app.example.com", chain_length: 1, issuer: "Example CA" },
    remediation: "Configure the server to send the full chain.",
    verification_steps: "Run openssl s_client -showcerts and count the certificates.",
    references: [{ name: "RFC 8446", url: "https://www.rfc-editor.org/rfc/rfc8446" }],
    triage_note: null,
    triaged_by_user_id: null,
    first_scan_id: SCAN_ID,
    last_scan_id: SCAN_ID,
    created_at: "2026-02-02T10:01:00Z",
    updated_at: "2026-02-02T10:01:00Z",
    ...overrides,
  };
}

/**
 * The list row of a finding: the summary fields only, without the rule texts
 * and the evidence that the detail endpoint adds.
 */
export function makeFindingSummary(overrides: Partial<FindingOut> = {}): FindingSummaryOut {
  const finding = makeFinding(overrides);
  return {
    id: finding.id,
    asset_id: finding.asset_id,
    asset_hostname: finding.asset_hostname,
    asset_deleted: finding.asset_deleted,
    rule_id: finding.rule_id,
    rule_version: finding.rule_version,
    severity: finding.severity,
    evidence_status: finding.evidence_status,
    triage_status: finding.triage_status,
    title: finding.title,
    detected_in_latest: finding.detected_in_latest,
    first_seen_at: finding.first_seen_at,
    last_seen_at: finding.last_seen_at,
    triaged_at: finding.triaged_at,
  };
}

export function makeFindingEvent(overrides: Partial<FindingEventOut> = {}): FindingEventOut {
  return {
    id: "88888888-8888-4888-8888-888888888888",
    finding_id: FINDING_ID,
    event_type: "triage_changed",
    previous_status: "open",
    new_status: "in_progress",
    note: "Assigned for review.",
    actor_user_id: null,
    created_at: "2026-02-03T08:00:00Z",
    ...overrides,
  };
}

export function makeComponent(overrides: Partial<AssetComponentOut> = {}): AssetComponentOut {
  return {
    id: "99999999-9999-4999-8999-999999999999",
    asset_id: ASSET_ID,
    scan_id: SCAN_ID,
    category: "web_server",
    name: "nginx",
    version: "1.26.2",
    detection_source: "server_header",
    evidence: { header: "Server", value: "nginx/1.26.2" },
    first_seen_at: "2026-02-02T10:01:00Z",
    last_seen_at: "2026-02-02T10:01:00Z",
    current: true,
    ...overrides,
  };
}

export function makeVerification(overrides: Partial<VerificationOut> = {}): VerificationOut {
  return {
    id: "55555555-5555-4555-8555-555555555555",
    asset_id: ASSET_ID,
    method: "dns_txt",
    status: "verified",
    record_name: "_cybershield.app.example.com",
    file_url: null,
    issued_at: "2026-01-31T09:05:00Z",
    expires_at: "2026-02-07T09:05:00Z",
    verified_at: "2026-02-01T10:00:00Z",
    attempt_count: 1,
    attempts_remaining: 4,
    failure_reason: null,
    evidence: { txt: "cybershield-verification=token" },
    ...overrides,
  };
}

export function makeMember(overrides: Partial<MemberOut> = {}): MemberOut {
  return {
    user_id: "22222222-2222-4222-8222-222222222222",
    email: "analyst@example.com",
    full_name: "Test Analyst",
    role: "analyst",
    joined_at: "2026-01-02T00:00:00Z",
    ...overrides,
  };
}

export function makeSeverityCounts(overrides: Partial<SeverityCounts> = {}): SeverityCounts {
  return { critical: 0, high: 1, medium: 1, low: 0, info: 0, ...overrides };
}

export function makeCounts(overrides: Partial<FindingCountsOut> = {}): FindingCountsOut {
  const empty = makeSeverityCounts({ high: 0, medium: 0 });
  return {
    by_triage_status: {
      open: makeSeverityCounts(),
      in_progress: empty,
      accepted: empty,
      false_positive: empty,
      resolved: empty,
    },
    open_risk: makeSeverityCounts(),
    not_detected_in_latest: empty,
    from_deleted_assets: 0,
    posture_score: 86,
    provisional: true,
    formula: "100 − 25 × critical (cap 50) − 10 × high (cap 30) − 4 × medium (cap 16) − 1 × low (cap 4)",
    ...overrides,
  };
}

export function makeNotification(overrides: Partial<NotificationOut> = {}): NotificationOut {
  return {
    id: "66666666-6666-4666-8666-666666666666",
    type: "scan_completed",
    title: "Assessment completed",
    body: "The assessment of app.example.com finished with 2 findings.",
    payload: { scan_id: SCAN_ID },
    read_at: null,
    created_at: "2026-02-01T10:00:00Z",
    ...overrides,
  };
}

export function makeAuditLog(overrides: Partial<AuditLogOut> = {}): AuditLogOut {
  return {
    id: "77777777-7777-4777-8777-777777777777",
    action: "asset.updated",
    actor_user_id: "22222222-2222-4222-8222-222222222222",
    actor_role: "admin",
    resource_type: "asset",
    resource_id: ASSET_ID,
    ip_address: "192.0.2.1",
    user_agent: "Test browser",
    metadata: { fields: ["name"] },
    source: "api",
    created_at: "2026-02-01T10:00:00Z",
    ...overrides,
  };
}
