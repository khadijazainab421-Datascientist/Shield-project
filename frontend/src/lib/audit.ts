/** The audited actions, in words. An action that is not listed is shown as it is stored. */
export const auditActionLabels: Record<string, string> = {
  "ai.analysis_completed": "AI analysis completed",
  "ai.analysis_failed": "AI analysis failed",
  "ai.analysis_requested": "AI analysis requested",
  "asset.created": "Asset created",
  "asset.deleted": "Asset deleted",
  "asset.updated": "Asset updated",
  "asset.verification_attempted": "Asset verification attempted",
  "asset.verification_challenge_issued": "Asset verification started",
  "asset.verified": "Asset verified",
  "auth.email_verification_sent": "Verification email sent",
  "auth.email_verified": "Email address verified",
  "auth.login": "Signed in",
  "auth.login_failed": "Sign-in failed",
  "auth.logout": "Signed out",
  "auth.password_change_failed": "Password change failed",
  "auth.password_changed": "Password changed",
  "auth.password_reset": "Password reset",
  "auth.password_reset_requested": "Password reset requested",
  "auth.register": "Account registered",
  "auth.session_revoked": "Session revoked",
  "finding.triaged": "Finding triaged",
  "member.added": "Member added",
  "member.change_denied": "Member change denied",
  "member.removed": "Member removed",
  "member.role_changed": "Member role changed",
  "monitor.removed": "Schedule removed",
  "monitor.set": "Schedule set",
  "monitor.skipped": "Scheduled assessment skipped",
  "organization.deletion_denied": "Organization deletion denied",
  "organization.deletion_requested": "Organization deletion requested",
  "organization.updated": "Organization updated",
  "profile.updated": "Profile updated",
  "report.downloaded": "Report downloaded",
  "report.failed": "Report failed",
  "report.generated": "Report generated",
  "report.missing": "Report file missing",
  "report.requested": "Report requested",
  "retention.assessments_removed": "Old assessments removed",
  "scan.cancel_requested": "Assessment cancellation requested",
  "scan.cancelled": "Assessment cancelled",
  "scan.completed": "Assessment completed",
  "scan.created": "Assessment requested",
  "scan.failed": "Assessment failed",
};

export function auditActionLabel(action: string): string {
  return auditActionLabels[action] ?? action;
}

/**
 * The start of a calendar day in the reader's time zone, as the API expects it.
 * `days` moves it, so that the end of a range can be the start of the next day.
 */
export function dayStart(value: string, days = 0): string | undefined {
  const match = /^(\d{4})-(\d{2})-(\d{2})$/.exec(value);
  if (!match) return undefined;
  const date = new Date(Number(match[1]), Number(match[2]) - 1, Number(match[3]) + days);
  return Number.isNaN(date.getTime()) ? undefined : date.toISOString();
}
