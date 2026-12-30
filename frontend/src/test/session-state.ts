import type { SessionValue } from "@/components/providers/session-provider";
import type { ToastInput } from "@/components/providers/toast-provider";
import type { MeOut, Role } from "@/lib/api/types";

/** What the components under test render with instead of the real session. */
export const session: SessionValue = {
  status: "authenticated",
  me: null,
  error: null,
  notice: null,
  clearNotice: () => undefined,
  can: () => false,
  signIn: () => undefined,
  signOut: async () => undefined,
  endSession: () => undefined,
  refresh: () => undefined,
};

/** The toasts the components under test pushed. */
export const toastCalls: ToastInput[] = [];

const VIEWER = [
  "organization.read",
  "members.read",
  "asset.read",
  "verification.read",
  "component.read",
  "scan.read",
  "finding.read",
  "report.read",
  "dashboard.read",
  "monitor.read",
  "analysis.read",
  "report.download",
];
const ANALYST = [
  ...VIEWER,
  "asset.create",
  "asset.verify",
  "scan.create",
  "scan.cancel",
  "finding.triage",
  "report.create",
  "monitor.manage",
  "analysis.create",
];
const ADMIN = [...ANALYST, "asset.update", "asset.delete", "audit.read", "members.manage"];
const OWNER = [...ADMIN, "members.manage_owner", "organization.update", "organization.delete"];

/** The permissions of a role, as the API's permission matrix lists them. */
export const PERMISSIONS: Record<Role, readonly string[]> = {
  viewer: VIEWER,
  analyst: ANALYST,
  admin: ADMIN,
  owner: OWNER,
};

export const VIEWER_ID = "11111111-1111-4111-8111-111111111111";
export const OTHER_MEMBER_ID = "22222222-2222-4222-8222-222222222222";

export function makeMe(role: Role = "owner"): MeOut {
  return {
    user: {
      id: VIEWER_ID,
      email: "owner@example.com",
      full_name: "Test Owner",
      email_verified: true,
      created_at: "2026-01-01T00:00:00Z",
    },
    organization: {
      id: "33333333-3333-4333-8333-333333333333",
      name: "Example Org",
      slug: "example-org",
      created_at: "2026-01-01T00:00:00Z",
      updated_at: "2026-01-01T00:00:00Z",
    },
    role,
    permissions: [...PERMISSIONS[role]],
    session_id: "44444444-4444-4444-8444-444444444444",
    csrf_token: "csrf-token",
  };
}

/** Renders as a signed-in member of the given role. */
export function signInAs(role: Role = "owner"): void {
  const permissions = PERMISSIONS[role];
  session.status = "authenticated";
  session.me = makeMe(role);
  session.can = (permission: string) => permissions.includes(permission);
}

/** Renders as a visitor without a session. */
export function signOut(): void {
  session.status = "anonymous";
  session.me = null;
  session.can = () => false;
}
