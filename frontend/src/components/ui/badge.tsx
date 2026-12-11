import type { ReactNode } from "react";
import { cn } from "@/lib/cn";
import type {
  EvidenceStatus,
  Role,
  ScanJobStatus,
  ScanStatus,
  Severity,
  TriageStatus,
  VerificationState,
  VerificationStatus,
} from "@/lib/api/types";
import {
  evidenceLabels,
  scanJobStatusLabels,
  scanStatusLabels,
  severityLabels,
  triageLabels,
  verificationStateLabels,
} from "@/lib/labels";
import { titleCase } from "@/lib/format";

export type BadgeTone = "neutral" | "accent" | "success" | "warning" | "danger" | "info";

const tones: Record<BadgeTone, string> = {
  neutral: "border-line bg-navy-700/60 text-ink-muted",
  accent: "border-accent/30 bg-accent/10 text-accent-400",
  success: "border-ok/30 bg-ok/10 text-ok",
  warning: "border-warn/30 bg-warn/10 text-warn",
  danger: "border-danger/30 bg-danger/10 text-danger",
  info: "border-info/30 bg-info/10 text-info",
};

export function Badge({
  tone = "neutral",
  children,
  className,
}: {
  tone?: BadgeTone;
  children: ReactNode;
  className?: string;
}) {
  return (
    <span
      className={cn(
        "inline-flex items-center gap-1.5 rounded-full border px-2 py-0.5 text-[11px] font-medium whitespace-nowrap",
        tones[tone],
        className,
      )}
    >
      {children}
    </span>
  );
}

const verificationTones: Record<VerificationStatus, { tone: BadgeTone; label: string }> = {
  verified: { tone: "success", label: "Verified" },
  pending_verification: { tone: "warning", label: "Pending" },
  revoked: { tone: "danger", label: "Revoked" },
};

export function VerificationBadge({ status }: { status: VerificationStatus }) {
  const { tone, label } = verificationTones[status];
  return <Badge tone={tone}>{label}</Badge>;
}

// A severity badge is never a solid fill, so a "high" badge cannot be
// mistaken for an action.
const verificationStateTones: Record<VerificationState, BadgeTone> = {
  pending: "warning",
  verified: "success",
  failed: "danger",
  expired: "neutral",
  superseded: "neutral",
  cancelled: "neutral",
};

/** The state of one ownership challenge. */
export function VerificationStateBadge({ status }: { status: VerificationState }) {
  return <Badge tone={verificationStateTones[status]}>{verificationStateLabels[status]}</Badge>;
}

const severityTones: Record<Severity, BadgeTone> = {
  critical: "danger",
  high: "accent",
  medium: "warning",
  low: "info",
  info: "neutral",
};

export function SeverityBadge({ severity }: { severity: Severity }) {
  return <Badge tone={severityTones[severity]}>{severityLabels[severity]}</Badge>;
}

const evidenceTones: Record<EvidenceStatus, BadgeTone> = {
  evidence_confirmed: "success",
  version_indicator: "info",
  informational: "neutral",
};

export function EvidenceBadge({ status }: { status: EvidenceStatus }) {
  return <Badge tone={evidenceTones[status]}>{evidenceLabels[status]}</Badge>;
}

const triageTones: Record<TriageStatus, BadgeTone> = {
  open: "neutral",
  in_progress: "info",
  accepted: "warning",
  false_positive: "neutral",
  resolved: "success",
};

export function TriageBadge({ status }: { status: TriageStatus }) {
  return <Badge tone={triageTones[status]}>{triageLabels[status]}</Badge>;
}

const scanStatusTones: Record<ScanStatus, BadgeTone> = {
  queued: "neutral",
  running: "info",
  completed: "success",
  failed: "danger",
  cancelled: "warning",
};

export function ScanStatusBadge({ status }: { status: ScanStatus }) {
  return <Badge tone={scanStatusTones[status]}>{scanStatusLabels[status]}</Badge>;
}

const scanJobStatusTones: Record<ScanJobStatus, BadgeTone> = {
  queued: "neutral",
  running: "info",
  completed: "success",
  failed: "danger",
  skipped: "neutral",
  not_assessed: "warning",
};

export function ScanJobStatusBadge({ status }: { status: ScanJobStatus }) {
  return <Badge tone={scanJobStatusTones[status]}>{scanJobStatusLabels[status]}</Badge>;
}

export function RoleBadge({ role }: { role: Role }) {
  return <Badge tone={role === "owner" || role === "admin" ? "accent" : "neutral"}>{titleCase(role)}</Badge>;
}

export function SoonBadge({ label = "Coming soon" }: { label?: string }) {
  return <Badge tone="neutral">{label}</Badge>;
}
