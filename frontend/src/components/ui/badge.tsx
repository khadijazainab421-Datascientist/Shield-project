import type { ReactNode } from "react";
import { cn } from "@/lib/cn";
import type { Role, VerificationStatus } from "@/lib/api/types";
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

export function RoleBadge({ role }: { role: Role }) {
  return <Badge tone={role === "owner" || role === "admin" ? "accent" : "neutral"}>{titleCase(role)}</Badge>;
}

export function SoonBadge() {
  return <Badge tone="neutral">Coming soon</Badge>;
}
