import { Badge, type BadgeTone } from "@/components/ui/badge";
import type { Severity } from "@/lib/api/types";
import { titleCase } from "@/lib/format";

const severityTones: Record<Severity, BadgeTone> = {
  critical: "danger",
  high: "accent",
  medium: "warning",
  low: "info",
  info: "neutral",
};

export function SeverityBadge({ severity }: { severity: Severity }) {
  return <Badge tone={severityTones[severity]}>{titleCase(severity)}</Badge>;
}
