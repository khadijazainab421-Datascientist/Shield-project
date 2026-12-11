import { Badge } from "@/components/ui/badge";
import type { ReportStatus } from "@/lib/api/types";
import { REPORT_STATUS } from "./report-labels";

export function ReportStatusBadge({ status }: { status: ReportStatus }) {
  const { label, tone } = REPORT_STATUS[status];
  return <Badge tone={tone}>{label}</Badge>;
}
