import type { NotificationOut } from "@/lib/api/types";

const ID = /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i;

/** The page a notification is about, or `null`. Only an identifier becomes part of a link. */
export function notificationHref(notification: NotificationOut): string | null {
  const id = (key: string): string | null => {
    const value = notification.payload[key];
    return typeof value === "string" && ID.test(value) ? value : null;
  };
  // These name their assessment as well, so the more specific page comes first.
  const report = id("report_id");
  if (report) return `/reports/${report}`;
  const analysis = id("analysis_id");
  if (analysis) return `/ai-analyst?analysis=${analysis}`;
  const finding = id("finding_id");
  if (finding) return `/vulnerabilities/${finding}`;
  const scan = id("scan_id");
  if (scan) return `/website-scans/${scan}`;
  const asset = id("asset_id");
  return asset ? `/assets/${asset}` : null;
}
