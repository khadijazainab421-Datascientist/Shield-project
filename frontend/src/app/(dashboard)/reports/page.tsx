import type { Metadata } from "next";
import { ComingSoon } from "@/components/ui/states";
import { PageHeader } from "@/components/ui/page-header";

export const metadata: Metadata = { title: "Reports" };

export default function ReportsPage() {
  return (
    <>
      <PageHeader
        title="Reports"
        description="Exportable summaries of your security posture."
      />
      <ComingSoon
        title="Reports are not available yet"
        description="A report is built from scan results, and there are none. No report, export or scheduled summary exists in this build."
        planned={[
          "Posture summary",
          "Per-asset report",
          "PDF and CSV export",
          "Scheduled delivery",
        ]}
      />
    </>
  );
}
