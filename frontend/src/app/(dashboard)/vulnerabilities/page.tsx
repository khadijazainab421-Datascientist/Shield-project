import type { Metadata } from "next";
import { ComingSoon } from "@/components/ui/states";
import { PageHeader } from "@/components/ui/page-header";

export const metadata: Metadata = { title: "Vulnerabilities" };

export default function VulnerabilitiesPage() {
  return (
    <>
      <PageHeader
        title="Vulnerabilities"
        description="Weaknesses found by assessments."
      />
      <ComingSoon
        title="No vulnerability data available"
        description="There are no findings in this console. Nothing has been scanned, and no vulnerability count or severity is shown until the API provides one."
        planned={[
          "Findings by severity",
          "Per-asset finding list",
          "Status and remediation tracking",
          "Triage workflow",
        ]}
      />
    </>
  );
}
