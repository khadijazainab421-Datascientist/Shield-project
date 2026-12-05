import type { Metadata } from "next";
import { ComingSoon } from "@/components/ui/states";
import { PageHeader } from "@/components/ui/page-header";

export const metadata: Metadata = { title: "Website Scans" };

export default function WebsiteScansPage() {
  return (
    <>
      <PageHeader
        title="Website Scans"
        description="Configuration assessments of verified websites."
      />
      <ComingSoon
        title="Website scans are not available yet"
        description="The scan engine is not connected to this console, so there are no scans, no results and no scan history to show."
        planned={[
          "Start a scan of a verified asset",
          "Per-host assessment results",
          "Scan history and progress",
          "Rule-by-rule outcome",
        ]}
      />
    </>
  );
}
