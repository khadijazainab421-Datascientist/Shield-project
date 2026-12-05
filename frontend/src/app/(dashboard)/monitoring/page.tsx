import type { Metadata } from "next";
import { ComingSoon } from "@/components/ui/states";
import { PageHeader } from "@/components/ui/page-header";

export const metadata: Metadata = { title: "Monitoring" };

export default function MonitoringPage() {
  return (
    <>
      <PageHeader
        title="Monitoring"
        description="Continuous checks and alerts."
      />
      <ComingSoon
        title="Monitoring is not available yet"
        description="No checks are scheduled and no alerts have been raised. The API exposes no monitoring data, so this page shows no uptime, trends or incidents."
        planned={[
          "Scheduled re-assessment",
          "Change alerts",
          "Uptime checks",
          "Alert destinations",
        ]}
      />
    </>
  );
}
