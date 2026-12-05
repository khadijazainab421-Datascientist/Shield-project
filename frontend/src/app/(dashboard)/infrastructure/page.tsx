import type { Metadata } from "next";
import { ComingSoon } from "@/components/ui/states";
import { PageHeader } from "@/components/ui/page-header";

export const metadata: Metadata = { title: "Infrastructure" };

export default function InfrastructurePage() {
  return (
    <>
      <PageHeader
        title="Infrastructure"
        description="Hosts, services and exposure beyond websites."
      />
      <ComingSoon
        title="Infrastructure views are not available yet"
        description="The API has no infrastructure data, so this page shows nothing. No hosts, ports or services have been discovered."
        planned={[
          "Discovered hosts and services",
          "Exposed ports per asset",
          "Technology inventory",
          "Exposure changes over time",
        ]}
      />
    </>
  );
}
