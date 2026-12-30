import { Suspense } from "react";
import type { Metadata } from "next";
import { MonitoringView } from "@/components/monitoring/monitoring-view";
import { PageSkeleton } from "@/components/ui/page-skeleton";

export const metadata: Metadata = { title: "Monitoring" };

export default function MonitoringPage() {
  return (
    <Suspense fallback={<PageSkeleton label="Loading the schedules" />}>
      <MonitoringView />
    </Suspense>
  );
}
