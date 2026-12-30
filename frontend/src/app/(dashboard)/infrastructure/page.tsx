import { Suspense } from "react";
import type { Metadata } from "next";
import { InfrastructureView } from "@/components/infrastructure/infrastructure-view";
import { PageSkeleton } from "@/components/ui/page-skeleton";

export const metadata: Metadata = { title: "Infrastructure" };

export default function InfrastructurePage() {
  return (
    <Suspense fallback={<PageSkeleton label="Loading the servers" />}>
      <InfrastructureView />
    </Suspense>
  );
}
