import { Suspense } from "react";
import type { Metadata } from "next";
import { ScansView } from "@/components/scans/scans-view";
import { PageSkeleton } from "@/components/ui/page-skeleton";

export const metadata: Metadata = { title: "Website Scans" };

export default function WebsiteScansPage() {
  return (
    <Suspense fallback={<PageSkeleton label="Loading the assessments" />}>
      <ScansView />
    </Suspense>
  );
}
