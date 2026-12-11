import { Suspense } from "react";
import type { Metadata } from "next";
import { FindingsView } from "@/components/findings/findings-view";
import { PageSkeleton } from "@/components/ui/page-skeleton";

export const metadata: Metadata = { title: "Vulnerabilities" };

export default function VulnerabilitiesPage() {
  return (
    <Suspense fallback={<PageSkeleton label="Loading the findings" />}>
      <FindingsView />
    </Suspense>
  );
}
