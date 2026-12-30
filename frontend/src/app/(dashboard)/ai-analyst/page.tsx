import { Suspense } from "react";
import type { Metadata } from "next";
import { AnalystView } from "@/components/ai/analyst-view";
import { PageSkeleton } from "@/components/ui/page-skeleton";

export const metadata: Metadata = { title: "AI Security Analyst" };

export default function AiAnalystPage() {
  return (
    <Suspense fallback={<PageSkeleton label="Loading the analyses" />}>
      <AnalystView />
    </Suspense>
  );
}
