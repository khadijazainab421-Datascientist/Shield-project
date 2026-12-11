import type { Metadata } from "next";
import { FindingDetailView } from "@/components/findings/finding-detail-view";

export const metadata: Metadata = { title: "Finding" };

export default async function FindingPage({ params }: { params: Promise<{ id: string }> }) {
  const { id } = await params;
  return <FindingDetailView findingId={id} />;
}
