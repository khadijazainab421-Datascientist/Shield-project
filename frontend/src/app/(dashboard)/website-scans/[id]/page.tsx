import type { Metadata } from "next";
import { ScanDetailView } from "@/components/scans/scan-detail-view";

export const metadata: Metadata = { title: "Assessment" };

export default async function ScanPage({ params }: { params: Promise<{ id: string }> }) {
  const { id } = await params;
  return <ScanDetailView scanId={id} />;
}
