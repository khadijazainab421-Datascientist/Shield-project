import { Suspense } from "react";
import type { Metadata } from "next";
import { AssetDetailView } from "@/components/assets/asset-detail-view";
import { PageSkeleton } from "@/components/ui/page-skeleton";

export const metadata: Metadata = { title: "Asset" };

export default async function AssetPage({ params }: { params: Promise<{ id: string }> }) {
  const { id } = await params;
  return (
    <Suspense fallback={<PageSkeleton label="Loading the asset" />}>
      <AssetDetailView assetId={id} />
    </Suspense>
  );
}
