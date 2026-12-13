import type { Metadata } from "next";
import { NewAssetView } from "@/components/assets/new-asset-view";

export const metadata: Metadata = { title: "New asset" };

export default function NewAssetPage() {
  return <NewAssetView />;
}
