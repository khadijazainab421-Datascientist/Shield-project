"use client";

import { useRouter } from "next/navigation";
import { ArrowLeft } from "lucide-react";
import { AssetForm } from "@/components/assets/asset-form";
import { useSession } from "@/components/providers/session-provider";
import { useToast } from "@/components/providers/toast-provider";
import { ButtonLink } from "@/components/ui/button-link";
import { Card, CardBody } from "@/components/ui/card";
import { Breadcrumb } from "@/components/ui/breadcrumb";
import { PageHeader } from "@/components/ui/page-header";
import { Skeleton } from "@/components/ui/skeleton";
import { AuthRequired, EmptyState } from "@/components/ui/states";

/**
 * `/assets/new`: the same form the dialog on the assets page uses, on a page of
 * its own so that it can be opened directly. A created asset opens its detail
 * page, where ownership is verified.
 */
export function NewAssetView() {
  const router = useRouter();
  const toast = useToast();
  const { status, can } = useSession();
  const signedIn = status === "authenticated";
  const canCreate = can("asset.create");

  return (
    <>
      <Breadcrumb items={[{ label: "Assets", href: "/assets" }, { label: "New asset" }]} />
      <PageHeader
        title="New asset"
        description="Only add hostnames your organization owns or is authorized to assess. Ownership is verified before an asset can be scanned."
      />

      <Card className="max-w-2xl">
        <CardBody>
          {status === "loading" ? (
            <div className="space-y-4" aria-busy="true" aria-label="Loading">
              {[0, 1, 2, 3].map((row) => (
                <Skeleton key={row} className="h-10 w-full" />
              ))}
            </div>
          ) : !signedIn ? (
            <AuthRequired feature="Assets" />
          ) : !canCreate ? (
            <EmptyState
              title="Your role cannot add assets"
              description="Adding an asset needs the asset.create permission. An administrator of your organization can grant it."
              action={
                <ButtonLink href="/assets" variant="secondary" size="sm">
                  Back to assets
                </ButtonLink>
              }
            />
          ) : (
            <AssetForm
              idPrefix="new-asset"
              onCancel={() => router.push("/assets")}
              onCreated={(asset) => {
                toast.push({
                  tone: "success",
                  title: "Asset added",
                  description: `${asset.hostname} is pending ownership verification.`,
                });
                router.push(`/assets/${asset.id}`);
              }}
            />
          )}
        </CardBody>
      </Card>

      {signedIn ? (
        <p className="mt-4 text-xs text-ink-faint">
          <ButtonLink href="/assets" variant="ghost" size="sm">
            <ArrowLeft className="h-4 w-4" />
            All assets
          </ButtonLink>
        </p>
      ) : null}
    </>
  );
}
