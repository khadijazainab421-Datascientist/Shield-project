"use client";

import { CircleAlert } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";

export default function DashboardError({ reset }: { error: Error & { digest?: string }; reset: () => void }) {
  return (
    <Card className="flex flex-col items-center px-6 py-16 text-center" role="alert">
      <div className="flex h-12 w-12 items-center justify-center rounded-full border border-danger/30 bg-danger/10 text-danger">
        <CircleAlert className="h-5 w-5" />
      </div>
      <h1 className="mt-4 text-lg font-semibold text-white">This page could not be shown</h1>
      <p className="mt-1.5 max-w-sm text-sm text-ink-muted">
        An unexpected error occurred while rendering the page. Nothing was changed.
      </p>
      <Button variant="secondary" className="mt-6" onClick={reset}>
        Try again
      </Button>
    </Card>
  );
}
