"use client";

import { useState } from "react";
import { DeleteOrganizationDialog } from "@/components/settings/delete-organization-dialog";
import { useSession } from "@/components/providers/session-provider";
import { Button } from "@/components/ui/button";
import { Card, CardBody, CardHeader } from "@/components/ui/card";

/** Shown to the owner only; the API enforces the same permission. */
export function DeleteOrganizationCard() {
  const { me, can } = useSession();
  const [open, setOpen] = useState(false);
  if (!me || !can("organization.delete")) return null;

  return (
    <Card className="border-danger/30">
      <CardHeader
        title="Delete organization"
        description="Ends access for every member at once. This cannot be undone from the console."
      />
      <CardBody>
        <Button variant="danger" onClick={() => setOpen(true)}>
          Delete organization
        </Button>
      </CardBody>
      {open ? <DeleteOrganizationDialog organization={me.organization} onClose={() => setOpen(false)} /> : null}
    </Card>
  );
}
