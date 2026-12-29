"use client";

import { useState } from "react";
import { Building2, ScrollText, Shield, User } from "lucide-react";
import { AuditLogCard } from "@/components/settings/audit-log-card";
import { DeleteOrganizationCard } from "@/components/settings/delete-organization-card";
import { MembersCard } from "@/components/settings/members-card";
import { OrganizationForm } from "@/components/settings/organization-form";
import { PasswordForm } from "@/components/settings/password-form";
import { ProfileForm } from "@/components/settings/profile-form";
import { SessionsCard } from "@/components/settings/sessions-card";
import { useSession } from "@/components/providers/session-provider";
import { Card } from "@/components/ui/card";
import { PageHeader } from "@/components/ui/page-header";
import { AuthRequired } from "@/components/ui/states";
import { cn } from "@/lib/cn";

type Tab = "profile" | "security" | "organization" | "audit";

const TABS: { id: Tab; label: string; icon: typeof User; permission?: string }[] = [
  { id: "profile", label: "Profile", icon: User },
  { id: "security", label: "Security", icon: Shield },
  { id: "organization", label: "Organization", icon: Building2 },
  { id: "audit", label: "Audit log", icon: ScrollText, permission: "audit.read" },
];

export default function SettingsPage() {
  const { status, me, can } = useSession();
  const [tab, setTab] = useState<Tab>("profile");

  return (
    <>
      <PageHeader
        title="Settings"
        description={me ? `Account and organization settings for ${me.user.email}.` : undefined}
      />

      {status !== "authenticated" ? (
        <Card>
          <AuthRequired feature="Settings" />
        </Card>
      ) : (
        <div className="grid gap-6 lg:grid-cols-[200px_1fr]">
          <nav className="flex flex-wrap gap-1 lg:flex-col" aria-label="Settings sections">
            {TABS.filter((item) => !item.permission || can(item.permission)).map((item) => {
              const Icon = item.icon;
              const active = tab === item.id;
              return (
                <button
                  key={item.id}
                  type="button"
                  onClick={() => setTab(item.id)}
                  aria-current={active ? "true" : undefined}
                  className={cn(
                    "flex items-center gap-2 rounded-lg px-3 py-2 text-sm font-medium transition-colors",
                    active
                      ? "bg-accent/12 text-white"
                      : "text-ink-muted hover:bg-navy-700/60 hover:text-ink",
                  )}
                >
                  <Icon className={cn("h-4 w-4", active ? "text-accent" : "text-ink-faint")} />
                  {item.label}
                </button>
              );
            })}
          </nav>

          <div key={tab} className="min-w-0 animate-fade-in space-y-6">
            {tab === "profile" ? <ProfileForm /> : null}
            {tab === "security" ? (
              <>
                <PasswordForm />
                <SessionsCard />
              </>
            ) : null}
            {tab === "organization" ? (
              <>
                <OrganizationForm />
                <MembersCard />
                <DeleteOrganizationCard />
              </>
            ) : null}
            {tab === "audit" ? <AuditLogCard /> : null}
          </div>
        </div>
      )}
    </>
  );
}
