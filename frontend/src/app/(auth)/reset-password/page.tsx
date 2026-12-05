import type { Metadata } from "next";
import Link from "next/link";
import { AuthCard } from "@/components/auth/auth-card";
import { ResetPasswordForm } from "@/components/auth/reset-password-form";

export const metadata: Metadata = { title: "Reset password" };

export default async function ResetPasswordPage({
  searchParams,
}: {
  searchParams: Promise<{ token?: string }>;
}) {
  const { token } = await searchParams;
  return (
    <AuthCard
      title="Choose a new password"
      description="This signs out every other session on your account."
      footer={
        <Link href="/login" className="text-accent-400 transition-colors hover:text-accent">
          Back to sign in
        </Link>
      }
    >
      <ResetPasswordForm token={token ?? ""} />
    </AuthCard>
  );
}
