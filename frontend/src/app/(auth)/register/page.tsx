import type { Metadata } from "next";
import Link from "next/link";
import { AuthCard } from "@/components/auth/auth-card";
import { RegisterForm } from "@/components/auth/register-form";

export const metadata: Metadata = { title: "Create account" };

export default function RegisterPage() {
  return (
    <AuthCard
      title="Create your workspace"
      description="One account creates one organization, and you become its owner."
      footer={
        <>
          Already have an account?{" "}
          <Link href="/login" className="text-accent-400 transition-colors hover:text-accent">
            Sign in
          </Link>
        </>
      }
    >
      <RegisterForm />
    </AuthCard>
  );
}
