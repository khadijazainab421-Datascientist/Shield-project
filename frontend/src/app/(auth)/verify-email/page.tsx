import type { Metadata } from "next";
import { VerifyEmailForm } from "@/components/auth/verify-email-form";

export const metadata: Metadata = { title: "Verify email" };

/**
 * The page the verification email links to. Unlike the other pages of this
 * group it does not send a signed-in visitor back to the console: someone who
 * registered a moment ago is still signed in when the email arrives.
 */
export default async function VerifyEmailPage({
  searchParams,
}: {
  searchParams: Promise<{ token?: string }>;
}) {
  const { token } = await searchParams;
  return (
    <div className="w-full max-w-md">
      <div className="rounded-xl border border-line bg-navy-800/90 p-6 shadow-2xl sm:p-8">
        <h1 className="text-xl font-semibold tracking-tight text-white">Verify your email</h1>
        <p className="mt-1 text-sm text-ink-muted">
          A verified email address is required before an assessment can be started.
        </p>
        <div className="mt-6">
          <VerifyEmailForm token={token ?? ""} />
        </div>
      </div>
    </div>
  );
}
