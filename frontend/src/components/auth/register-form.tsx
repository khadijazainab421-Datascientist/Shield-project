"use client";

import { useRouter } from "next/navigation";
import { useState, type FormEvent } from "react";
import { useSession } from "@/components/providers/session-provider";
import { Button } from "@/components/ui/button";
import { Field, Input } from "@/components/ui/input";
import { authApi } from "@/lib/api/auth";
import { ApiError } from "@/lib/api/client";

export function RegisterForm() {
  const router = useRouter();
  const { signIn } = useSession();
  const [fullName, setFullName] = useState("");
  const [email, setEmail] = useState("");
  const [organizationName, setOrganizationName] = useState("");
  const [password, setPassword] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [fieldErrors, setFieldErrors] = useState<Record<string, string>>({});

  const submit = async (event: FormEvent) => {
    event.preventDefault();
    setBusy(true);
    setError(null);
    setFieldErrors({});
    try {
      const me = await authApi.register({
        email: email.trim(),
        password,
        full_name: fullName.trim(),
        organization_name: organizationName.trim(),
      });
      signIn(me);
      router.replace("/");
    } catch (cause) {
      if (cause instanceof ApiError) {
        setError(cause.message);
        setFieldErrors(cause.fieldErrors());
      } else {
        setError("An unexpected error occurred.");
      }
    } finally {
      setBusy(false);
    }
  };

  return (
    <form onSubmit={submit} className="space-y-4">
      <Field label="Full name" htmlFor="register-name" error={fieldErrors.full_name}>
        <Input
          id="register-name"
          value={fullName}
          onChange={(event) => setFullName(event.target.value)}
          autoComplete="name"
          required
        />
      </Field>
      <Field label="Work email" htmlFor="register-email" error={fieldErrors.email}>
        <Input
          id="register-email"
          type="email"
          value={email}
          onChange={(event) => setEmail(event.target.value)}
          autoComplete="email"
          required
        />
      </Field>
      <Field
        label="Organization name"
        htmlFor="register-organization"
        error={fieldErrors.organization_name}
        hint="You become its owner. A verification email is sent to the address above."
      >
        <Input
          id="register-organization"
          value={organizationName}
          onChange={(event) => setOrganizationName(event.target.value)}
          autoComplete="organization"
          required
        />
      </Field>
      <Field
        label="Password"
        htmlFor="register-password"
        error={fieldErrors.password}
        hint="At least 12 characters, and it must not contain your email address."
      >
        <Input
          id="register-password"
          type="password"
          value={password}
          onChange={(event) => setPassword(event.target.value)}
          autoComplete="new-password"
          required
        />
      </Field>
      {error ? (
        <p className="text-xs text-danger" role="alert">
          {error}
        </p>
      ) : null}
      <Button type="submit" className="w-full" loading={busy}>
        Create account
      </Button>
    </form>
  );
}
