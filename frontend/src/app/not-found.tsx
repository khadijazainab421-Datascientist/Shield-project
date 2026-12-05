import Link from "next/link";

export default function NotFound() {
  return (
    <main className="flex min-h-screen flex-col items-center justify-center px-6 text-center">
      <p className="font-mono text-sm text-accent">404</p>
      <h1 className="mt-2 text-2xl font-semibold tracking-tight text-white">This page does not exist</h1>
      <p className="mt-2 max-w-md text-sm text-ink-muted">
        The address you followed is not part of the CyberShield console.
      </p>
      <Link
        href="/"
        className="mt-6 inline-flex h-10 items-center rounded-lg bg-accent px-4 text-sm font-medium text-white transition-colors hover:bg-accent-400"
      >
        Back to overview
      </Link>
    </main>
  );
}
