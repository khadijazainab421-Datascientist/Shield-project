import type { ReactNode } from "react";
import { Shield } from "lucide-react";

const POINTS = [
  "Verify ownership before anything is scanned",
  "Configuration assessment of HTTPS, TLS, headers, cookies and DNS",
  "Findings are evidence, not guesswork",
];

export default function AuthLayout({ children }: { children: ReactNode }) {
  return (
    <div className="flex min-h-screen">
      <div className="relative hidden w-1/2 flex-col justify-between overflow-hidden border-r border-line bg-navy-850 p-12 lg:flex">
        <div
          className="pointer-events-none absolute -right-24 -top-24 h-96 w-96 rounded-full bg-accent/15 blur-3xl"
          aria-hidden
        />
        <div className="relative flex items-center gap-3">
          <span className="flex h-10 w-10 items-center justify-center rounded-lg bg-accent text-white shadow-[0_10px_28px_-10px_rgba(255,90,31,0.8)]">
            <Shield className="h-5 w-5" />
          </span>
          <span className="text-lg font-semibold tracking-tight text-ink">CyberShield</span>
        </div>
        <div className="relative max-w-md">
          <h2 className="text-3xl font-semibold leading-tight tracking-tight text-white">
            Know what you own. Know what is exposed.
          </h2>
          <ul className="mt-8 space-y-4">
            {POINTS.map((point) => (
              <li key={point} className="flex items-start gap-3 text-sm text-ink-muted">
                <span className="mt-1.5 h-1.5 w-1.5 shrink-0 rounded-full bg-accent" />
                {point}
              </li>
            ))}
          </ul>
        </div>
        <p className="relative text-xs text-ink-faint">
          Findings are configuration observations, not proof of exploitability.
        </p>
      </div>

      <div className="flex flex-1 items-center justify-center px-4 py-12 sm:px-8">{children}</div>
    </div>
  );
}
