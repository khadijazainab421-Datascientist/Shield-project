import { cn } from "@/lib/cn";

export type DotTone = "ok" | "warn" | "danger" | "idle";

const colors: Record<DotTone, string> = {
  ok: "bg-ok",
  warn: "bg-warn",
  danger: "bg-danger",
  idle: "bg-ink-faint",
};

export function StatusDot({ tone, pulse = false }: { tone: DotTone; pulse?: boolean }) {
  return (
    <span className="relative flex h-2 w-2 shrink-0">
      {pulse ? (
        <span className={cn("absolute inset-0 animate-ping rounded-full opacity-60", colors[tone])} />
      ) : null}
      <span className={cn("relative h-2 w-2 rounded-full", colors[tone])} />
    </span>
  );
}
