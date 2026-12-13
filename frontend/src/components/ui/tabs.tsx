"use client";

import { useRef, type KeyboardEvent, type ReactNode } from "react";
import { cn } from "@/lib/cn";

export interface TabItem {
  id: string;
  label: string;
  icon?: ReactNode;
  badge?: ReactNode;
}

interface TabsProps {
  /** Prefix of the element ids, so several tab lists can share a page. */
  baseId: string;
  items: readonly TabItem[];
  value: string;
  onChange: (id: string) => void;
  /** What the tabs switch between, for screen readers. */
  label: string;
  className?: string;
}

export function tabId(baseId: string, id: string): string {
  return `${baseId}-tab-${id}`;
}

export function panelId(baseId: string, id: string): string {
  return `${baseId}-panel-${id}`;
}

/** A tab list. The arrow keys, Home, and End move between the tabs. */
export function Tabs({ baseId, items, value, onChange, label, className }: TabsProps) {
  const buttons = useRef<Record<string, HTMLButtonElement | null>>({});

  const onKeyDown = (event: KeyboardEvent<HTMLDivElement>) => {
    const index = items.findIndex((item) => item.id === value);
    if (index < 0 || items.length === 0) return;
    let next: number | null = null;
    if (event.key === "ArrowRight") next = (index + 1) % items.length;
    else if (event.key === "ArrowLeft") next = (index - 1 + items.length) % items.length;
    else if (event.key === "Home") next = 0;
    else if (event.key === "End") next = items.length - 1;
    if (next === null) return;
    event.preventDefault();
    const id = items[next].id;
    onChange(id);
    buttons.current[id]?.focus();
  };

  return (
    <div
      role="tablist"
      aria-label={label}
      onKeyDown={onKeyDown}
      // The list wraps instead of scrolling sideways: a tab that does not fit is
      // then on the next line and not out of sight, which matters when a link
      // opens the page with a tab selected.
      className={cn("flex flex-wrap gap-x-1 border-b border-line", className)}
    >
      {items.map((item) => {
        const selected = item.id === value;
        return (
          <button
            key={item.id}
            ref={(element) => {
              buttons.current[item.id] = element;
            }}
            type="button"
            role="tab"
            id={tabId(baseId, item.id)}
            aria-selected={selected}
            aria-controls={panelId(baseId, item.id)}
            tabIndex={selected ? 0 : -1}
            onClick={() => onChange(item.id)}
            className={cn(
              "flex shrink-0 items-center gap-2 border-b-2 px-3 py-2.5 text-sm font-medium transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-accent/60",
              selected ? "border-accent text-white" : "border-transparent text-ink-muted hover:text-ink",
            )}
          >
            {item.icon}
            {item.label}
            {item.badge}
          </button>
        );
      })}
    </div>
  );
}

/** The content of the selected tab. */
export function TabPanel({
  baseId,
  id,
  active,
  children,
  className,
}: {
  baseId: string;
  id: string;
  active: boolean;
  children: ReactNode;
  className?: string;
}) {
  if (!active) return null;
  return (
    <div
      role="tabpanel"
      id={panelId(baseId, id)}
      aria-labelledby={tabId(baseId, id)}
      tabIndex={0}
      className={cn("animate-fade-in focus-visible:outline-none", className)}
    >
      {children}
    </div>
  );
}
