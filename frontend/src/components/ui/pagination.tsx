"use client";

import { Button } from "@/components/ui/button";
import { cn } from "@/lib/cn";

interface PaginationProps {
  offset: number;
  limit: number;
  total: number;
  /** How many rows the page holds; the last page may hold fewer than `limit`. */
  count?: number;
  onOffsetChange: (offset: number) => void;
  className?: string;
}

/** The footer of a list: what is shown, which page it is, and the two moves. */
export function Pagination({ offset, limit, total, count, onOffsetChange, className }: PaginationProps) {
  if (total <= 0) return null;
  const shown = count ?? Math.min(limit, total - offset);
  const page = Math.floor(offset / limit) + 1;
  const pages = Math.max(1, Math.ceil(total / limit));
  return (
    <div
      className={cn(
        "flex flex-wrap items-center justify-between gap-3 border-t border-line px-5 py-3 text-xs text-ink-muted",
        className,
      )}
    >
      <span>
        Showing {offset + 1}–{offset + shown} of {total} · Page {page} of {pages}
      </span>
      <div className="flex gap-2">
        <Button
          variant="secondary"
          size="sm"
          disabled={offset === 0}
          onClick={() => onOffsetChange(Math.max(0, offset - limit))}
          aria-label="Previous page"
        >
          Previous
        </Button>
        <Button
          variant="secondary"
          size="sm"
          disabled={offset + limit >= total}
          onClick={() => onOffsetChange(offset + limit)}
          aria-label="Next page"
        >
          Next
        </Button>
      </div>
    </div>
  );
}
