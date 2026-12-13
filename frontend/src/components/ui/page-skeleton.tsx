import { Skeleton } from "./skeleton";

/** The shape of a page while it is being prepared. */
export function PageSkeleton({ label = "Loading the page" }: { label?: string }) {
  return (
    <div aria-busy="true" aria-label={label}>
      <Skeleton className="h-8 w-56" />
      <Skeleton className="mt-3 h-4 w-96 max-w-full" />
      <div className="mt-6 space-y-3 rounded-xl border border-line bg-navy-800/85 px-5 py-4">
        {[0, 1, 2, 3, 4].map((row) => (
          <Skeleton key={row} className="h-10 w-full" />
        ))}
      </div>
    </div>
  );
}
