import { cn } from "@/shared/lib/utils";

/**
 * Flat ROUT brand loader.
 *
 * Replaces the generic grey skeleton blocks: an even surface with generous
 * padding and the centred ROUT rabbit, breathing softly. It fades out as the
 * real content fades in, so there is never an abrupt block-to-content jump.
 */
export function BrandLoader({
  className,
  label = "Laden…",
  size: _size = 44,
}: {
  className?: string;
  label?: string;
  size?: number;
}) {
  return (
    <div
      role="status"
      aria-busy="true"
      aria-live="polite"
      className={cn(
        "absolute inset-0 flex items-center justify-center rounded-xl bg-muted/30 p-6 motion-safe:animate-fade-in",
        className,
      )}
    >
      <span className="sr-only">{label}</span>
      <span
        aria-hidden
        className={cn(
          "rout-brand-loader-mark block shrink-0 bg-foreground/25 motion-safe:animate-pulse",
          "h-11 w-11",
        )}
      />
    </div>
  );
}
