import { cn } from "@/shared/lib/utils";

/**
 * Same-origin copy of the bunny badge. The QR renderer draws the centre logo
 * onto a canvas, so a cross-origin URL (rout.be) is blocked by CORS and wipes
 * the preview — this local asset always loads.
 */
const bunnySrc = "/img/logo.png";
const logoSrc = "/logo.svg";

/**
 * Theme-aware vector mark. `/logo.svg` is a clean, transparent outline of the
 * ROUT bunny; it is painted through a CSS mask so it inherits `currentColor`
 * (white in dark mode, near-black in light mode).
 */

interface RoutLogoProps {
  className?: string;
  size?: number;
  showWordmark?: boolean;
}

/**
 * ROUT brand lockup — official rout.be badge mark + monospace wordmark.
 * The mark is the canonical colour logo (public/img/logo.png), mirrored from
 * https://rout.be/img/logo.png, so header, footer, favicon and social cards
 * all resolve to the same asset.
 */
/** Static size classes (no inline styles: auth documents forbid them). */
const LOGO_SIZES: Record<number, { mark: string; wordmark: string }> = {
  20: { mark: "h-5 w-5", wordmark: "text-[12px]" },
  22: { mark: "h-[22px] w-[22px]", wordmark: "text-[14px]" },
  24: { mark: "h-6 w-6", wordmark: "text-[15px]" },
  26: { mark: "h-[26px] w-[26px]", wordmark: "text-[16px]" },
  28: { mark: "h-7 w-7", wordmark: "text-[17px]" },
};

export function RoutLogo({ className, size = 28, showWordmark = true }: RoutLogoProps) {
  const sizes = LOGO_SIZES[size] ?? LOGO_SIZES[28]!;
  return (
    <span className={cn("inline-flex items-center gap-2.5 leading-none", className)}>
      <span
        role="img"
        aria-label="ROUT"
        className={cn(
          "rout-logo-mark block shrink-0 bg-current align-middle text-foreground",
          sizes.mark,
        )}
      />
      {showWordmark && (
        <span
          className={cn(
            "font-brand relative top-px font-bold leading-none tracking-[0.16em] text-foreground",
            sizes.wordmark,
          )}
        >
          ROUT
        </span>
      )}
    </span>
  );
}

// QR codes rasterise the mark onto a canvas, where `currentColor` has no
// context — those keep using the full-colour raster badge.
export { logoSrc as routLogoSrc, bunnySrc as routBunnySrc };
