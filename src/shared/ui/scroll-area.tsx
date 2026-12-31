import * as React from "react";

import { cn } from "@/shared/lib/utils";

/**
 * ScrollArea without Radix: Radix renders a nonce-less <style> element
 * plus style attributes (corner variables, viewport overflow) in SSR
 * HTML, both refused by our CSP. Native overflow with a styled thin
 * scrollbar (`.rout-scroll-area` in styles.css) keeps the same API and
 * look without the overlay-scrollbar machinery.
 */
const ScrollArea = React.forwardRef<
  HTMLDivElement,
  React.HTMLAttributes<HTMLDivElement> & { type?: string; scrollHideDelay?: number }
>(({ className, children, type: _type, scrollHideDelay: _scrollHideDelay, ...props }, ref) => (
  <div
    ref={ref}
    className={cn("rout-scroll-area relative overflow-auto", className)}
    {...props}
  >
    {children}
  </div>
));
ScrollArea.displayName = "ScrollArea";

const ScrollBar = React.forwardRef<
  HTMLDivElement,
  React.HTMLAttributes<HTMLDivElement> & { orientation?: "vertical" | "horizontal" }
>(({ className, orientation = "vertical", ...props }, ref) => (
  <div
    ref={ref}
    data-orientation={orientation}
    className={cn("flex touch-none select-none transition-colors", className)}
    {...props}
  />
));
ScrollBar.displayName = "ScrollBar";

export { ScrollArea, ScrollBar };
