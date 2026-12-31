import * as React from "react";

import { DynStyle } from "@/shared/components/DynStyle";
import { cn } from "@/shared/lib/utils";

/**
 * AspectRatio without Radix: Radix hardcodes position/padding styles
 * as style attributes in SSR HTML, which CSP `style-src-attr 'none'`
 * refuses. The native aspect-ratio property does the same job.
 */
const AspectRatio = React.forwardRef<
  HTMLDivElement,
  { ratio?: number } & React.HTMLAttributes<HTMLDivElement>
>(({ ratio = 1, className, children, ...props }, ref) => (
  <DynStyle style={{ aspectRatio: ratio }}>
    <div ref={ref} className={cn("relative w-full", className)} {...props}>
      <div className="absolute inset-0">{children}</div>
    </div>
  </DynStyle>
));
AspectRatio.displayName = "AspectRatio";

export { AspectRatio };
