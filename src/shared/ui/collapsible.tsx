import * as React from "react";

import { cn } from "@/shared/lib/utils";

/**
 * Collapsible without Radix: Radix hardcodes
 * style="--radix-collapsible-content-height:…" on open content in SSR
 * HTML, which CSP `style-src-attr 'none'` refuses. Same API and
 * data-state attributes; animation via grid-template-rows.
 */

const CollapsibleContext = React.createContext<{
  open: boolean;
  toggle: () => void;
  triggerId: string;
  contentId: string;
  disabled?: boolean;
} | null>(null);

const Collapsible = React.forwardRef<
  HTMLDivElement,
  {
    open?: boolean;
    defaultOpen?: boolean;
    onOpenChange?: (open: boolean) => void;
    disabled?: boolean;
  } & React.HTMLAttributes<HTMLDivElement>
>(({ open, defaultOpen = false, onOpenChange, disabled, children, ...props }, ref) => {
  const [uncontrolled, setUncontrolled] = React.useState(defaultOpen);
  const isOpen = open ?? uncontrolled;
  const rawId = React.useId().replace(/[^a-zA-Z0-9]/g, "");
  const toggle = React.useCallback(() => {
    if (disabled) return;
    if (open === undefined) setUncontrolled(!isOpen);
    onOpenChange?.(!isOpen);
  }, [disabled, isOpen, onOpenChange, open]);
  const context = React.useMemo(
    () => ({
      open: isOpen,
      toggle,
      triggerId: `collapsible-trigger-${rawId}`,
      contentId: `collapsible-content-${rawId}`,
      disabled,
    }),
    [isOpen, toggle, rawId, disabled],
  );
  return (
    <CollapsibleContext.Provider value={context}>
      <div ref={ref} data-state={isOpen ? "open" : "closed"} data-disabled={disabled ? "" : undefined} {...props}>
        {children}
      </div>
    </CollapsibleContext.Provider>
  );
});
Collapsible.displayName = "Collapsible";

const CollapsibleTrigger = React.forwardRef<
  HTMLButtonElement,
  React.ButtonHTMLAttributes<HTMLButtonElement> & { asChild?: boolean }
>(({ asChild, children, onClick, ...props }, ref) => {
  const context = React.useContext(CollapsibleContext);
  const triggerProps = {
    id: context?.triggerId,
    "aria-expanded": context?.open ?? false,
    "aria-controls": context?.contentId,
    "data-state": context?.open ? "open" : "closed",
    disabled: context?.disabled || props.disabled,
    onClick: (event: React.MouseEvent<HTMLButtonElement>) => {
      onClick?.(event);
      if (!event.defaultPrevented) context?.toggle();
    },
  };
  if (asChild && React.isValidElement(children)) {
    return React.cloneElement(children as React.ReactElement<Record<string, unknown>>, {
      ...triggerProps,
      ref,
    });
  }
  return (
    <button ref={ref} type="button" {...props} {...triggerProps}>
      {children}
    </button>
  );
});
CollapsibleTrigger.displayName = "CollapsibleTrigger";

const CollapsibleContent = React.forwardRef<
  HTMLDivElement,
  React.HTMLAttributes<HTMLDivElement>
>(({ className, children, ...props }, ref) => {
  const context = React.useContext(CollapsibleContext);
  const open = context?.open ?? false;
  return (
    <div
      ref={ref}
      id={context?.contentId}
      data-state={open ? "open" : "closed"}
      inert={!open}
      aria-hidden={!open || undefined}
      className={cn(
        "grid overflow-hidden transition-[grid-template-rows] duration-200 ease-out motion-reduce:transition-none",
        open ? "[grid-template-rows:1fr]" : "[grid-template-rows:0fr]",
      )}
      {...props}
    >
      <div className={cn("min-h-0", className)}>{children}</div>
    </div>
  );
});
CollapsibleContent.displayName = "CollapsibleContent";

export { Collapsible, CollapsibleTrigger, CollapsibleContent };
