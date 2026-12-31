import * as React from "react";
import { ChevronDown } from "lucide-react";

import { cn } from "@/shared/lib/utils";

/**
 * Accordion without Radix: Radix hardcodes
 * style="--radix-accordion-content-height:…" on the content element in
 * SSR HTML, which CSP `style-src-attr 'none'` refuses. This keeps the
 * same API, classes, data-state attributes and keyboard behaviour
 * (arrows/Home/End between triggers), animates with the
 * grid-template-rows technique, and renders closed content hidden in
 * the DOM (Radix omitted it from SSR entirely).
 */

interface AccordionContextValue {
  openValues: string[];
  toggle: (value: string) => void;
  rootRef: React.RefObject<HTMLDivElement | null>;
}

const AccordionContext = React.createContext<AccordionContextValue | null>(null);
const ItemContext = React.createContext<{
  value: string;
  open: boolean;
  disabled?: boolean;
  triggerId: string;
  contentId: string;
} | null>(null);

type AccordionProps = {
  type: "single" | "multiple";
  collapsible?: boolean;
  value?: string | string[];
  defaultValue?: string | string[];
  onValueChange?: (value: never) => void;
  disabled?: boolean;
  orientation?: "vertical" | "horizontal";
  dir?: "ltr" | "rtl";
} & Omit<React.HTMLAttributes<HTMLDivElement>, "defaultValue" | "onChange">;

const Accordion = React.forwardRef<HTMLDivElement, AccordionProps>(
  ({ type, collapsible = false, value, defaultValue, onValueChange, disabled, orientation = "vertical", dir, children, ...props }, ref) => {
    const normalize = (v: string | string[] | undefined): string[] =>
      v === undefined ? [] : Array.isArray(v) ? v : v ? [v] : [];
    const [uncontrolled, setUncontrolled] = React.useState<string[]>(() => normalize(defaultValue));
    const openValues = value !== undefined ? normalize(value) : uncontrolled;
    const rootRef = React.useRef<HTMLDivElement | null>(null);

    const toggle = React.useCallback(
      (itemValue: string) => {
        if (disabled) return;
        const isOpen = openValues.includes(itemValue);
        let next: string[];
        if (type === "multiple") {
          next = isOpen ? openValues.filter((v) => v !== itemValue) : [...openValues, itemValue];
        } else if (isOpen) {
          if (!collapsible) return;
          next = [];
        } else {
          next = [itemValue];
        }
        if (value === undefined) setUncontrolled(next);
        (onValueChange as ((v: string | string[]) => void) | undefined)?.(
          type === "multiple" ? next : (next[0] ?? ""),
        );
      },
      [collapsible, disabled, onValueChange, openValues, type, value],
    );

    const context = React.useMemo(
      () => ({ openValues, toggle, rootRef }),
      [openValues, toggle],
    );

    return (
      <AccordionContext.Provider value={context}>
        <div
          ref={(node) => {
            rootRef.current = node;
            if (typeof ref === "function") ref(node);
            else if (ref) ref.current = node;
          }}
          data-orientation={orientation}
          dir={dir}
          {...props}
        >
          {children}
        </div>
      </AccordionContext.Provider>
    );
  },
);
Accordion.displayName = "Accordion";

const AccordionItem = React.forwardRef<
  HTMLDivElement,
  { value: string; disabled?: boolean } & React.HTMLAttributes<HTMLDivElement>
>(({ className, value, disabled, children, ...props }, ref) => {
  const accordion = React.useContext(AccordionContext);
  const rawId = React.useId().replace(/[^a-zA-Z0-9]/g, "");
  const open = accordion?.openValues.includes(value) ?? false;
  const item = React.useMemo(
    () => ({
      value,
      open,
      disabled,
      triggerId: `accordion-trigger-${rawId}`,
      contentId: `accordion-content-${rawId}`,
    }),
    [value, open, disabled, rawId],
  );
  return (
    <ItemContext.Provider value={item}>
      <div
        ref={ref}
        data-state={open ? "open" : "closed"}
        data-orientation="vertical"
        data-disabled={disabled ? "" : undefined}
        className={cn("border-b", className)}
        {...props}
      >
        {children}
      </div>
    </ItemContext.Provider>
  );
});
AccordionItem.displayName = "AccordionItem";

const AccordionTrigger = React.forwardRef<
  HTMLButtonElement,
  React.ButtonHTMLAttributes<HTMLButtonElement>
>(({ className, children, onClick, onKeyDown, ...props }, ref) => {
  const accordion = React.useContext(AccordionContext);
  const item = React.useContext(ItemContext);
  const open = item?.open ?? false;
  return (
    <h3 data-orientation="vertical" data-state={open ? "open" : "closed"} className="flex">
      <button
        ref={ref}
        type="button"
        id={item?.triggerId}
        aria-expanded={open}
        aria-controls={item?.contentId}
        data-state={open ? "open" : "closed"}
        data-orientation="vertical"
        disabled={item?.disabled || props.disabled}
        className={cn(
          "flex flex-1 items-center justify-between py-4 text-sm font-medium cursor-pointer transition-all hover:underline text-left [&[data-state=open]>svg]:rotate-180 disabled:cursor-not-allowed disabled:opacity-50",
          className,
        )}
        {...props}
        onClick={(event) => {
          onClick?.(event);
          if (!event.defaultPrevented && item) accordion?.toggle(item.value);
        }}
        onKeyDown={(event) => {
          onKeyDown?.(event);
          if (event.defaultPrevented) return;
          const root = accordion?.rootRef.current;
          if (!root) return;
          const triggers = Array.from(
            root.querySelectorAll<HTMLButtonElement>("button[aria-expanded]:not([disabled])"),
          );
          const index = triggers.indexOf(event.currentTarget);
          let next: HTMLButtonElement | undefined;
          if (event.key === "ArrowDown") next = triggers[(index + 1) % triggers.length];
          else if (event.key === "ArrowUp")
            next = triggers[(index - 1 + triggers.length) % triggers.length];
          else if (event.key === "Home") next = triggers[0];
          else if (event.key === "End") next = triggers[triggers.length - 1];
          if (next) {
            event.preventDefault();
            next.focus();
          }
        }}
      >
        {children}
        <ChevronDown className="h-4 w-4 shrink-0 text-muted-foreground transition-transform duration-200" />
      </button>
    </h3>
  );
});
AccordionTrigger.displayName = "AccordionTrigger";

const AccordionContent = React.forwardRef<
  HTMLDivElement,
  React.HTMLAttributes<HTMLDivElement>
>(({ className, children, ...props }, ref) => {
  const item = React.useContext(ItemContext);
  const open = item?.open ?? false;
  return (
    <div
      ref={ref}
      id={item?.contentId}
      role="region"
      aria-labelledby={item?.triggerId}
      data-state={open ? "open" : "closed"}
      data-orientation="vertical"
      // Closed content stays in the DOM (SEO, find-in-page) at zero
      // height and inert, so focus cannot land inside it.
      inert={!open}
      aria-hidden={!open || undefined}
      className={cn(
        "grid overflow-hidden text-sm transition-[grid-template-rows] duration-200 ease-out motion-reduce:transition-none",
        open ? "[grid-template-rows:1fr]" : "[grid-template-rows:0fr]",
      )}
      {...props}
    >
      <div className={cn("min-h-0 pb-4 pt-0", className)}>{children}</div>
    </div>
  );
});
AccordionContent.displayName = "AccordionContent";

export { Accordion, AccordionItem, AccordionTrigger, AccordionContent };
