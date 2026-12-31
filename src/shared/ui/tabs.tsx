import * as React from "react";
import { motion, useReducedMotion } from "motion/react";
import { snappySpringPreset } from "@/shared/lib/spatial-motion";

import { cn } from "@/shared/lib/utils";

/**
 * Tabs without Radix: Radix renders outline:none / animation-duration
 * as style attributes in SSR HTML, which CSP `style-src-attr 'none'`
 * refuses. Same API, classes, data-state and spatial indicator;
 * roving tabindex with arrow/Home/End navigation, automatic
 * activation.
 */

const TabsContext = React.createContext<{
  value: string | undefined;
  select: (value: string) => void;
  baseId: string;
  listRef: React.RefObject<HTMLDivElement | null>;
} | null>(null);

const Tabs = React.forwardRef<
  HTMLDivElement,
  {
    value?: string;
    defaultValue?: string;
    onValueChange?: (value: string) => void;
    orientation?: "horizontal" | "vertical";
    dir?: "ltr" | "rtl";
    activationMode?: "automatic" | "manual";
  } & Omit<React.HTMLAttributes<HTMLDivElement>, "defaultValue" | "onChange">
>(({ value, defaultValue, onValueChange, orientation = "horizontal", dir, activationMode: _activationMode, children, ...props }, ref) => {
  const [uncontrolled, setUncontrolled] = React.useState(defaultValue);
  const current = value ?? uncontrolled;
  const baseId = React.useId().replace(/[^a-zA-Z0-9]/g, "");
  const listRef = React.useRef<HTMLDivElement | null>(null);
  const select = React.useCallback(
    (next: string) => {
      if (value === undefined) setUncontrolled(next);
      onValueChange?.(next);
    },
    [onValueChange, value],
  );
  const context = React.useMemo(
    () => ({ value: current, select, baseId, listRef }),
    [current, select, baseId],
  );
  return (
    <TabsContext.Provider value={context}>
      <div ref={ref} dir={dir} data-orientation={orientation} {...props}>
        {children}
      </div>
    </TabsContext.Provider>
  );
});
Tabs.displayName = "Tabs";

const IndicatorContext = React.createContext<{ id: string; hovered: string | null; setHovered: (v: string | null) => void } | null>(null);

const TabsList = React.forwardRef<
  HTMLDivElement,
  { loop?: boolean } & React.HTMLAttributes<HTMLDivElement>
>(({ className, onPointerLeave, loop: _loop, ...props }, ref) => {
  const tabs = React.useContext(TabsContext);
  const id = React.useId();
  const [hovered, setHovered] = React.useState<string | null>(null);
  return (
    <IndicatorContext.Provider value={{ id, hovered, setHovered }}>
      <div
        ref={(node) => {
          if (tabs) tabs.listRef.current = node;
          if (typeof ref === "function") ref(node);
          else if (ref) ref.current = node;
        }}
        role="tablist"
        aria-orientation="horizontal"
        data-orientation="horizontal"
        className={cn(
          "spatial-track inline-flex h-10 items-center justify-center p-1 text-muted-foreground outline-none",
          className,
        )}
        {...props}
        onPointerLeave={(e) => { setHovered(null); onPointerLeave?.(e); }}
      />
    </IndicatorContext.Provider>
  );
});
TabsList.displayName = "TabsList";

const TabsTrigger = React.forwardRef<
  HTMLButtonElement,
  { value: string; disabled?: boolean } & Omit<React.ButtonHTMLAttributes<HTMLButtonElement>, "value">
>(({ className, children, value, disabled, onPointerEnter, onFocus, onBlur, onClick, onKeyDown, ...props }, ref) => {
  const tabs = React.useContext(TabsContext);
  const context = React.useContext(IndicatorContext);
  const selected = tabs?.value === value;
  const reduced = useReducedMotion();
  return (
    <button
      ref={ref}
      type="button"
      role="tab"
      id={tabs ? `tabs-${tabs.baseId}-trigger-${value}` : undefined}
      aria-selected={selected}
      aria-controls={tabs ? `tabs-${tabs.baseId}-content-${value}` : undefined}
      data-state={selected ? "active" : "inactive"}
      data-orientation="horizontal"
      data-disabled={disabled ? "" : undefined}
      disabled={disabled}
      tabIndex={selected ? 0 : -1}
      className={cn(
        "spatial-tab inline-flex items-center justify-center whitespace-nowrap rounded-md px-3 py-1 text-sm font-medium ring-offset-background cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring focus-visible:ring-offset-2 disabled:pointer-events-none disabled:opacity-50 disabled:cursor-not-allowed data-[state=active]:text-foreground",
        className,
      )}
      {...props}
      onClick={(event) => {
        onClick?.(event);
        if (!event.defaultPrevented && !disabled) tabs?.select(value);
      }}
      onKeyDown={(event) => {
        onKeyDown?.(event);
        if (event.defaultPrevented) return;
        const list = tabs?.listRef.current;
        if (!list) return;
        const triggers = Array.from(
          list.querySelectorAll<HTMLButtonElement>('button[role="tab"]:not([disabled])'),
        );
        const index = triggers.indexOf(event.currentTarget);
        let next: HTMLButtonElement | undefined;
        if (event.key === "ArrowRight" || event.key === "ArrowDown")
          next = triggers[(index + 1) % triggers.length];
        else if (event.key === "ArrowLeft" || event.key === "ArrowUp")
          next = triggers[(index - 1 + triggers.length) % triggers.length];
        else if (event.key === "Home") next = triggers[0];
        else if (event.key === "End") next = triggers[triggers.length - 1];
        if (next) {
          event.preventDefault();
          next.focus();
          next.click();
        }
      }}
      onPointerEnter={(e) => { if (!disabled) context?.setHovered(value); onPointerEnter?.(e); }}
      onFocus={(e) => { context?.setHovered(value); onFocus?.(e); }}
      onBlur={(e) => { context?.setHovered(null); onBlur?.(e); }}
    >
      {context && selected && <motion.span aria-hidden className="spatial-indicator" initial={false} layoutId={`tab-indicator-${context.id}`} transition={reduced ? { duration: 0 } : snappySpringPreset} />}
      {children}
    </button>
  );
});
TabsTrigger.displayName = "TabsTrigger";

const TabsContent = React.forwardRef<
  HTMLDivElement,
  { value: string; forceMount?: boolean } & React.HTMLAttributes<HTMLDivElement>
>(({ className, value, forceMount, children, ...props }, ref) => {
  const tabs = React.useContext(TabsContext);
  const active = tabs?.value === value;
  if (!active && !forceMount) return null;
  return (
    <div
      ref={ref}
      role="tabpanel"
      id={tabs ? `tabs-${tabs.baseId}-content-${value}` : undefined}
      aria-labelledby={tabs ? `tabs-${tabs.baseId}-trigger-${value}` : undefined}
      data-state={active ? "active" : "inactive"}
      data-orientation="horizontal"
      hidden={!active}
      tabIndex={0}
      className={cn(
        "mt-2 ring-offset-background focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring focus-visible:ring-offset-2",
        className,
      )}
      {...props}
    >
      {children}
    </div>
  );
});
TabsContent.displayName = "TabsContent";

export { Tabs, TabsList, TabsTrigger, TabsContent };
