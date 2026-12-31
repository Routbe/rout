import * as React from "react";
import { type VariantProps } from "class-variance-authority";

import { cn } from "@/shared/lib/utils";
import { toggleVariants } from "@/shared/ui/toggle";

/**
 * ToggleGroup without Radix: Radix renders outline:none as a style
 * attribute in SSR HTML, which CSP `style-src-attr 'none'` refuses.
 * Same API, classes and data-state; roving tabindex with arrow keys.
 */

const ToggleGroupContext = React.createContext<
  VariantProps<typeof toggleVariants> & {
    value: string[];
    toggle: (value: string) => void;
    disabled?: boolean;
    rootRef: React.RefObject<HTMLDivElement | null>;
  }
>({ size: "default", variant: "default", value: [], toggle: () => {}, rootRef: { current: null } });

type ToggleGroupProps = {
  type: "single" | "multiple";
  value?: string | string[];
  defaultValue?: string | string[];
  onValueChange?: (value: never) => void;
  disabled?: boolean;
  rovingFocus?: boolean;
  orientation?: "horizontal" | "vertical";
  dir?: "ltr" | "rtl";
  loop?: boolean;
} & Omit<React.HTMLAttributes<HTMLDivElement>, "defaultValue" | "onChange"> &
  VariantProps<typeof toggleVariants>;

const ToggleGroup = React.forwardRef<HTMLDivElement, ToggleGroupProps>(
  ({ className, variant, size, type, value, defaultValue, onValueChange, disabled, rovingFocus: _rovingFocus, orientation, dir, loop: _loop, children, ...props }, ref) => {
    const normalize = (v: string | string[] | undefined): string[] =>
      v === undefined ? [] : Array.isArray(v) ? v : v ? [v] : [];
    const [uncontrolled, setUncontrolled] = React.useState<string[]>(() => normalize(defaultValue));
    const current = value !== undefined ? normalize(value) : uncontrolled;
    const rootRef = React.useRef<HTMLDivElement | null>(null);
    const toggle = React.useCallback(
      (itemValue: string) => {
        if (disabled) return;
        const isOn = current.includes(itemValue);
        const next =
          type === "multiple"
            ? isOn
              ? current.filter((v) => v !== itemValue)
              : [...current, itemValue]
            : isOn
              ? []
              : [itemValue];
        if (value === undefined) setUncontrolled(next);
        (onValueChange as ((v: string | string[]) => void) | undefined)?.(
          type === "multiple" ? next : (next[0] ?? ""),
        );
      },
      [current, disabled, onValueChange, type, value],
    );
    const context = React.useMemo(
      () => ({ variant, size, value: current, toggle, disabled, rootRef }),
      [variant, size, current, toggle, disabled],
    );
    return (
      <ToggleGroupContext.Provider value={context}>
        <div
          ref={(node) => {
            rootRef.current = node;
            if (typeof ref === "function") ref(node);
            else if (ref) ref.current = node;
          }}
          role="group"
          dir={dir}
          data-orientation={orientation}
          data-disabled={disabled ? "" : undefined}
          className={cn("spatial-track flex items-center justify-center gap-1 p-1 outline-none", className)}
          {...props}
        >
          {children}
        </div>
      </ToggleGroupContext.Provider>
    );
  },
);
ToggleGroup.displayName = "ToggleGroup";

const ToggleGroupItem = React.forwardRef<
  HTMLButtonElement,
  { value: string; disabled?: boolean } & Omit<React.ButtonHTMLAttributes<HTMLButtonElement>, "value"> &
    VariantProps<typeof toggleVariants>
>(({ className, children, variant, size, value, disabled, onClick, onKeyDown, ...props }, ref) => {
  const context = React.useContext(ToggleGroupContext);
  const pressed = context.value.includes(value);
  const isDisabled = disabled || context.disabled;
  return (
    <button
      ref={ref}
      type="button"
      aria-pressed={pressed}
      data-state={pressed ? "on" : "off"}
      data-disabled={isDisabled ? "" : undefined}
      disabled={isDisabled}
      value={value}
      tabIndex={pressed || context.value.length === 0 ? 0 : -1}
      className={cn(
        toggleVariants({
          variant: context.variant || variant,
          size: context.size || size,
        }),
        className,
      )}
      {...props}
      onClick={(event) => {
        onClick?.(event);
        if (!event.defaultPrevented && !isDisabled) context.toggle(value);
      }}
      onKeyDown={(event) => {
        onKeyDown?.(event);
        if (event.defaultPrevented) return;
        const root = context.rootRef.current;
        if (!root) return;
        const items = Array.from(
          root.querySelectorAll<HTMLButtonElement>("button:not([disabled])"),
        );
        const index = items.indexOf(event.currentTarget);
        let next: HTMLButtonElement | undefined;
        if (event.key === "ArrowRight" || event.key === "ArrowDown")
          next = items[(index + 1) % items.length];
        else if (event.key === "ArrowLeft" || event.key === "ArrowUp")
          next = items[(index - 1 + items.length) % items.length];
        else if (event.key === "Home") next = items[0];
        else if (event.key === "End") next = items[items.length - 1];
        if (next) {
          event.preventDefault();
          next.focus();
        }
      }}
    >
      {children}
    </button>
  );
});
ToggleGroupItem.displayName = "ToggleGroupItem";

export { ToggleGroup, ToggleGroupItem };
