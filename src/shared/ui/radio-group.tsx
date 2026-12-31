import * as React from "react";
import { Circle } from "lucide-react";

import { cn } from "@/shared/lib/utils";

/**
 * RadioGroup without Radix: Radix renders outline:none and a hidden
 * bubble input as style attributes in SSR HTML, which CSP
 * `style-src-attr 'none'` refuses. Same API, classes and data-state,
 * roving tabindex with arrow-key navigation.
 */

const RadioGroupContext = React.createContext<{
  value: string | undefined;
  select: (value: string) => void;
  disabled?: boolean;
  name?: string;
  required?: boolean;
  rootRef: React.RefObject<HTMLDivElement | null>;
} | null>(null);

const RadioGroup = React.forwardRef<
  HTMLDivElement,
  {
    value?: string;
    defaultValue?: string;
    onValueChange?: (value: string) => void;
    disabled?: boolean;
    name?: string;
    required?: boolean;
    orientation?: "vertical" | "horizontal";
    dir?: "ltr" | "rtl";
    loop?: boolean;
  } & Omit<React.HTMLAttributes<HTMLDivElement>, "defaultValue" | "onChange">
>(({ className, value, defaultValue, onValueChange, disabled, name, required, orientation, dir, loop: _loop, children, ...props }, ref) => {
  const [uncontrolled, setUncontrolled] = React.useState(defaultValue);
  const current = value ?? uncontrolled;
  const rootRef = React.useRef<HTMLDivElement | null>(null);
  const select = React.useCallback(
    (next: string) => {
      if (disabled) return;
      if (value === undefined) setUncontrolled(next);
      onValueChange?.(next);
    },
    [disabled, onValueChange, value],
  );
  const context = React.useMemo(
    () => ({ value: current, select, disabled, name, required, rootRef }),
    [current, select, disabled, name, required],
  );
  return (
    <RadioGroupContext.Provider value={context}>
      <div
        ref={(node) => {
          rootRef.current = node;
          if (typeof ref === "function") ref(node);
          else if (ref) ref.current = node;
        }}
        role="radiogroup"
        aria-required={required || undefined}
        aria-orientation={orientation}
        data-disabled={disabled ? "" : undefined}
        dir={dir}
        className={cn("grid gap-2 outline-none", className)}
        {...props}
      >
        {children}
      </div>
    </RadioGroupContext.Provider>
  );
});
RadioGroup.displayName = "RadioGroup";

const RadioGroupItem = React.forwardRef<
  HTMLButtonElement,
  { value: string; disabled?: boolean; required?: boolean; name?: string } & Omit<
    React.ButtonHTMLAttributes<HTMLButtonElement>,
    "value" | "name"
  >
>(({ className, value, disabled, onClick, onKeyDown, ...props }, ref) => {
  const group = React.useContext(RadioGroupContext);
  const checked = group?.value === value;
  const isDisabled = disabled || group?.disabled;
  return (
    <>
      <button
        ref={ref}
        type="button"
        role="radio"
        aria-checked={checked}
        data-state={checked ? "checked" : "unchecked"}
        data-disabled={isDisabled ? "" : undefined}
        disabled={isDisabled}
        value={value}
        tabIndex={checked || group?.value === undefined ? 0 : -1}
        className={cn(
          "spatial-input aspect-square h-4 w-4 rounded-full border border-primary text-primary cursor-pointer focus:outline-none focus-visible:ring-1 focus-visible:ring-ring disabled:cursor-not-allowed disabled:opacity-50",
          className,
        )}
        {...props}
        onClick={(event) => {
          onClick?.(event);
          if (!event.defaultPrevented && !isDisabled) group?.select(value);
        }}
        onKeyDown={(event) => {
          onKeyDown?.(event);
          if (event.defaultPrevented) return;
          const root = group?.rootRef.current;
          if (!root) return;
          const items = Array.from(
            root.querySelectorAll<HTMLButtonElement>('button[role="radio"]:not([disabled])'),
          );
          const index = items.indexOf(event.currentTarget);
          let next: HTMLButtonElement | undefined;
          if (event.key === "ArrowDown" || event.key === "ArrowRight")
            next = items[(index + 1) % items.length];
          else if (event.key === "ArrowUp" || event.key === "ArrowLeft")
            next = items[(index - 1 + items.length) % items.length];
          if (next) {
            event.preventDefault();
            next.focus();
            next.click();
          }
        }}
      >
        {checked ? (
          <span data-state="checked" className="flex items-center justify-center">
            <Circle className="h-3.5 w-3.5 fill-primary" />
          </span>
        ) : null}
      </button>
      {group?.name ? (
        <input
          type="radio"
          aria-hidden="true"
          tabIndex={-1}
          name={group.name}
          value={value}
          checked={checked}
          required={group.required}
          disabled={isDisabled}
          readOnly
          className="pointer-events-none absolute m-0 -translate-x-full opacity-0"
        />
      ) : null}
    </>
  );
});
RadioGroupItem.displayName = "RadioGroupItem";

export { RadioGroup, RadioGroupItem };
