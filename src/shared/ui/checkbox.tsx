import * as React from "react";
import { Check, Minus } from "lucide-react";

import { cn } from "@/shared/lib/utils";

/**
 * Checkbox without Radix: Radix renders the indicator and a hidden
 * bubble input with hardcoded style attributes in SSR HTML, which CSP
 * `style-src-attr 'none'` refuses. Same API, classes and data-state;
 * the form bubble input is hidden with classes instead.
 */
type CheckboxProps = {
  checked?: boolean | "indeterminate";
  defaultChecked?: boolean | "indeterminate";
  onCheckedChange?: (checked: boolean | "indeterminate") => void;
  disabled?: boolean;
  required?: boolean;
  name?: string;
  value?: string;
} & Omit<React.ButtonHTMLAttributes<HTMLButtonElement>, "value" | "defaultChecked" | "onChange">;

const Checkbox = React.forwardRef<HTMLButtonElement, CheckboxProps>(
  ({ className, checked, defaultChecked, onCheckedChange, disabled, required, name, value = "on", onClick, ...props }, ref) => {
    const [uncontrolled, setUncontrolled] = React.useState<boolean | "indeterminate">(
      defaultChecked ?? false,
    );
    const state = checked ?? uncontrolled;
    const dataState = state === "indeterminate" ? "indeterminate" : state ? "checked" : "unchecked";
    return (
      <>
        <button
          ref={ref}
          type="button"
          role="checkbox"
          aria-checked={state === "indeterminate" ? "mixed" : state}
          aria-required={required || undefined}
          data-state={dataState}
          data-disabled={disabled ? "" : undefined}
          disabled={disabled}
          value={value}
          className={cn(
            "spatial-button grid place-content-center peer h-4 w-4 shrink-0 rounded-sm border border-primary cursor-pointer focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-ring disabled:cursor-not-allowed disabled:opacity-50 data-[state=checked]:bg-primary data-[state=checked]:text-primary-foreground data-[state=indeterminate]:bg-primary data-[state=indeterminate]:text-primary-foreground",
            className,
          )}
          {...props}
          onClick={(event) => {
            onClick?.(event);
            if (event.defaultPrevented || disabled) return;
            const next = state !== true;
            if (checked === undefined) setUncontrolled(next);
            onCheckedChange?.(next);
          }}
        >
          {state !== false ? (
            <span data-state={dataState} className="pointer-events-none grid place-content-center text-current">
              {state === "indeterminate" ? <Minus className="h-4 w-4" /> : <Check className="h-4 w-4" />}
            </span>
          ) : null}
        </button>
        {name ? (
          <input
            type="checkbox"
            aria-hidden="true"
            tabIndex={-1}
            name={name}
            value={value}
            checked={state === true}
            required={required}
            disabled={disabled}
            readOnly
            className="pointer-events-none absolute m-0 -translate-x-full opacity-0"
          />
        ) : null}
      </>
    );
  },
);
Checkbox.displayName = "Checkbox";

export { Checkbox };
