import * as React from "react";
import { motion, useReducedMotion } from "motion/react";
import { snappySpringPreset } from "@/shared/lib/spatial-motion";

import { DynStyle, useIsClient } from "@/shared/components/DynStyle";
import { cn } from "@/shared/lib/utils";

/** Critically damped: the knob settles without bouncing past the end of its track. */
const SWITCH_SPRING = { ...snappySpringPreset, damping: 40 };

/**
 * Switch without Radix: Radix renders a hidden bubble input with a
 * hardcoded style attribute in SSR HTML, which CSP
 * `style-src-attr 'none'` refuses. Same API, classes and data-state;
 * the form bubble input is hidden with classes instead.
 */
type SwitchProps = {
  checked?: boolean;
  defaultChecked?: boolean;
  onCheckedChange?: (checked: boolean) => void;
  disabled?: boolean;
  required?: boolean;
  name?: string;
  value?: string;
} & Omit<React.ButtonHTMLAttributes<HTMLButtonElement>, "value" | "defaultChecked" | "onChange">;

const Switch = React.forwardRef<HTMLButtonElement, SwitchProps>(
  ({ className, checked, defaultChecked, onCheckedChange, disabled, required, name, value = "on", onClick, ...props }, ref) => {
    const ownRef = React.useRef<HTMLButtonElement | null>(null);
    const thumbRef = React.useRef<HTMLSpanElement | null>(null);
    const [uncontrolled, setUncontrolled] = React.useState(Boolean(defaultChecked));
    const isChecked = checked ?? uncontrolled;
    // Travel is measured from the real track, so the knob always ends inside its frame
    // whatever size, border or padding a material or caller gives the switch.
    const [travel, setTravel] = React.useState(20);
    const reduced = useReducedMotion();
    React.useEffect(() => {
      const element = ownRef.current;
      if (!element) return;
      const measure = () => {
        const thumb = thumbRef.current;
        if (!thumb) return;
        const cs = getComputedStyle(element);
        const inner = element.clientWidth - parseFloat(cs.paddingLeft) - parseFloat(cs.paddingRight);
        const next = Math.max(0, Math.floor(inner - thumb.offsetWidth));
        if (Number.isFinite(next)) setTravel(next);
      };
      measure();
      const resize = typeof ResizeObserver === "undefined" ? null : new ResizeObserver(measure);
      resize?.observe(element);
      return () => resize?.disconnect();
    }, []);
    return (
      <>
        <button
          type="button"
          role="switch"
          aria-checked={isChecked}
          aria-required={required || undefined}
          data-state={isChecked ? "checked" : "unchecked"}
          data-disabled={disabled ? "" : undefined}
          disabled={disabled}
          value={value}
          className={cn(
            "spatial-switch peer relative inline-flex h-6 w-11 shrink-0 cursor-pointer items-center overflow-hidden rounded-full focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring focus-visible:ring-offset-2 focus-visible:ring-offset-background disabled:cursor-not-allowed disabled:opacity-50",
            className,
          )}
          {...props}
          ref={(element) => {
            ownRef.current = element;
            if (typeof ref === "function") ref(element);
            else if (ref) ref.current = element;
          }}
          onClick={(event) => {
            onClick?.(event);
            if (event.defaultPrevented || disabled) return;
            if (checked === undefined) setUncontrolled(!isChecked);
            onCheckedChange?.(!isChecked);
          }}
        >
          <SwitchThumb
            thumbRef={thumbRef}
            checked={isChecked}
            travel={travel}
            reduced={Boolean(reduced)}
          />
        </button>
        {name ? (
          <input
            type="checkbox"
            aria-hidden="true"
            tabIndex={-1}
            name={name}
            value={value}
            checked={isChecked}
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
Switch.displayName = "Switch";

/**
 * Motion renders its transform as a style attribute in SSR HTML, which
 * CSP style-src-attr 'none' refuses. SSR/hydration therefore render a
 * plain span positioned through DynStyle; after hydration the motion
 * span takes over at the same position (initial={false}, no jump).
 */
function SwitchThumb({
  thumbRef,
  checked,
  travel,
  reduced,
}: {
  thumbRef: React.RefObject<HTMLSpanElement | null>;
  checked: boolean;
  travel: number;
  reduced: boolean;
}) {
  const isClient = useIsClient();
  const className =
    "spatial-switch-thumb pointer-events-none block h-[18px] w-[18px] shrink-0 rounded-full ring-0";
  if (!isClient) {
    return (
      <DynStyle style={{ transform: `translateX(${checked ? travel : 0}px)` }}>
        <span ref={thumbRef} data-state={checked ? "checked" : "unchecked"} className={className} />
      </DynStyle>
    );
  }
  return (
    <motion.span
      ref={thumbRef}
      data-state={checked ? "checked" : "unchecked"}
      className={className}
      initial={false}
      animate={{ x: checked ? travel : 0 }}
      transition={reduced ? { duration: 0 } : SWITCH_SPRING}
    />
  );
}

export { Switch };
