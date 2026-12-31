import * as React from "react";

import { DynStyle } from "@/shared/components/DynStyle";
import { cn } from "@/shared/lib/utils";

/**
 * Slider without Radix: Radix renders thumb/range positions and hidden
 * inputs as style attributes in SSR HTML, which CSP
 * `style-src-attr 'none'` refuses. Same API and classes; positions go
 * through DynStyle, thumbs are real aria sliders with keyboard support
 * (arrows, PageUp/PageDown, Home/End), dragging uses pointer capture.
 */
type SliderProps = {
  value?: number[];
  defaultValue?: number[];
  onValueChange?: (value: number[]) => void;
  onValueCommit?: (value: number[]) => void;
  min?: number;
  max?: number;
  step?: number;
  disabled?: boolean;
  name?: string;
  orientation?: "horizontal" | "vertical";
  dir?: "ltr" | "rtl";
  inverted?: boolean;
  minStepsBetweenThumbs?: number;
} & Omit<React.HTMLAttributes<HTMLSpanElement>, "defaultValue" | "onChange">;

const Slider = React.forwardRef<HTMLSpanElement, SliderProps>(
  (
    {
      className,
      value,
      defaultValue,
      onValueChange,
      onValueCommit,
      min = 0,
      max = 100,
      step = 1,
      disabled,
      name,
      orientation = "horizontal",
      dir,
      inverted: _inverted,
      minStepsBetweenThumbs: _minStepsBetweenThumbs,
      onPointerDown,
      ...props
    },
    ref,
  ) => {
    const [uncontrolled, setUncontrolled] = React.useState<number[]>(defaultValue ?? [min]);
    const values = value ?? uncontrolled;
    const rootRef = React.useRef<HTMLSpanElement | null>(null);
    const draggingRef = React.useRef<number | null>(null);

    const clampStep = React.useCallback(
      (raw: number) => {
        const stepped = Math.round((raw - min) / step) * step + min;
        const clamped = Math.min(max, Math.max(min, stepped));
        // Avoid 0.30000000000000004 from fractional steps.
        return Number(clamped.toFixed(10));
      },
      [max, min, step],
    );

    const update = React.useCallback(
      (index: number, raw: number, commit = false) => {
        if (disabled) return;
        const next = [...values];
        next[index] = clampStep(raw);
        next.sort((a, b) => a - b);
        if (value === undefined) setUncontrolled(next);
        onValueChange?.(next);
        if (commit) onValueCommit?.(next);
      },
      [clampStep, disabled, onValueChange, onValueCommit, value, values],
    );

    const valueFromPointer = React.useCallback(
      (clientX: number, clientY: number) => {
        const rect = rootRef.current?.getBoundingClientRect();
        if (!rect) return min;
        const ratio =
          orientation === "vertical"
            ? 1 - (clientY - rect.top) / rect.height
            : (clientX - rect.left) / rect.width;
        return min + Math.min(1, Math.max(0, ratio)) * (max - min);
      },
      [max, min, orientation],
    );

    const percent = (v: number) => ((v - min) / (max - min)) * 100;
    const rangeStart = values.length > 1 ? percent(values[0]!) : 0;
    const rangeEnd = percent(values[values.length - 1]!);

    return (
      <span
        ref={(node) => {
          rootRef.current = node;
          if (typeof ref === "function") ref(node);
          else if (ref) ref.current = node;
        }}
        dir={dir}
        data-orientation={orientation}
        data-disabled={disabled ? "" : undefined}
        className={cn("relative flex w-full touch-none select-none items-center", className)}
        {...props}
        onPointerDown={(event) => {
          onPointerDown?.(event);
          if (event.defaultPrevented || disabled) return;
          const raw = valueFromPointer(event.clientX, event.clientY);
          let index = 0;
          let best = Infinity;
          values.forEach((v, i) => {
            const distance = Math.abs(v - raw);
            if (distance < best) {
              best = distance;
              index = i;
            }
          });
          draggingRef.current = index;
          event.currentTarget.setPointerCapture(event.pointerId);
          update(index, raw);
          rootRef.current
            ?.querySelectorAll<HTMLElement>('[role="slider"]')
            [index]?.focus();
        }}
        onPointerMove={(event) => {
          if (draggingRef.current === null || disabled) return;
          update(draggingRef.current, valueFromPointer(event.clientX, event.clientY));
        }}
        onPointerUp={(event) => {
          if (draggingRef.current === null) return;
          update(draggingRef.current, valueFromPointer(event.clientX, event.clientY), true);
          draggingRef.current = null;
        }}
        onPointerCancel={() => {
          draggingRef.current = null;
        }}
      >
        <span
          data-orientation={orientation}
          className="spatial-input relative h-1.5 w-full grow overflow-hidden rounded-full bg-primary/20"
        >
          <DynStyle
            style={
              orientation === "vertical"
                ? { bottom: `${rangeStart}%`, top: `${100 - rangeEnd}%` }
                : { left: `${rangeStart}%`, right: `${100 - rangeEnd}%` }
            }
          >
            <span data-orientation={orientation} className={orientation === "vertical" ? "absolute w-full bg-primary" : "absolute h-full bg-primary"} />
          </DynStyle>
        </span>
        {values.map((v, index) => (
          <DynStyle
            key={index}
            style={
              orientation === "vertical"
                ? { bottom: `calc(${percent(v)}% - 8px)` }
                : { left: `calc(${percent(v)}% - 8px)` }
            }
          >
            <span
              role="slider"
              aria-label={props["aria-label"]}
              aria-valuemin={min}
              aria-valuemax={max}
              aria-valuenow={v}
              aria-orientation={orientation}
              aria-disabled={disabled || undefined}
              data-orientation={orientation}
              data-disabled={disabled ? "" : undefined}
              tabIndex={disabled ? -1 : 0}
              className={cn(
                "spatial-switch-thumb absolute block h-4 w-4 rounded-full border border-primary/50 bg-background transition-colors focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-ring disabled:pointer-events-none disabled:opacity-50",
                orientation === "vertical" ? "left-1/2 -translate-x-1/2" : "top-1/2 -translate-y-1/2",
              )}
              onKeyDown={(event) => {
                const big = step * 10;
                let next: number | undefined;
                if (event.key === "ArrowRight" || event.key === "ArrowUp") next = v + step;
                else if (event.key === "ArrowLeft" || event.key === "ArrowDown") next = v - step;
                else if (event.key === "PageUp") next = v + big;
                else if (event.key === "PageDown") next = v - big;
                else if (event.key === "Home") next = min;
                else if (event.key === "End") next = max;
                if (next !== undefined) {
                  event.preventDefault();
                  update(index, next, true);
                }
              }}
            />
          </DynStyle>
        ))}
        {name
          ? values.map((v, index) => (
              <input key={index} type="hidden" name={name} value={v} />
            ))
          : null}
      </span>
    );
  },
);
Slider.displayName = "Slider";

export { Slider };
