import * as React from "react";
import { createPortal } from "react-dom";

import { DynStyle, useIsClient } from "@/shared/components/DynStyle";
import { cn } from "@/shared/lib/utils";

/**
 * Bottom drawer without vaul: vaul injects a nonce-less <style>
 * element at runtime, which CSP `style-src-elem` refuses. Same API
 * surface the app uses (controlled open/onOpenChange, trigger, close,
 * overlay, content, header/footer/title/description), slide-up
 * animation from styles.css, drag-to-dismiss on the handle, Escape
 * and overlay click to close, focus moved into the drawer and
 * restored on close, body scroll locked while open.
 */

type DrawerContextValue = {
  open: boolean;
  setOpen: (open: boolean) => void;
};

const DrawerContext = React.createContext<DrawerContextValue>({
  open: false,
  setOpen: () => {},
});

function useDrawerContext() {
  return React.useContext(DrawerContext);
}

const Drawer = ({
  open,
  defaultOpen = false,
  onOpenChange,
  shouldScaleBackground: _shouldScaleBackground,
  children,
}: {
  open?: boolean;
  defaultOpen?: boolean;
  onOpenChange?: (open: boolean) => void;
  shouldScaleBackground?: boolean;
  children?: React.ReactNode;
}) => {
  const [uncontrolled, setUncontrolled] = React.useState(defaultOpen);
  const isOpen = open !== undefined ? open : uncontrolled;
  const setOpen = React.useCallback(
    (next: boolean) => {
      if (open === undefined) setUncontrolled(next);
      onOpenChange?.(next);
    },
    [open, onOpenChange],
  );
  const context = React.useMemo(() => ({ open: isOpen, setOpen }), [isOpen, setOpen]);
  return <DrawerContext.Provider value={context}>{children}</DrawerContext.Provider>;
};
Drawer.displayName = "Drawer";

const DrawerTrigger = React.forwardRef<
  HTMLButtonElement,
  React.ButtonHTMLAttributes<HTMLButtonElement> & { asChild?: boolean }
>(({ asChild, onClick, children, ...props }, ref) => {
  const { setOpen } = useDrawerContext();
  if (asChild && React.isValidElement(children)) {
    const child = children as React.ReactElement<{ onClick?: React.MouseEventHandler }>;
    return React.cloneElement(child, {
      onClick: (event: React.MouseEvent) => {
        child.props.onClick?.(event);
        onClick?.(event as React.MouseEvent<HTMLButtonElement>);
        if (!event.defaultPrevented) setOpen(true);
      },
    });
  }
  return (
    <button
      ref={ref}
      type="button"
      {...props}
      onClick={(event) => {
        onClick?.(event);
        if (!event.defaultPrevented) setOpen(true);
      }}
    >
      {children}
    </button>
  );
});
DrawerTrigger.displayName = "DrawerTrigger";

const DrawerClose = React.forwardRef<
  HTMLButtonElement,
  React.ButtonHTMLAttributes<HTMLButtonElement> & { asChild?: boolean }
>(({ asChild, onClick, children, ...props }, ref) => {
  const { setOpen } = useDrawerContext();
  if (asChild && React.isValidElement(children)) {
    const child = children as React.ReactElement<{ onClick?: React.MouseEventHandler }>;
    return React.cloneElement(child, {
      onClick: (event: React.MouseEvent) => {
        child.props.onClick?.(event);
        onClick?.(event as React.MouseEvent<HTMLButtonElement>);
        if (!event.defaultPrevented) setOpen(false);
      },
    });
  }
  return (
    <button
      ref={ref}
      type="button"
      {...props}
      onClick={(event) => {
        onClick?.(event);
        if (!event.defaultPrevented) setOpen(false);
      }}
    >
      {children}
    </button>
  );
});
DrawerClose.displayName = "DrawerClose";

const DrawerPortal = ({ children }: { children?: React.ReactNode }) => {
  const isClient = useIsClient();
  if (!isClient) return null;
  return createPortal(children, document.body);
};
DrawerPortal.displayName = "DrawerPortal";

const DrawerOverlay = React.forwardRef<HTMLDivElement, React.HTMLAttributes<HTMLDivElement>>(
  ({ className, onClick, ...props }, ref) => {
    const { open, setOpen } = useDrawerContext();
    if (!open) return null;
    return (
      <div
        ref={ref}
        data-state="open"
        aria-hidden="true"
        className={cn("rout-drawer-overlay fixed inset-0 z-50 bg-tour-scrim", className)}
        {...props}
        onClick={(event) => {
          onClick?.(event);
          if (!event.defaultPrevented) setOpen(false);
        }}
      />
    );
  },
);
DrawerOverlay.displayName = "DrawerOverlay";

const DrawerContent = React.forwardRef<HTMLDivElement, React.HTMLAttributes<HTMLDivElement>>(
  ({ className, children, ...props }, ref) => {
    const { open, setOpen } = useDrawerContext();
    const contentRef = React.useRef<HTMLDivElement | null>(null);
    const [dragY, setDragY] = React.useState(0);
    const dragStart = React.useRef<number | null>(null);

    React.useEffect(() => {
      if (!open) return;
      const previouslyFocused = document.activeElement as HTMLElement | null;
      contentRef.current?.focus();
      const root = document.documentElement;
      const previousOverflow = root.style.overflow;
      root.style.overflow = "hidden";
      const onKeyDown = (event: KeyboardEvent) => {
        if (event.key === "Escape") setOpen(false);
      };
      document.addEventListener("keydown", onKeyDown);
      return () => {
        document.removeEventListener("keydown", onKeyDown);
        root.style.overflow = previousOverflow;
        previouslyFocused?.focus?.();
      };
    }, [open, setOpen]);

    if (!open) return null;
    return (
      <DrawerPortal>
        <DrawerOverlay />
        <DynStyle style={dragY > 0 ? { transform: `translateY(${dragY}px)` } : undefined}>
          <div
            ref={(node) => {
              contentRef.current = node;
              if (typeof ref === "function") ref(node);
              else if (ref) ref.current = node;
            }}
            role="dialog"
            aria-modal="true"
            tabIndex={-1}
            data-state="open"
            data-hardware-ui
            className={cn(
              "rout-drawer-content spatial-sheet spatial-glass fixed inset-x-0 bottom-0 z-50 mt-24 flex max-h-[90svh] h-auto flex-col rounded-t-lg outline-none",
              className,
            )}
            {...props}
          >
            <div
              className="mx-auto mt-4 h-2 w-[100px] shrink-0 cursor-grab touch-none rounded-full bg-muted active:cursor-grabbing"
              onPointerDown={(event) => {
                dragStart.current = event.clientY;
                event.currentTarget.setPointerCapture(event.pointerId);
              }}
              onPointerMove={(event) => {
                if (dragStart.current === null) return;
                setDragY(Math.max(0, event.clientY - dragStart.current));
              }}
              onPointerUp={() => {
                if (dragY > 96) setOpen(false);
                dragStart.current = null;
                setDragY(0);
              }}
              onPointerCancel={() => {
                dragStart.current = null;
                setDragY(0);
              }}
            />
            {children}
          </div>
        </DynStyle>
      </DrawerPortal>
    );
  },
);
DrawerContent.displayName = "DrawerContent";

const DrawerHeader = ({ className, ...props }: React.HTMLAttributes<HTMLDivElement>) => (
  <div className={cn("grid gap-1.5 p-4 text-center sm:text-left", className)} {...props} />
);
DrawerHeader.displayName = "DrawerHeader";

const DrawerFooter = ({ className, ...props }: React.HTMLAttributes<HTMLDivElement>) => (
  <div className={cn("mt-auto flex flex-col gap-2 p-4", className)} {...props} />
);
DrawerFooter.displayName = "DrawerFooter";

const DrawerTitle = React.forwardRef<
  HTMLHeadingElement,
  React.HTMLAttributes<HTMLHeadingElement>
>(({ className, ...props }, ref) => (
  <h2
    ref={ref}
    className={cn("text-lg font-semibold leading-none tracking-tight", className)}
    {...props}
  />
));
DrawerTitle.displayName = "DrawerTitle";

const DrawerDescription = React.forwardRef<
  HTMLParagraphElement,
  React.HTMLAttributes<HTMLParagraphElement>
>(({ className, ...props }, ref) => (
  <p ref={ref} className={cn("text-sm text-muted-foreground", className)} {...props} />
));
DrawerDescription.displayName = "DrawerDescription";

export {
  Drawer,
  DrawerPortal,
  DrawerOverlay,
  DrawerTrigger,
  DrawerClose,
  DrawerContent,
  DrawerHeader,
  DrawerFooter,
  DrawerTitle,
  DrawerDescription,
};
