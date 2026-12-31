import { useToast } from "@/shared/hooks/use-toast";
import { useIsClient } from "@/shared/components/DynStyle";
import {
  Toast,
  ToastClose,
  ToastDescription,
  ToastProvider,
  ToastTitle,
  ToastViewport,
} from "@/shared/ui/toast";

export function Toaster() {
  const { toasts } = useToast();
  const isClient = useIsClient();
  // Client-only: Radix hardcodes style="pointer-events:none" on its toast
  // viewport, which CSP style-src-attr 'none' refuses in SSR HTML. The
  // viewport is empty until the first toast, so mounting it after
  // hydration (React then applies the style through CSSOM) changes
  // nothing visually; queued toasts render on mount.
  if (!isClient) return null;

  return (
    <ToastProvider>
      {toasts.map(function ({ id, title, description, action, ...props }) {
        return (
          <Toast key={id} {...props}>
            <div className="grid gap-1">
              {title && <ToastTitle>{title}</ToastTitle>}
              {description && <ToastDescription>{description}</ToastDescription>}
            </div>
            {action}
            <ToastClose />
          </Toast>
        );
      })}
      <ToastViewport />
    </ToastProvider>
  );
}
