import { Toaster as Sonner } from "sonner";
import { useIsClient } from "@/shared/components/DynStyle";

type ToasterProps = React.ComponentProps<typeof Sonner>;

const Toaster = ({ ...props }: ToasterProps) => {
  const isClient = useIsClient();
  // Client-only, like the Radix toaster: Sonner's container carries its
  // CSS variables in a style attribute, which CSP style-src-attr 'none'
  // refuses in SSR HTML. It is empty until the first toast.
  if (!isClient) return null;
  return (
    <Sonner
      className="toaster group"
      toastOptions={{
        classNames: {
          toast:
            "group toast group-[.toaster]:bg-background group-[.toaster]:text-foreground group-[.toaster]:border-border group-[.toaster]:shadow-lg",
          description: "group-[.toast]:text-muted-foreground",
          actionButton: "group-[.toast]:bg-primary group-[.toast]:text-primary-foreground",
          cancelButton: "group-[.toast]:bg-muted group-[.toast]:text-muted-foreground",
        },
      }}
      {...props}
    />
  );
};

export { Toaster };
