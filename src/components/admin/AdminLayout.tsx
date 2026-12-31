import type { ReactNode } from "react";
import { useTranslation } from "react-i18next";
import { ChevronRight } from "lucide-react";
import { Link } from "@/shared/lib/router-compat";
import { RoutLogo } from "@/shared/components/RoutLogo";
import { usePortalFrame } from "@/shared/components/PortalContext";
import { cn } from "@/shared/lib/utils";

export interface AdminCrumb { label: string; to?: string }

/**
 * rout-admin own shell (split-drain batch 3): admin pages no longer import
 * the rout-os AppLayout (workspace switcher, profile menu, onboarding,
 * tours). Inside the admin portal the PortalFrame renders the sidebar;
 * standalone it renders a minimal header/main frame only.
 */
export function AdminLayout({
  children, title, description, crumbs, breadcrumbActions, actions, width = "default",
}: {
  children: ReactNode;
  title?: string;
  description?: string;
  crumbs?: AdminCrumb[];
  breadcrumbActions?: ReactNode;
  actions?: ReactNode;
  width?: "default" | "wide" | "full";
  trustBadges?: boolean;
  revealFooter?: boolean;
  tone?: "default" | "obsidian" | "infrastructure";
}) {
  const { t } = useTranslation();
  const Frame = usePortalFrame();
  const heading = (crumbs?.length || title) ? (
    <div className="mb-6 grid grid-cols-1 items-end gap-4 sm:flex sm:flex-wrap sm:justify-between">
      <div className="min-w-0">
        {crumbs?.length ? (
          <nav aria-label={t("ui.breadcrumb")} className="mb-2 flex flex-wrap items-center gap-1 text-xs text-muted-foreground">
            <Link to="/" className="tap-wide inline-flex min-h-11 items-center hover:text-foreground">ROUT</Link>
            {crumbs.map((c) => (
              <span key={c.label} className="flex min-w-0 items-center gap-1">
                <ChevronRight className="h-3 w-3 shrink-0" aria-hidden />
                {c.to ? <Link to={c.to} className="truncate hover:text-foreground">{c.label}</Link>
                      : <span className="truncate text-foreground">{c.label}</span>}
              </span>
            ))}
            {breadcrumbActions}
          </nav>
        ) : null}
        {title ? <h1 className="flex items-center gap-2 text-[28px] font-medium leading-tight sm:text-[34px]">{title}</h1> : null}
        {description ? <p className="mt-1 text-sm text-muted-foreground">{description}</p> : null}
      </div>
      {actions ? <div className="min-w-0 w-full sm:w-auto sm:shrink-0">{actions}</div> : null}
    </div>
  ) : null;
  if (Frame) return <Frame heading={heading} width={width}>{children}</Frame>;
  return (
    <div data-hardware-ui className="flex min-h-screen flex-col bg-background pb-[env(safe-area-inset-bottom)] text-foreground">
      <header data-testid="admin-header" className="fixed left-0 right-0 top-0 z-50 w-full pt-[env(safe-area-inset-top)] border-b border-border/50 bg-background/90 backdrop-blur-md">
        <div className="container mx-auto flex h-16 items-center gap-4 px-4">
          <Link to="/" className="inline-flex min-h-11 shrink-0 items-center" aria-label={t("ui.routHome")}><RoutLogo size={28} /></Link>
        </div>
      </header>
      <main className="flex-1 pt-[calc(4rem+env(safe-area-inset-top))]">
        <div className={cn("mx-auto w-full min-w-0", width === "full" ? "max-w-full" : "px-4 py-8 sm:px-6", width === "wide" ? "max-w-7xl" : width === "default" ? "max-w-5xl" : "")}>
          {heading}{children}
        </div>
      </main>
    </div>
  );
}
