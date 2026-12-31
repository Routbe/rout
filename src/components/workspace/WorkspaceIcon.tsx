import { WORKSPACE_ICONS, resolveWorkspaceIcon } from "@/lib/workspace-icons";
import { cn } from "@/shared/lib/utils";

type Props = {
  avatarUrl?: string | null;
  icon?: string | null;
  category?: string | null;
  className?: string;
  /** Rendered size of the inner glyph. */
  iconClassName?: string;
  /** Text for the uploaded logo; leave empty when a visible name sits next to it. */
  alt?: string;
};

/** Uploaded logo when present, otherwise the chosen or category icon. */
export function WorkspaceIcon({ avatarUrl, icon, category, className, iconClassName, alt = "" }: Props) {
  if (avatarUrl) {
    return <img src={avatarUrl} alt={alt} className={cn("h-4 w-4 shrink-0 rounded object-cover", className)} />;
  }
  const Glyph = WORKSPACE_ICONS[resolveWorkspaceIcon(icon, category)];
  return <Glyph className={cn("h-4 w-4 shrink-0", className, iconClassName)} aria-hidden />;
}
