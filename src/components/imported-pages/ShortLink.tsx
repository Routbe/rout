import { useEffect, useState } from "react";
import { useParams, Link } from "@/shared/lib/router-compat";
import { Loader2 } from "lucide-react";
import { db } from "@/lib/db/client";
import { useI18n } from "@/shared/i18n";
import { publicShortLinkDestination } from "@/lib/security/redirect-target";

type Status = "resolving" | "not_found" | "disabled" | "expired" | "suspended" | "error";

type ResolveShortLinkRow = { id: string; status: string; target_url: string | null };

/**
 * Public resolver for both QR redirects and short links (`/s/:slug`).
 *
 * The lookup runs through a database function so the links table stays fully
 * locked down — visitors can only ever resolve the exact code they hold.
 */
export default function ShortLink() {
  const { slug } = useParams<{ slug: string }>();
  return <ShortLinkResolver slug={slug ?? ""} />;
}

/**
 * Resolver los van de route, zodat `rout.be/A89K` (root-namespace, Base36)
 * dezelfde engine gebruikt als `/s/:slug`. Codes worden case-insensitief
 * opgezocht: de QR draagt hoofdletters, de databank kleine letters.
 */
export function ShortLinkResolver({ slug: raw }: { slug: string }) {
  const { t } = useI18n();
  const slug = raw.toLowerCase();
  const [status, setStatus] = useState<Status>("resolving");

  useEffect(() => {
    if (!slug) {
      setStatus("not_found");
      return;
    }
    let active = true;

    void (async () => {
      const { data, error } = await (
        db as unknown as {
          rpc: (
            fn: string,
            args: unknown,
          ) => Promise<{ data: unknown; error: { message: string } | null }>;
        }
      ).rpc("resolve_short_link", { _slug: slug });
      if (!active) return;
      const row = Array.isArray(data) ? (data[0] as ResolveShortLinkRow | undefined) : null;

      if (error || !row) {
        setStatus(error ? "error" : "not_found");
        return;
      }
      if (row.status !== "ok" || !row.target_url) {
        setStatus((row.status as Status) ?? "error");
        return;
      }

      // The visit is counted by the server-side request handler of this
      // route; the browser never records scans for a caller-chosen QR id.
      // The fallback follows the same leaving-confirmation rule as the edge.
      const destination = publicShortLinkDestination(row.target_url);
      if (!destination) {
        setStatus("error");
        return;
      }
      window.location.replace(destination);
    })();

    return () => {
      active = false;
    };
  }, [slug]);

  if (status === "resolving") {
    return (
      <div className="flex min-h-screen items-center justify-center bg-background px-4">
        <p className="flex items-center gap-2 text-sm text-muted-foreground">
          <Loader2 className="h-4 w-4 animate-spin" /> {t("shortlink.redirecting")}
        </p>
      </div>
    );
  }

  const message = {
    title: t(`shortlink.${status}.title`),
    body: t(`shortlink.${status}.body`),
  };
  return (
    <div className="flex min-h-screen items-center justify-center bg-background px-4">
      <div className="max-w-sm text-center">
        <h1 className="text-xl font-semibold text-foreground">{message.title}</h1>
        <p className="mt-2 text-sm text-muted-foreground">{message.body}</p>
        <Link
          to="/"
          className="mt-6 inline-flex items-center justify-center rounded-md border border-border px-4 py-2 text-sm font-medium text-foreground transition-colors hover:bg-accent"
        >
          {t("shortlink.home")}
        </Link>
      </div>
    </div>
  );
}
