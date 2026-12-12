import { createFileRoute } from "@tanstack/react-router";
import { SECURITY_TXT } from "@/lib/security-txt";

/** RFC 9116 security contact (unsigned until the owner PGP key exists). */
export const Route = createFileRoute("/.well-known/security.txt")({
  server: {
    handlers: {
      GET: async () =>
        new Response(SECURITY_TXT, {
          headers: {
            "content-type": "text/plain; charset=utf-8",
            "cache-control": "public, max-age=3600",
          },
        }),
    },
  },
});
