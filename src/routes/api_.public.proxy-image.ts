import { createFileRoute } from "@tanstack/react-router";

/**
 * Privacy proxy: visitors load third-party images through ROUT, so their IP
 * and cookies never reach the image host. Allowlisted hosts only.
 */
export const Route = createFileRoute("/api_/public/proxy-image")({
  server: {
    handlers: {
      GET: async ({ request }) => {
        const { guardRequest } = await import("@/lib/api-guard.server");
        const limited = guardRequest(request, "proxy-image", 300, 60000);
        if (limited) return limited;
        const { isAllowedProxyUrl, storageProxyHosts } = await import("@/lib/image-proxy-rules");
        const storageHosts = storageProxyHosts(process.env);
        const target = isAllowedProxyUrl(new URL(request.url).searchParams.get("url") ?? "", storageHosts);
        if (!target) return new Response("Not allowed", { status: 400 });
        try {
          const { readPublicImage } = await import("@/lib/public-image.server");
          const response = await readPublicImage(target.toString());
          if (response.ok) return response;
          const { unavailableImageResponse } = await import("@/lib/image-placeholder");
          return unavailableImageResponse();
        } catch (error) {
          const status = (error as { status?: number }).status;
          if (status === 400 || status === 413 || status === 415) return new Response("Image request refused", { status });
          const { unavailableImageResponse } = await import("@/lib/image-placeholder");
          return unavailableImageResponse();
        }
      },
    },
  },
});
