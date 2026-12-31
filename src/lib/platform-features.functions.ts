/**
 * Public platform-feature flags (no personal data), split out of
 * the admin platform handler file so public pages (Studio) never import the
 * admin switch/workspace handlers into the public bundle.
 */
import { createServerFn } from "@tanstack/react-start";

/** Public: which platform features are on (no personal data), for hiding disabled UI. */
export const getPlatformFeatures = createServerFn({ method: "GET" }).handler(async () => {
  const { readPlatformFeatures } = await import("@/shared/platform/platform-features.server");
  return readPlatformFeatures();
});

