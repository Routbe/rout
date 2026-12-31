import { createServerFn } from "@tanstack/react-start";

/** Publieke prijslijst voor de checkout (basisprijs, toeslagen, minimum donatie). */
export const getPricingSettings = createServerFn({ method: "GET" }).handler(async () => {
  const { getPricing } = await import("@/shared/platform/pricing-settings.server");
  return getPricing();
});
