import { redirect } from "@tanstack/react-router";
import { sessionAuthClientPort } from "@/shared/ports/admin-ports";

export async function controlAccess({ location }: { location: { href: string } }) {
  const user = await sessionAuthClientPort().getSessionUser();
  if (!user) throw redirect({ to: "/auth/$authView", params: { authView: "sign-in" }, search: { redirect: location.href } });
  const access = await sessionAuthClientPort().amIAdmin();
  if (!access.isAdmin) throw new Error("Dit beheerportaal is alleen voor beheerders.");
}