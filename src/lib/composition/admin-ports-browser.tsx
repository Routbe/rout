/**
 * Client adapters for the rout-admin hexagonal ports — ROUT / Delplanche.
 *
 * Binds the client halves of SessionAuthPort / AdminRepositoryPort /
 * DomainEventPort to the real session provider, gateway and public
 * components. Importing this file registers the adapters; src/router.tsx
 * imports it so registration happens before any admin screen renders, on
 * the server (SSR) and in the browser alike.
 *
 * Only public-safe modules are imported here: nothing admin-only may be
 * pulled into the public bundle through the composition root (the import
 * boundary test and bundle leak gate enforce that).
 */
import { LanguageToggle } from "@/components/LanguageToggle";
import { TwoFactorSetup } from "@/components/auth/TwoFactorSetup";
import { PhoneShowcase } from "@/components/home/PhoneShowcase";
import { useAuth } from "@/hooks/useAuth";
import { useIsAdmin } from "@/hooks/useIsAdmin";
import { getSessionUser } from "@/lib/auth.functions";
import { runDbQuery, runDbRpc } from "@/lib/db/gateway.functions";
import { amIAdmin } from "@/lib/role-probe.functions";
import { listShowcaseHandles } from "@/lib/showcase.functions";
import {
  registerAdminPorts,
  type AdminRepositoryClientPort,
  type DomainClientPort,
  type SessionAuthClientPort,
} from "@/shared/ports/admin-ports";
import type { QueryResult } from "@/shared/platform/db-types";

const sessionAuthClient: SessionAuthClientPort = {
  useSession() {
    const { user, loading, signOut } = useAuth();
    return { user, loading, signOut };
  },
  useIsAdmin() {
    return useIsAdmin();
  },
  async getSessionUser() {
    return getSessionUser();
  },
  async amIAdmin() {
    return amIAdmin();
  },
  LanguageToggle,
  TwoFactorSetup,
};

function fail(error: unknown, isRow: boolean): QueryResult {
  return {
    data: isRow ? null : [],
    error: { message: error instanceof Error ? error.message : "Request failed" },
    count: null,
    status: 500,
  };
}

const adminRepositoryClient: AdminRepositoryClientPort = {
  async execute(descriptor) {
    try {
      return await runDbQuery({ data: descriptor });
    } catch (error) {
      return fail(error, Boolean(descriptor.rowMode));
    }
  },
  async executeRpc(descriptor) {
    try {
      return await runDbRpc({ data: descriptor });
    } catch (error) {
      return fail(error, true);
    }
  },
};

const domainClient: DomainClientPort = {
  async listShowcaseHandles() {
    return listShowcaseHandles();
  },
  PhoneShowcase,
};

registerAdminPorts({ sessionAuthClient, adminRepositoryClient, domainClient });
