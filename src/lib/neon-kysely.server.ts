/**
 * Kysely dialect over the Neon gateway for Better Auth.
 *
 * Each compiled query is sent as one atomic gateway batch through `runQuery`
 * (role switch + RLS context + guard included). Interactive transactions are
 * refused, never faked: Better Auth is configured with `transaction: false`
 * and runs its steps sequentially.
 */
import {
  PostgresAdapter,
  PostgresIntrospector,
  PostgresQueryCompiler,
  type CompiledQuery,
  type DatabaseConnection,
  type Dialect,
  type Driver,
  type Kysely,
  type QueryResult,
} from "kysely";
import { runQuery } from "@/shared/platform/neon";
import { planSessionQuery, sessionHardeningEnabled } from "@/lib/auth/session-token-adapter";
import { planVerificationQuery } from "@/lib/auth/verification-id-adapter";

const MUTATIONS = new Set(["INSERT", "UPDATE", "DELETE", "MERGE"]);

class GatewayConnection implements DatabaseConnection {
  async executeQuery<R>(compiled: CompiledQuery): Promise<QueryResult<R>> {
    // S2: session tokens only ever reach Postgres as sha256: digests, and a
    // refresh rotates the token when hardening is on (session-token-adapter).
    const plan = await planSessionQuery(compiled.sql, compiled.parameters, {
      rotation: sessionHardeningEnabled(),
    });
    // Verification reserve ids arrive as base64url digests (Better Auth
    // deterministic-id helper + function generateId); the uuid primary
    // key needs the deterministic UUID shape instead
    // (verification-id-adapter.ts, magic-link verify 500 for members
    // whose e-mail was not verified yet).
    const verificationPlan = plan
      ? null
      : await planVerificationQuery(compiled.sql, compiled.parameters);
    const r = await runQuery(
      plan?.sql ?? verificationPlan?.sql ?? compiled.sql,
      plan?.parameters ?? verificationPlan?.parameters ?? [...compiled.parameters],
    );
    let rows = r.rows as Record<string, unknown>[];
    if (plan) {
      const mapped = plan.mapRows(rows);
      rows = mapped.rows;
      if (mapped.reuseSessionId) {
        // A rotated-out token came back after its grace window: treat the
        // session as stolen and revoke it whole, whoever presented it.
        console.error("[session] token reuse after rotation; revoking session", {
          sessionId: mapped.reuseSessionId,
        });
        await runQuery("delete from neon_auth.session where id = $1", [
          mapped.reuseSessionId,
        ]).catch(() => undefined);
        const { recordSecurityEvent } = await import("@/lib/audit-log.server");
        await recordSecurityEvent({
          eventType: "session.token_reuse",
          payload: { sessionId: mapped.reuseSessionId },
        });
      }
    }
    return {
      rows: rows as R[],
      ...(MUTATIONS.has(r.command) ? { numAffectedRows: BigInt(r.rowCount ?? 0) } : {}),
    };
  }
  // eslint-disable-next-line require-yield
  async *streamQuery<R>(): AsyncIterableIterator<QueryResult<R>> {
    throw new Error("streaming_unsupported: the Neon gateway returns complete results");
  }
}

class GatewayDriver implements Driver {
  private readonly connection = new GatewayConnection();
  async init() {}
  async acquireConnection() {
    return this.connection;
  }
  async beginTransaction(): Promise<void> {
    throw new Error("interactive_transactions_unsupported: use one atomic PostgreSQL batch");
  }
  async commitTransaction(): Promise<void> {
    throw new Error("interactive_transactions_unsupported");
  }
  async rollbackTransaction(): Promise<void> {
    throw new Error("interactive_transactions_unsupported");
  }
  async releaseConnection() {}
  async destroy() {}
}

export class NeonGatewayDialect implements Dialect {
  createAdapter() {
    return new PostgresAdapter();
  }
  createDriver() {
    return new GatewayDriver();
  }
  createQueryCompiler() {
    return new PostgresQueryCompiler();
  }
  createIntrospector(db: Kysely<any>) {
    return new PostgresIntrospector(db);
  }
}

/** Better Auth `database` option: gateway dialect, no interactive transactions. */
export function betterAuthDatabase() {
  return { dialect: new NeonGatewayDialect(), type: "postgres" as const, transaction: false };
}
