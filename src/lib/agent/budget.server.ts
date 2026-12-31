/**
 * Server-side agent budgets (blueprint §6.2, db/0319): a scope says what,
 * a budget says how much. Consumed atomically per member + client before
 * the mutation runs; exhaustion answers 429 + Retry-After + budget
 * headers so agents back off instead of hammering.
 */
import { AGENT_BUDGETS, type AgentBudgetKind } from "@/lib/oauth/agent-lane";
import { agentError } from "./responses";

export async function consumeAgentBudget(
  userId: string,
  clientId: string,
  kind: AgentBudgetKind,
): Promise<Response | null> {
  const budget = AGENT_BUDGETS[kind];
  const { sql, withDbContext } = await import("@/shared/platform/neon");
  let rows: Array<{ allowed: boolean; used: number; retry_after: number }>;
  try {
    rows = (await withDbContext(
      { userId, workspaceId: null },
      () =>
        sql`select allowed, used, retry_after from public.rout_agent_budget_consume(
        ${userId}::uuid, ${clientId}, ${kind}, ${budget.limit}, ${budget.windowSeconds})`,
    )) as Array<{ allowed: boolean; used: number; retry_after: number }>;
  } catch (error) {
    console.error("[agent-budget]", error);
    return agentError(500, "server_error", "Budget check is temporarily unavailable.");
  }
  const row = rows[0];
  if (row?.allowed) return null;
  const retryAfter = Math.max(1, row?.retry_after ?? budget.windowSeconds);
  const res = agentError(
    429,
    "rate_limited",
    `Agent budget exhausted for ${kind} (${budget.limit} per ${budget.windowSeconds}s). Retry after the Retry-After interval.`,
    { budget_kind: kind, budget_limit: budget.limit, budget_used: row?.used ?? budget.limit },
  );
  res.headers.set("retry-after", String(retryAfter));
  res.headers.set("x-rout-budget-limit", String(budget.limit));
  res.headers.set("x-rout-budget-remaining", "0");
  return res;
}
