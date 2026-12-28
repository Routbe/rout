/**
 * Contract layer (ADR-000): neutral read path for integration
 * killswitches. Connector and public code may read the switch map
 * through here; writing switches stays admin-only
 * (src/lib/integration-switches.server.ts + admin server functions).
 * Fails open (everything on) on database errors, as before the split.
 */
import { sql } from "@/lib/neon";
import type { SwitchMap, SwitchMode } from "./integration-switches";

type Row = Record<string, unknown>;

/** Reads all switches; fails open (everything on) on db errors. */
export async function readSwitches(): Promise<SwitchMap> {
  try {
    const rows = (await sql`select provider, mode from public.platform_integration_switches`) as Row[];
    const map: SwitchMap = {};
    for (const r of rows) map[String(r["provider"])] = String(r["mode"]) as SwitchMode;
    return map;
  } catch {
    return {};
  }
}
