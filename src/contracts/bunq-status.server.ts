/**
 * Contract layer (ADR-000): bunq API health as a typed contract. The
 * admin portal depends on this contract, never on the bunq connector
 * directly; credentials and session handling stay behind it
 * (future: rout-connectors behind a rout-spec API).
 */
import { bunqConfigured, checkBunqApiStatus } from "@/lib/bunq.server";

export type BunqApiStatus = {
  ok: boolean;
  status: number;
  message: string;
  accounts?: number;
};

export function bunqStatusConfigured(): boolean {
  return bunqConfigured();
}

export function readBunqApiStatus(): Promise<BunqApiStatus> {
  return checkBunqApiStatus();
}
