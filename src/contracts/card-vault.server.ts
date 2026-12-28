/**
 * Contract layer (ADR-000): NFC card batch/station administration as a
 * typed contract. The admin portal depends on this contract, never on
 * the vault TCB directly; key material stays behind the vault port
 * (future: rout-tcb behind a rout-spec API).
 */
export {
  createSdmBatch,
  createSdmFleetKey,
  exportStationBundle,
  importSdmManifest,
  listSdmBatches,
  listSdmStations,
  registerSdmStation,
  retireSdmStation,
} from "@/lib/vault/sdm-tap.server";
export { vaultPort } from "@/lib/vault/vault-port.server";
