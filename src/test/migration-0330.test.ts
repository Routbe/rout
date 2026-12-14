// @vitest-environment node
/**
 * db/0330 OpenBao Transit wrap formats on an offline replay of db/:
 * RVK1/RFK1 rows rewrap forward to RVK2/RFK2, v2 rotates only to a higher
 * transit key version, retire-once works again (the db/0222 guard made it
 * impossible), and identity changes, downgrades and deletes still raise.
 * Raakt Neon nooit; de migratie is voorbereid, niet toegepast.
 */
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import type { PGlite } from "@electric-sql/pglite";
import { replayDb } from "../../scripts/formal-rls/replay";

let db: PGlite;
beforeAll(async () => {
  db = await replayDb(() => true);
}, 600_000);
afterAll(async () => {
  await db?.close();
});

const KEK_ID = "decode(repeat('01', 16), 'hex')";
const KEK_ID_2 = "decode(repeat('02', 16), 'hex')";
// RVK1: magic || kek_id || 60 bytes of nonce+ciphertext+tag shape.
const RVK1 = `decode('52564b31', 'hex') || ${KEK_ID} || decode(repeat('aa', 60), 'hex')`;
const RFK1 = `decode('52464b31', 'hex') || ${KEK_ID} || decode(repeat('aa', 60), 'hex')`;
const transitWrap = (magicHex: string, version: number) =>
  `decode('${magicHex}', 'hex') || ${KEK_ID_2} || decode(lpad(to_hex(${version}), 8, '0'), 'hex')` +
  ` || convert_to('vault:v${version}:${"A".repeat(64)}', 'UTF8')`;
const RVK2_V1 = transitWrap("52564b32", 1);
const RVK2_V2 = transitWrap("52564b32", 2);
const RFK2_V1 = transitWrap("52464b32", 1);

describe("db/0330 transit wrap formats", () => {
  it("rewraps a server key RVK1 -> RVK2 -> RVK2 v2, refuses downgrade and identity change, retires once", async () => {
    await db.exec(
      `insert into vault_enclave.server_keys (kid, public_key, wrapped_seed, kek_id)
       select substring(sha256(convert_to('rout.rve1.kid', 'UTF8') || decode(repeat('ab', 1600), 'hex')) from 1 for 16),
              decode(repeat('ab', 1600), 'hex'), ${RVK1}, ${KEK_ID}`,
    );
    await db.exec(`update vault_enclave.server_keys set wrapped_seed = ${RVK2_V1}, kek_id = ${KEK_ID_2}`);
    await db.exec(`update vault_enclave.server_keys set wrapped_seed = ${RVK2_V2}, kek_id = ${KEK_ID_2}`);
    // Downgrade to a lower transit version and back to RVK1 both refuse.
    await expect(
      db.exec(`update vault_enclave.server_keys set wrapped_seed = ${RVK2_V1}, kek_id = ${KEK_ID_2}`),
    ).rejects.toThrow(/rewrapped forward/);
    await expect(
      db.exec(`update vault_enclave.server_keys set wrapped_seed = ${RVK1}, kek_id = ${KEK_ID}`),
    ).rejects.toThrow(/rewrapped forward/);
    // Identity is immutable.
    await expect(
      db.exec(`update vault_enclave.server_keys set public_key = decode(repeat('cd', 1600), 'hex')`),
    ).rejects.toThrow(/identity is immutable/);
    // Retire once works (impossible before 0330); a second change refuses.
    await db.exec(`update vault_enclave.server_keys set retired_at = now()`);
    await expect(db.exec(`update vault_enclave.server_keys set retired_at = now() + interval '1 day'`)).rejects.toThrow(
      /retired once or rewrapped forward/,
    );
    await expect(db.exec(`delete from vault_enclave.server_keys`)).rejects.toThrow(/append-only/);
  });

  it("rejects an RVK2 blob whose header version lies about the ciphertext", async () => {
    const lying =
      `decode('52564b32', 'hex') || ${KEK_ID_2} || decode('00000009', 'hex')` +
      ` || convert_to('vault:v1:${"A".repeat(64)}', 'UTF8')`;
    await expect(
      db.exec(
        `insert into vault_enclave.server_keys (kid, public_key, wrapped_seed, kek_id, retired_at)
         select substring(sha256(convert_to('rout.rve1.kid', 'UTF8') || decode(repeat('ef', 1600), 'hex')) from 1 for 16),
                decode(repeat('ef', 1600), 'hex'), ${lying}, ${KEK_ID_2}, now()`,
      ),
    ).rejects.toThrow(/server_keys_wrap_format/);
  });

  it("rewraps a profile field key RFK1 -> RFK2 and refuses the way back", async () => {
    await db.exec(
      `insert into vault_enclave.profile_field_keys (version, kid, wrapped_key, kek_id)
       values (1, decode(repeat('03', 16), 'hex'), ${RFK1}, ${KEK_ID})`,
    );
    await db.exec(`update vault_enclave.profile_field_keys set wrapped_key = ${RFK2_V1}, kek_id = ${KEK_ID_2} where version = 1`);
    await expect(
      db.exec(`update vault_enclave.profile_field_keys set wrapped_key = ${RFK1}, kek_id = ${KEK_ID} where version = 1`),
    ).rejects.toThrow(/rewrapped forward/);
    await db.exec(`update vault_enclave.profile_field_keys set retired_at = now() where version = 1`);
    const rows = await db.query<{ magic: string }>(
      "select encode(substring(wrapped_key from 1 for 4), 'escape') as magic from vault_enclave.profile_field_keys where version = 1",
    );
    expect(rows.rows[0]?.magic).toBe("RFK2");
  });
});
