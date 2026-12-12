-- 0312 — S1 vervolg: PUBLIC-EXECUTE weg op alle SECURITY DEFINER-functies
-- (forward-only). Gestapeld op 0311.
--
-- Achtergrond: Postgres geeft nieuwe functies standaard EXECUTE aan PUBLIC;
-- db/53 en de Neon default privileges maakten daar rout_app bovenop. 0259/
-- 0260/0261 en 0309/0311 haalden PUBLIC alleen weg waar het toen opviel.
-- Zolang PUBLIC EXECUTE houdt, kan elke toekomstige login-rol (een nieuwe
-- service-rol, een lek in een andere app op dezelfde database) elke definer
-- aanroepen die rout_app kan aanroepen, inclusief wallet_credit en de
-- vault_enclave-entry-points. Er is geen legitieme PUBLIC-aanroeper: de app
-- draait als rout_app (of stapt er per transactie naartoe), Better Auth als
-- rout_auth, systeem-jobs als rout_system, account-merge als
-- rout_merge_executor. Policies en constraints evalueren als de
-- query-rol (rout_app), niet als PUBLIC.
--
-- Deze migratie behoudt de effectieve toegang exact: wie vandaag als
-- rout_app kan uitvoeren (expliciet of via PUBLIC, inclusief proacl NULL =
-- ingebouwde default) krijgt eerst een expliciete rout_app-grant, daarna
-- gaat PUBLIC eraf. Definers die rout_app bewust niet mag uitvoeren
-- (0311-helpers, 0309-ledger, owner-only orphans) krijgen géén grant terug.
-- Andere rollen (rout_system, rout_merge_executor) houden hun expliciete
-- grants. Bodies en data veranderen niet.
--
-- Rollback: grant execute ... to public per functie (niet aanbevolen).
-- Scope is bewust alleen definers in public/vault_enclave; SECURITY
-- INVOKER-functies vallen buiten S1 en houden hun huidige ACL.

do $$
declare
  r record;
  n integer := 0;
  kept integer := 0;
begin
  for r in
    select p.oid::regprocedure as fn,
           pg_catalog.has_function_privilege('rout_app', p.oid, 'execute') as app_can
      from pg_catalog.pg_proc p
      join pg_catalog.pg_namespace ns on ns.oid = p.pronamespace
     where p.prosecdef
       and ns.nspname in ('public', 'vault_enclave')
       and (p.proacl is null
            or exists (select 1 from pg_catalog.aclexplode(p.proacl) a
                        where a.grantee = 0 and a.privilege_type = 'EXECUTE'))
  loop
    if r.app_can then
      execute format('grant execute on function %s to rout_app', r.fn);
      kept := kept + 1;
    end if;
    execute format('revoke execute on function %s from public', r.fn);
    n := n + 1;
  end loop;
  raise notice '0312: PUBLIC execute revoked on % definers, rout_app access preserved on %', n, kept;
end $$;
