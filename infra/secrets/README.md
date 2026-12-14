# Secret rotation verification (names only)

`rotation-manifest.json` is the machine-checkable form of the
old-admin rotation/revocation list: all 28 old-admin env names
(11 sensitive rotate/revoke + 17 config delete-copy), the KEK-class
split-custody subset (`ROUT_VAULT_KEK`, `PSP_ENCRYPTION_KEY`:
removing the old copy is mandatory, rotating the key itself is a
separate re-wrap ceremony, never a blind rotate-at-move), the names
forbidden on the new admin surface, the fresh-admin continuity copies
that join the rotation list at cutover, the `MAIL_PROVIDER` anomaly,
and the Phase 6A Brevo -> Infomaniak mail unification name set.

Values never appear in the manifest, in verifier input or in verifier
output. Input files are one env name per line; a line carrying a value
fails the run without printing it.

```sh
python3 infra/scripts/verify-secret-rotation.py --phase phase5 \
  --old-admin-names old-admin.names \
  --new-admin-names new-admin.names \
  --public-names public.names

python3 infra/scripts/verify-secret-rotation.py --phase phase6a \
  --new-admin-names new-admin.names --public-names public.names \
  --mail-provider-value-file mail-provider.txt --mx-verified
```

Phase 5 proves: the old-admin inventory is exactly the 28 manifest
names, no forbidden name exists on the new admin surface, and every
name shared between public and new admin is listed as
rotation-required at cutover. Phase 6A additionally proves every
Brevo name is gone, the Infomaniak SMTP name set is complete, and
`MAIL_PROVIDER` is a plain provider name (shape-checked, never
printed). Provider-side revocation (Brevo key, Scaleway keys, old
database credentials) is a manual checklist item the verifier cannot
prove from names; it says so instead of passing silently.
