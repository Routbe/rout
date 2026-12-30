# Apply checklist (owner-GO window only)

Hard stops: production gen59 freeze, #326/#325 not done, no explicit owner
GO naming the repo(s), licence still undecided for a repo in the cut list,
no second reviewer and no phasing decision. Any hard stop = do not apply.

## Before

- [ ] Owner GO recorded (date, repos, order). ADR-000 cut order respected:
      spec/tcb/ops -> admin/connectors -> web-public/mail/post ->
      core/desktop/android/ios. One repo per apply.
- [ ] `python3 tools/validate_policy.py` PASS; `python3 -m unittest discover -s tests` PASS.
- [ ] `python3 tools/drift_audit.py --github-api` baseline recorded
      (expected pre-cut: 13 NOT_CREATED, 0 DRIFT).
- [ ] OpenTofu binary present and version recorded; `tofu fmt -check`,
      `tofu init` (own EU state backend), `tofu validate`, `tofu plan`
      with `apply_enabled=false` shows 0 resources (fail-closed proof).
- [ ] Provider schema checked for validity-check / non-provider-pattern /
      private-vulnerability-reporting support; gaps listed, API/UI fallback
      ready with evidence capture.
- [ ] Apply token: fine-grained, this org only, minimum permissions,
      short TTL, in environment only, never in tfvars/logs/chat.
- [ ] Forgejo canonical repo bootstrapped per docs/BOOTSTRAP.md
      (hardware-signed main + v0.1.0) BEFORE the mirror exists.

## During

- [ ] `tofu plan -var apply_enabled=true -var 'repos_to_cut=["<repo>"]'`
      reviewed line by line against policy; plan saved as evidence.
- [ ] Apply exactly the reviewed plan. No console clicks that diverge
      from policy; provider-gap items via API/UI immediately after.
- [ ] Mirror push fast-forward/signed only; verify SHAs match Forgejo.

## After

- [ ] Drift audit 0 DRIFT / 0 UNVERIFIED for the cut repo.
- [ ] Negative tests (force/delete/unsigned/no-approval/secret-push) all
      rejected, evidence recorded.
- [ ] Scorecard copy filled, 10/10 or repo not announced.
- [ ] `apply_enabled=false` restored; apply token revoked/expired;
      state file backed up to own EU storage with versioning.
- [ ] Next repo only on a new owner GO. No bulk cut.
