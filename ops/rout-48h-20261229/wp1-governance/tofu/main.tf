# All values come from policy/repos.json. If a value is wrong, fix the
# policy (validator + tests gate it), never override it here.
locals {
  policy   = jsondecode(file(var.policy_path))
  defaults = local.policy.defaults
  repos = var.apply_enabled ? {
    for r in local.policy.repos : r.name => r
    if contains(var.repos_to_cut, r.name)
  } : {}
  # private-until-audit-then-public starts private; flipping to public is a
  # separate owner GO after the audit gate, never an automatic transition.
  visibility = {
    for name, r in local.repos : name =>
    r.visibility_recommendation == "public" ? "public" : "private"
  }
  prod_env_repos = {
    for name, r in local.repos : name => r
    if contains(r.environments, "production")
  }
}

resource "github_repository" "mirror" {
  for_each = local.repos

  name        = each.key
  description = "${each.value.purpose} Mirror of the canonical Forgejo repository. ROUT / Delplanche."
  visibility  = local.visibility[each.key]

  # No auto_init, no license_template: the first commit is the owner
  # hardware-signed bootstrap commit mirrored from Forgejo (docs/BOOTSTRAP.md).
  auto_init          = false
  archive_on_destroy = true

  has_wiki        = local.defaults.features.has_wiki
  has_projects    = local.defaults.features.has_projects
  has_discussions = local.defaults.features.has_discussions
  has_issues      = local.defaults.features.has_issues
  has_downloads   = local.defaults.features.has_downloads

  allow_squash_merge          = local.defaults.merge.allow_squash_merge
  allow_merge_commit          = local.defaults.merge.allow_merge_commit
  allow_rebase_merge          = local.defaults.merge.allow_rebase_merge
  allow_auto_merge            = local.defaults.merge.allow_auto_merge
  allow_update_branch         = local.defaults.merge.allow_update_branch
  delete_branch_on_merge      = local.defaults.merge.delete_branch_on_merge
  squash_merge_commit_title   = local.defaults.merge.squash_merge_commit_title
  squash_merge_commit_message = local.defaults.merge.squash_merge_commit_message
  web_commit_signoff_required = local.defaults.merge.web_commit_signoff_required

  vulnerability_alerts = true

  security_and_analysis {
    secret_scanning {
      status = local.defaults.security.secret_scanning
    }
    secret_scanning_push_protection {
      status = local.defaults.security.secret_scanning_push_protection
    }
    # PROVIDER GAP (honest): secret_scanning_validity_checks and
    # secret_scanning_non_provider_patterns are in policy + drift audit
    # (API fields exist) but may not be exposed by the provider version
    # pinned at apply time. Verify with `tofu providers schema -json`
    # in the apply window; until then enable via API/UI and let the drift
    # audit prove it. Never silently drop them from policy.
  }

  lifecycle {
    prevent_destroy = true
  }
}

resource "github_repository_dependabot_security_updates" "mirror" {
  for_each   = local.repos
  repository = github_repository.mirror[each.key].name
  enabled    = local.defaults.security.dependabot_security_updates == "enabled"
}

# Private vulnerability reporting has no stable provider resource at design
# time; policy requires it, drift audit checks it, apply checklist enables
# it via API/UI with screenshot evidence. (Honest gap, not silently dropped.)

resource "github_repository_environment" "production" {
  for_each    = local.prod_env_repos
  repository  = github_repository.mirror[each.key].name
  environment = "production"

  deployment_branch_policy {
    protected_branches     = true
    custom_branch_policies = false
  }
  # Required reviewers + OIDC federation are configured in the apply window:
  # reviewer identity and the cloud OIDC trust are owner decisions, and no
  # long-lived environment secrets may be created here (OIDC only).
}
