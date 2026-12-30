# GitHub Actions hardening for the mirror. CI of record runs on Forgejo;
# mirror Actions exist for Scorecard/CodeQL/gitleaks evidence on the mirror.
resource "github_actions_repository_permissions" "mirror" {
  for_each        = local.repos
  repository      = github_repository.mirror[each.key].name
  enabled         = local.defaults.actions.enabled
  allowed_actions = local.defaults.actions.allowed_actions

  allowed_actions_config {
    github_owned_allowed = local.defaults.actions.github_owned_allowed
    verified_allowed     = local.defaults.actions.verified_allowed
    patterns_allowed     = local.defaults.actions.patterns_allowed
  }
}

resource "github_actions_repository_workflow_permissions" "mirror" {
  for_each                       = local.repos
  repository                     = github_repository.mirror[each.key].name
  default_workflow_permissions   = local.defaults.actions.default_workflow_permissions
  can_approve_pull_request_reviews = local.defaults.actions.can_approve_pull_request_reviews
}
# Workflow-file invariants (SHA pinning, persist-credentials: false,
# harden-runner first step, explicit permissions:, no pull_request_target,
# OIDC-only deploy jobs) live in templates/workflows/governance.yml and are
# checked by the governance status check in each repo, not by this module.
