# Rulesets: protect-main + protect-releases (v* tags), 0 bypass actors.
# NOTE solo-owner deadlock risk: required_approving_review_count >= 1 with
# code-owner + last-push approval means the owner cannot merge own PRs
# alone. That is intentional in target policy; the apply checklist requires
# a second trusted reviewer (or an explicit, time-boxed owner decision to
# phase the count) BEFORE apply. Never add a bypass actor to work around it.
locals {
  main_rs = local.defaults.rulesets.main
  tag_rs  = local.defaults.rulesets.release_tags
}

resource "github_repository_ruleset" "protect_main" {
  for_each    = local.repos
  name        = local.main_rs.name
  repository  = github_repository.mirror[each.key].name
  target      = "branch"
  enforcement = local.main_rs.enforcement

  # Deliberately NO bypass_actors block: nobody bypasses, including admins.

  conditions {
    ref_name {
      include = local.main_rs.include
      exclude = local.main_rs.exclude
    }
  }

  rules {
    deletion                = local.main_rs.rules.deletion
    non_fast_forward        = local.main_rs.rules.non_fast_forward
    required_linear_history = local.main_rs.rules.required_linear_history
    required_signatures     = local.main_rs.rules.required_signatures

    pull_request {
      required_approving_review_count   = local.main_rs.rules.pull_request.required_approving_review_count
      dismiss_stale_reviews_on_push     = local.main_rs.rules.pull_request.dismiss_stale_reviews_on_push
      require_code_owner_review         = local.main_rs.rules.pull_request.require_code_owner_review
      require_last_push_approval        = local.main_rs.rules.pull_request.require_last_push_approval
      required_review_thread_resolution = local.main_rs.rules.pull_request.required_review_thread_resolution
      allowed_merge_methods             = local.main_rs.rules.pull_request.allowed_merge_methods
    }

    required_status_checks {
      strict_required_status_checks_policy = local.main_rs.rules.required_status_checks.strict_required_status_checks_policy
      do_not_enforce_on_create             = local.main_rs.rules.required_status_checks.do_not_enforce_on_create

      dynamic "required_check" {
        for_each = each.value.required_status_checks
        content {
          context = required_check.value
        }
      }
    }

    dynamic "code_scanning" {
      for_each = contains(each.value.required_status_checks, "codeql") ? [1] : []
      content {
        code_scanning_tool {
          tool                      = local.main_rs.rules.code_scanning.tool
          alerts_threshold          = local.main_rs.rules.code_scanning.alerts_threshold
          security_alerts_threshold = local.main_rs.rules.code_scanning.security_alerts_threshold
        }
      }
    }
  }
}

resource "github_repository_ruleset" "protect_releases" {
  for_each    = local.repos
  name        = local.tag_rs.name
  repository  = github_repository.mirror[each.key].name
  target      = "tag"
  enforcement = local.tag_rs.enforcement

  # Deliberately NO bypass_actors block.

  conditions {
    ref_name {
      include = local.tag_rs.include
      exclude = local.tag_rs.exclude
    }
  }

  rules {
    deletion            = local.tag_rs.rules.deletion
    non_fast_forward    = local.tag_rs.rules.non_fast_forward
    update              = local.tag_rs.rules.update
    required_signatures = local.tag_rs.rules.required_signatures
    # creation stays unrestricted: signed v* tags must be creatable by the
    # release process; deletion/force/update after creation are blocked.
  }
}
