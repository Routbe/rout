variable "github_org" {
  type        = string
  default     = "Routbe"
  description = "GitHub mirror organization. Canonical history is Forgejo."
}

variable "policy_path" {
  type        = string
  default     = "../policy/repos.json"
  description = "Single source of truth. This module never re-declares policy values."
}

variable "apply_enabled" {
  type        = bool
  default     = false
  description = <<-EOT
    Fail-closed gate. While false (default) every resource count/for_each is
    empty, so even an accidental `tofu apply` creates nothing. Flip to true
    only inside the owner-GO apply window, per docs/APPLY-CHECKLIST.md.
  EOT
}

variable "repos_to_cut" {
  type        = set(string)
  default     = []
  description = <<-EOT
    Explicit per-repo cut list (ADR-000 order: spec/tcb/ops, then
    admin/connectors, then web-public/mail/post, then core/desktop/android/ios).
    Empty by default: 0 empty repos, no bulk creation.
  EOT
  validation {
    condition = alltrue([for r in var.repos_to_cut : contains([
      "rout-spec", "rout-tcb", "rout-core", "rout-os", "rout-admin",
      "rout-connectors", "rout-mail", "rout-post", "rout-web-public",
      "rout-desktop", "rout-ios", "rout-android", "rout-ops",
    ], r)])
    error_message = "repos_to_cut may only contain the ADR-000 13 repo names."
  }
}

variable "manage_files" {
  type        = bool
  default     = false
  description = <<-EOT
    Keep false. LICENSE/SECURITY.md/CODEOWNERS land in the owner
    hardware-signed bootstrap commit on Forgejo and arrive via the mirror.
    API-created files would be unsigned bot commits and break the
    signed-history invariant.
  EOT
}
