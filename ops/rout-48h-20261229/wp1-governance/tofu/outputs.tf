output "repos_managed" {
  description = "Repos this module would manage. Empty until apply gate opens."
  value       = sort(keys(local.repos))
}

output "policy_version" {
  description = "Policy version driving this module."
  value       = local.policy.policy_version
}

output "apply_enabled" {
  description = "Fail-closed gate state. Must be false outside an owner-GO apply window."
  value       = var.apply_enabled
}
