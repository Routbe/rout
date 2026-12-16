output "runner_count" {
  value       = length(openstack_compute_instance_v2.tamarin104)
  description = "0 while enable_apply is false (the CI/plan-only state)."
}

output "deadman_minutes" {
  value       = var.deadman_minutes
  description = "Hard self-shutdown deadline baked into cloud-init."
}

output "estimated_cost_eur_excl_vat" {
  value       = 0.19
  description = "90 min at ~EUR92.30/month 2027 a8-ram32 tariff, excl. VAT/FIP/volume pro-rata."
}
