# ROUT repo governance as code - OpenTofu.
# Canonical git is Forgejo; this module governs ONLY the GitHub signed
# read-only mirror (org Routbe). DO NOT APPLY before the ADR-000 cut gate
# (#326/#325 done + explicit owner GO per repo). See docs/APPLY-CHECKLIST.md.
# Attribution: ROUT / Delplanche.
terraform {
  required_version = ">= 1.6.0"
  required_providers {
    github = {
      source  = "integrations/github"
      version = "~> 6.0"
    }
  }
  # Remote state on own European infrastructure, encrypted, versioned,
  # Object-Lock/WORM where available. Configure at apply time; no backend
  # is hardcoded here so `tofu validate` stays offline and credential-free.
}

provider "github" {
  owner = var.github_org
  # Token via environment only (GITHUB_TOKEN). Never in code, tfvars, or logs.
  # Least privilege fine-grained token, short TTL, created by the owner at
  # apply time; this bundle never creates or stores tokens.
}
