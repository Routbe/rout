terraform {
  required_version = ">= 1.10.0, < 2.0.0"
  required_providers {
    openstack = {
      source  = "terraform-provider-openstack/openstack"
      version = "3.5.1"
    }
  }
  # Remote state on Infomaniak Ceph S3, bucket bootstrapped outside
  # this state first, partial config via backend.hcl (example in this
  # directory, real file gitignored). Locking must be proven on Ceph
  # before the first apply; CI always inits with -backend=false.
  # This environment creates nothing by itself: apply needs the
  # fase-3 GO, exact plan review and the pre-apply gate, in that
  # order. See docs/POSTGRES-EU-DC4A-BLUEPRINT.md.
  backend "s3" {}
}
