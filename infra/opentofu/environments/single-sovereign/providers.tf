# Auth material comes from the environment only (short-lived Keystone
# token or application credential secret held by the operator). No
# credential, token or secret value ever appears in this repository.
provider "openstack" {
  # Keystone identity is on api.pub1.infomaniak.cloud; the Horizon
  # dashboard is on pub2 and pub2 identity returns 503 (verified
  # 2026-12-12). Region dc4-a, single-sovereign project.
  auth_url    = var.auth_url
  region      = var.region
  tenant_name = var.project_name
  # Application credential ID is not secret; its secret is supplied
  # via OS_APPLICATION_CREDENTIAL_SECRET in the environment only.
  application_credential_id = var.application_credential_id
}

provider "aws" {
  # Infomaniak Ceph S3 endpoint; credentials via environment only.
  region                      = var.s3_region
  skip_credentials_validation = true
  skip_metadata_api_check     = true
  skip_requesting_account_id  = true
  endpoints {
    s3 = var.s3_endpoint
  }
}
