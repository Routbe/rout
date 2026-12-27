# Auth material comes from the environment only (short-lived Keystone
# token or application credential secret held by the operator). No
# credential, token or secret value ever appears in this repository.
provider "openstack" {
  # Keystone identity is on api.pub1.infomaniak.cloud; the Horizon
  # dashboard is on pub2 and pub2 identity returns 503 (verified
  # 2026-12-12). Region dc4-a, same project as the v9 app node.
  auth_url    = var.auth_url
  region      = var.region
  tenant_name = var.project_name
  # Application credential ID is not secret; its secret is supplied
  # via OS_APPLICATION_CREDENTIAL_SECRET in the environment only.
  application_credential_id = var.application_credential_id
}
