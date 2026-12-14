# pgBackRest repository: client-side encrypted continuous WAL + backups
# on Infomaniak Ceph Object Storage with Object Lock COMPLIANCE.
# Legacy Swift does not support Object Lock and must not be used; the
# bucket is created on the Ceph endpoint with Object Lock enabled at
# creation time (it cannot be added later) and verified in the manager
# before the first backup. Reachability: data-net has no internet
# route; WAL traffic goes through the allowlisted egress proxy
# (CONNECT s3.gva2.infomaniak.cloud:443 only) or a proven private
# endpoint. The OpenTofu state bucket is deliberately not created
# here: a state cannot create its own backend bucket.
#
resource "aws_s3_bucket" "backups" {
  #checkov:skip=CKV_AWS_18:Access logging to a second bucket is not part of the Ceph endpoint design; access is credential-scoped and WAL objects are client-side encrypted.
  #checkov:skip=CKV_AWS_144:Cross-region replication would copy backups outside the chosen Swiss/EU boundary; durability is Ceph plus Object Lock COMPLIANCE.
  #checkov:skip=CKV_AWS_145:pgBackRest encrypts client-side before upload; provider SSE-KMS is not part of the Infomaniak Ceph contract and must not become a key-custody dependency.
  #checkov:skip=CKV2_AWS_62:Event notifications have no consumer in this design; adding one widens the egress surface.
  #checkov:skip=CKV2_AWS_61:Lifecycle expiry would fight Object Lock COMPLIANCE retention; retention is pgBackRest policy plus the lock.
  bucket              = var.backup_bucket_name
  object_lock_enabled = true
  tags                = var.tags
}
resource "aws_s3_bucket_versioning" "backups" {
  bucket = aws_s3_bucket.backups.id
  versioning_configuration {
    status = "Enabled"
  }
}
resource "aws_s3_bucket_object_lock_configuration" "backups" {
  bucket = aws_s3_bucket.backups.id
  rule {
    default_retention {
      mode = "COMPLIANCE"
      days = var.object_lock_days
    }
  }
}
resource "aws_s3_bucket_public_access_block" "backups" {
  bucket                  = aws_s3_bucket.backups.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}
