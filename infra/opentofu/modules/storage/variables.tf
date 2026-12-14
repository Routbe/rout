variable "backup_bucket_name" {
  type        = string
  description = "pgBackRest bucket on Infomaniak Ceph S3 (s3.gva2.infomaniak.cloud)."
  validation {
    condition     = can(regex("^[a-z0-9][a-z0-9-]{2,62}$", var.backup_bucket_name))
    error_message = "backup_bucket_name must be a valid S3 bucket name."
  }
}
variable "object_lock_days" {
  type        = number
  description = "Object Lock COMPLIANCE retention in days."
  default     = 30
  validation {
    condition     = var.object_lock_days >= 30
    error_message = "Object Lock retention must be at least 30 days."
  }
}
variable "tags" {
  type        = map(string)
  description = "Bucket tags."
  default     = {}
}
