output "backup_bucket" {
  description = "Backup bucket name."
  value       = aws_s3_bucket.backups.bucket
}
output "object_lock_days" {
  description = "Object Lock COMPLIANCE retention days."
  value       = var.object_lock_days
}
