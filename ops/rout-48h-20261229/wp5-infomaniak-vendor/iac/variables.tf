# ROUT / Delplanche
variable "region" {
  type        = string
  description = "Infomaniak Public Cloud region; set at apply gate, never guessed."
  validation {
    condition     = length(var.region) > 0 && var.region != "REPLACE_AT_APPLY_GATE"
    error_message = "region must be set explicitly at the apply gate."
  }
}

variable "image_id" {
  type        = string
  description = "Digest-pinned hardened image ID; set at apply gate after mirror+Cosign+SBOM verification."
  validation {
    condition     = length(var.image_id) > 0
    error_message = "image_id must be set explicitly at the apply gate."
  }
}

variable "apply_acknowledged" {
  type        = bool
  default     = false
  description = "Fail-closed apply switch. Blueprint runs keep this false."
  validation {
    condition     = var.apply_acknowledged == false
    error_message = "WP5 blueprint: apply is blocked until the owner gate flips this in a reviewed change."
  }
}
