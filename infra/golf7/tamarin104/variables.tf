variable "enable_apply" {
  type        = bool
  default     = false
  description = "Hard gate. False (default) plans zero resources. Setting true is the operator akkoord step and still requires Level 2 + dc4-a answers; CI only ever plans with mock providers."
}

variable "flavor_name" {
  type        = string
  default     = "a8-ram32-disk50-perf1"
  description = "Ephemeral 8 vCPU / 32 GB runner flavor (dc4 discovery must confirm the exact name; see ../dc4)."

  validation {
    condition     = can(regex("^a8-ram32", var.flavor_name))
    error_message = "Runner flavor must stay in the a8-ram32 class; permanent nodes stay <=8 GB, this one-shot runner is the documented exception."
  }
}

variable "image_name" {
  type        = string
  default     = ""
  description = "UEFI image name from dc4 discovery. Empty fails the plan when enable_apply is true."
}

variable "network_name" {
  type        = string
  default     = ""
  description = "Network for outbound artefact export only. No inbound ports are opened by this kit."
}

variable "key_pair" {
  type        = string
  default     = ""
  description = "Operator SSH key pair name for artefact retrieval before the deadman fires."
}

variable "deadman_minutes" {
  type        = number
  default     = 90
  description = "Hard self-shutdown deadline. Fixed at 90; the run budget inside is 75 minutes so artefacts export before shutdown."

  validation {
    condition     = var.deadman_minutes == 90
    error_message = "Deadman is fixed at 90 minutes by design; change requires a reviewed PR, not a variable override."
  }
}

variable "composition_ref" {
  type        = string
  default     = "fb537adb"
  description = "PR #104 head the runner checks out (formal/composition). Update only with the PR head, never a floating branch in an apply."
}
