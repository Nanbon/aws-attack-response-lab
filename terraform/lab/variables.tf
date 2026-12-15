variable "lab_mode" {
  description = "vulnerable = intentional mistakes on (for the attack). fixed = mistakes removed (for Phase 10)."
  type        = string
  default     = "vulnerable"

  validation {
    condition     = contains(["vulnerable", "fixed"], var.lab_mode)
    error_message = "lab_mode must be \"vulnerable\" or \"fixed\"."
  }
}