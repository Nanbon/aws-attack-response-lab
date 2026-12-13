variable "alert_email" {
  description = "Email address that gets the security alerts"
  type        = string
}

variable "responder_enabled" {
  description = "Turns the auto-response Lambda on or off"
  type        = bool
  default     = false
}