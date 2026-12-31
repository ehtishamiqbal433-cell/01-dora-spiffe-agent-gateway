variable "project_id" {
  type        = string
  description = "GCP project hosting the DORA NI-01 gateway and PAB policies."
}

variable "allowed_tenant_id" {
  type        = string
  default     = "eu-bank-tenant-001"
  description = "Authorized tenant boundary identifier."
}
