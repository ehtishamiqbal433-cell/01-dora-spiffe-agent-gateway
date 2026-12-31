terraform {
  required_version = ">= 1.6.0"
}

locals {
  gateway_boundary = {
    project_id         = var.project_id
    allowed_tenant_id  = var.allowed_tenant_id
    sla_target_ms      = 120
    svid_max_ttl_hours = 1
  }
}
