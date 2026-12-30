variable "project_id" {
  description = "Target GCP project ID for Cymbal Health deployment (required; project number is auto-derived)."
  type        = string

  validation {
    condition     = length(trimspace(var.project_id)) > 0
    error_message = "project_id must be a non-empty GCP project ID."
  }
}

variable "region" {
  description = "Primary GCP region for serverless compute, private data, and AI guardrails."
  type        = string
  default     = "us-central1"
}

variable "resource_prefix" {
  description = "Prefix applied to all Cymbal Health GCP resources for clean isolation and zero-residue teardown."
  type        = string
  default     = "cymbal-health"

  validation {
    condition     = can(regex("^[a-z][a-z0-9-]{1,16}[a-z0-9]$", var.resource_prefix))
    error_message = "resource_prefix must be 3-18 lowercase alphanumeric/hyphen characters starting and ending with a letter or digit."
  }
}

variable "environment" {
  description = "Deployment environment label."
  type        = string
  default     = "prod"
}

variable "exposure_mode" {
  description = "Network exposure and authentication mode: external_alb_iap (default), internal_alb, proxy_only, or external_alb_public_demo."
  type        = string
  default     = "external_alb_iap"

  validation {
    condition     = contains(["external_alb_iap", "internal_alb", "proxy_only", "external_alb_public_demo"], var.exposure_mode)
    error_message = "exposure_mode must be one of: external_alb_iap, internal_alb, proxy_only, external_alb_public_demo."
  }
}

variable "deploy_mode" {
  description = "Application topology to deploy: v3 (default), v1 (portal only), or side_by_side (both v1 and v3 host-routed)."
  type        = string
  default     = "v3"

  validation {
    condition     = contains(["v3", "v1", "side_by_side"], var.deploy_mode)
    error_message = "deploy_mode must be one of: v3, v1, side_by_side."
  }
}

variable "enable_backlog_mcp" {
  description = "Deploy the optional internal GitHub Backlog MCP Cloud Run service and its dedicated IAM identity."
  type        = bool
  default     = false
}

variable "iap_allowed_members" {
  description = "IAM principals granted access via IAP (external_alb_iap), IAP TCP + Cloud Run invoker (internal_alb), or Cloud Run invoker (proxy_only). Example: [\"user:operator@example.com\"]."
  type        = list(string)
  default     = []
}

variable "iap_oauth2_client_id" {
  description = "Optional custom OAuth 2.0 Client ID for Backend-Service IAP. Leave empty to use Google-managed OAuth."
  type        = string
  default     = ""
}

variable "iap_oauth2_client_secret" {
  description = "Optional custom OAuth 2.0 Client Secret for Backend-Service IAP. Must be provided when iap_oauth2_client_id is set."
  type        = string
  default     = ""
  sensitive   = true
}

variable "enable_iap_tcp_dest_group" {
  description = "Create a regional IAP TCP Destination Group for the Internal ALB VIP when exposure_mode = internal_alb."
  type        = bool
  default     = true
}

variable "custom_domain" {
  description = "Optional base custom domain for External ALB Managed SSL and host routing (e.g. cymbal-health.example.com). If empty on external modes, falls back to <resource_prefix>.<lb_ip>.nip.io."
  type        = string
  default     = ""
}

variable "cloud_dns_managed_zone" {
  description = "Optional existing Cloud DNS managed zone name. When set with custom_domain on external modes, creates A record(s) pointing to the External ALB IP."
  type        = string
  default     = ""
}

variable "waf_default_deny_with_ip_allowlist" {
  description = "When true, Cloud Armor default rule denies unmatched IPs with 403 and only waf_allowed_ip_ranges pass after OWASP inspection. Defaults to false for external_alb_iap and true for external_alb_public_demo."
  type        = bool
  default     = null
}

variable "waf_allowed_ip_ranges" {
  description = "Allowlisted client IPv4 CIDRs (up to 10 /32 ranges) for Cloud Armor IP allowlist enforcement."
  type        = list(string)
  default     = []
}

variable "allow_world_open_demo" {
  description = "Explicit opt-in allowing external_alb_public_demo without waf_allowed_ip_ranges. Keep false for enterprise security compliance."
  type        = bool
  default     = false
}

variable "discovery_engine_location" {
  description = "Location for Vertex AI Search clinical protocols Data Store and Engine."
  type        = string
  default     = "global"
}

variable "portal_image" {
  description = "Optional container image URI fallback for single-portal deploy modes (v1 or v3)."
  type        = string
  default     = ""
}

variable "portal_v1_image" {
  description = "Optional override container image URI for Tier 1 <resource_prefix>-web-portal-v1."
  type        = string
  default     = ""
}

variable "portal_v3_image" {
  description = "Optional override container image URI for Tier 1 <resource_prefix>-web-portal-v3."
  type        = string
  default     = ""
}

variable "agent_image" {
  description = "Optional override container image URI for Tier 2 <resource_prefix>-clinical-agent-v3."
  type        = string
  default     = ""
}

variable "mcp_image" {
  description = "Optional override container image URI for optional Tier 2 <resource_prefix>-backlog-mcp."
  type        = string
  default     = ""
}

variable "portal_max_instances" {
  description = "Maximum Cloud Run instance cap for Tier 1 web portal services."
  type        = number
  default     = 5

  validation {
    condition     = var.portal_max_instances >= 1 && var.portal_max_instances <= 50
    error_message = "portal_max_instances must be between 1 and 50."
  }
}

variable "agent_max_instances" {
  description = "Maximum Cloud Run instance cap for Tier 2 clinical agent service."
  type        = number
  default     = 5

  validation {
    condition     = var.agent_max_instances >= 1 && var.agent_max_instances <= 50
    error_message = "agent_max_instances must be between 1 and 50."
  }
}

variable "mcp_max_instances" {
  description = "Maximum Cloud Run instance cap for optional Backlog MCP service."
  type        = number
  default     = 3

  validation {
    condition     = var.mcp_max_instances >= 1 && var.mcp_max_instances <= 20
    error_message = "mcp_max_instances must be between 1 and 20."
  }
}

variable "vpc_subnet_name" {
  description = "Optional explicit primary VPC subnet name. Defaults to <resource_prefix>-subnet-<region>."
  type        = string
  default     = ""
}

variable "vpc_subnet_cidr" {
  description = "Primary IPv4 CIDR block for Cloud Run Direct VPC Egress subnet."
  type        = string
  default     = "10.28.0.0/24"
}

variable "proxy_subnet_cidr" {
  description = "Regional /23 CIDR block for REGIONAL_MANAGED_PROXY subnet when exposure_mode = internal_alb."
  type        = string
  default     = "10.28.2.0/23"
}

variable "psa_range_address" {
  description = "Base internal IPv4 address reserved for Private Service Access peering to Cloud SQL."
  type        = string
  default     = "10.28.16.0"
}

variable "psa_range_prefix_length" {
  description = "Prefix length for Private Service Access peering range (/20 = 4096 private IPs)."
  type        = number
  default     = 20
}

variable "enable_vpc_firewall_logging" {
  description = "Enable Cloud Logging metadata capture on VPC firewall rules."
  type        = bool
  default     = true
}

variable "sql_tier" {
  description = "Machine tier for Cloud SQL PostgreSQL 15 instance."
  type        = string
  default     = "db-custom-1-3840"
}

variable "sql_availability_type" {
  description = "Availability configuration for Cloud SQL (ZONAL for cost-optimized demo or REGIONAL for HA)."
  type        = string
  default     = "ZONAL"

  validation {
    condition     = contains(["ZONAL", "REGIONAL"], var.sql_availability_type)
    error_message = "sql_availability_type must be ZONAL or REGIONAL."
  }
}

variable "sql_deletion_protection" {
  description = "Prevents accidental Cloud SQL instance deletion until explicitly disabled."
  type        = bool
  default     = true
}

variable "allow_demo_destroy" {
  description = "Controls force_destroy on soportes and protocols Cloud Storage buckets for clean demo teardown."
  type        = bool
  default     = false
}

variable "mcp_authorized_invokers" {
  description = "Explicit IAM members granted roles/run.invoker on <resource_prefix>-backlog-mcp when enabled."
  type        = list(string)
  default     = []
}

variable "github_repo_slug" {
  description = "GitHub owner/repository slug passed to the optional Backlog MCP service."
  type        = string
  default     = "cymbal-health/cymbal-health-gcp-demo"
}

variable "enable_codemender_tools_repo" {
  description = "Create an optional private GENERIC Artifact Registry repository (<resource_prefix>-tools) for CI/CD security tooling."
  type        = bool
  default     = false
}

variable "enable_github_triggers" {
  description = "Enable 2nd Gen Cloud Build GitHub triggers once OAuth host connection is linked."
  type        = bool
  default     = false
}

variable "github_repo_uri" {
  description = "2nd Gen Cloud Build repository resource ID (projects/.../locations/.../connections/.../repositories/...)."
  type        = string
  default     = ""
}

variable "github_trigger_branch_regex" {
  description = "Branch regular expression matched by Cloud Build 2nd Gen pull-request and push triggers."
  type        = string
  default     = "^(v1|v3)$"
}

variable "manage_project_audit_configs" {
  description = "Manage authoritative project-wide Data Access audit configs (enable only on dedicated greenfield projects)."
  type        = bool
  default     = false
}

variable "common_labels" {
  description = "Standard governance labels applied to all Cymbal Health resources."
  type        = map(string)
  default = {
    system           = "cymbal-health"
    managed_by       = "terraform"
    security_posture = "least-privilege"
    release_track    = "v3-clinical-agent"
  }
}
