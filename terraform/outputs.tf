output "project_id" {
  description = "Target GCP project ID."
  value       = var.project_id
}

output "project_number" {
  description = "Auto-derived GCP project number."
  value       = local.project_number
}

output "region" {
  description = "Primary GCP region."
  value       = var.region
}

output "resource_prefix" {
  description = "Resource naming prefix."
  value       = var.resource_prefix
}

output "exposure_mode" {
  description = "Active network exposure and authentication mode."
  value       = var.exposure_mode
}

output "deploy_mode" {
  description = "Active application deployment topology."
  value       = var.deploy_mode
}

output "vpc_name" {
  description = "Dedicated VPC network name."
  value       = google_compute_network.vpc.name
}

output "subnet_name_and_cidr" {
  description = "Primary regional subnet name and CIDR range."
  value       = "${google_compute_subnetwork.subnet.name} (${google_compute_subnetwork.subnet.ip_cidr_range})"
}

output "proxy_subnet_name_and_cidr" {
  description = "Regional Envoy proxy-only subnet name and CIDR (populated when exposure_mode = internal_alb)."
  value       = local.is_internal_alb ? "${google_compute_subnetwork.proxy_only_subnet[0].name} (${google_compute_subnetwork.proxy_only_subnet[0].ip_cidr_range})" : null
}

output "psa_sql_range" {
  description = "Private Service Access IPv4 range reserved for Cloud SQL."
  value       = "${google_compute_global_address.psa_range.address}/${google_compute_global_address.psa_range.prefix_length}"
}

output "global_load_balancer_ip" {
  description = "External Anycast IPv4 address of the Global External Application Load Balancer (null in internal_alb/proxy_only)."
  value       = local.is_external_alb ? google_compute_global_address.lb_ip[0].address : null
}

output "internal_load_balancer_ip" {
  description = "Static internal IPv4 VIP of the Regional Internal Application Load Balancer (populated when exposure_mode = internal_alb)."
  value       = local.is_internal_alb ? google_compute_address.internal_lb_ip[0].address : null
}

output "iap_tunnel_dest_group_name" {
  description = "IAP TCP Destination Group name for internal_alb tunneling (null unless exposure_mode = internal_alb and enable_iap_tcp_dest_group = true)."
  value       = local.is_internal_alb && var.enable_iap_tcp_dest_group ? google_iap_tunnel_dest_group.internal_alb_dest_group[0].group_name : null
}

output "portal_public_https_url" {
  description = "Primary External ALB HTTPS URL (null when exposure_mode is internal_alb or proxy_only)."
  value       = local.is_external_alb ? "https://${local.external_base_domain}" : null
}

output "portal_https_urls" {
  description = "Map of active External ALB HTTPS URLs by track (empty map when not using External ALB)."
  value = (
    !local.is_external_alb
    ? {}
    : merge(
      { primary = "https://${local.external_base_domain}" },
      local.deploy_v1 ? { v1 = "https://${local.external_v1_domain}" } : {},
      local.deploy_v3 ? { v3 = "https://${local.external_v3_domain}" } : {},
    )
  )
}

output "iap_expected_audiences" {
  description = "IAP JWT audience values passed to portal Cloud Run services when exposure_mode = external_alb_iap."
  value = (
    !local.use_external_iap
    ? {}
    : merge(
      local.deploy_v1 ? { v1 = local.portal_v1_iap_audience } : {},
      local.deploy_v3 ? { v3 = local.portal_v3_iap_audience } : {},
    )
  )
}

output "ssl_policy_name" {
  description = "Attached MODERN TLS 1.2+ SSL Policy name (External ALB modes)."
  value       = local.is_external_alb ? google_compute_ssl_policy.modern_tls[0].name : null
}

output "cloud_armor_policy_name" {
  description = "Attached Cloud Armor WAF security policy name (External ALB modes)."
  value       = local.is_external_alb ? google_compute_security_policy.waf_policy[0].name : null
}

output "cloud_dns_records" {
  description = "Cloud DNS A record FQDNs created when cloud_dns_managed_zone and custom_domain are set."
  value       = [for r in google_dns_record_set.portal_a_records : r.name]
}

output "web_portal_v1_internal_uri" {
  description = "Cloud Run Tier 1 web-portal-v1 service URI (null when deploy_mode = v3)."
  value       = local.deploy_v1 ? google_cloud_run_v2_service.web_portal_v1[0].uri : null
}

output "web_portal_v3_internal_uri" {
  description = "Cloud Run Tier 1 web-portal-v3 service URI (null when deploy_mode = v1)."
  value       = local.deploy_v3 ? google_cloud_run_v2_service.web_portal_v3[0].uri : null
}

output "clinical_agent_v3_internal_uri" {
  description = "Cloud Run Tier 2 ADK clinical-agent-v3 internal URI (null when deploy_mode = v1)."
  value       = local.deploy_v3 ? google_cloud_run_v2_service.clinical_agent_v3[0].uri : null
}

output "backlog_mcp_internal_uri" {
  description = "Cloud Run Tier 2 GitHub Backlog MCP internal URI (null when enable_backlog_mcp = false)."
  value       = local.deploy_mcp ? google_cloud_run_v2_service.backlog_mcp[0].uri : null
}

output "clinical_protocols_datastore_id" {
  description = "Vertex AI Search Data Store ID for clinical authorization protocols (null when deploy_mode = v1)."
  value       = local.deploy_v3 ? google_discovery_engine_data_store.clinical_protocols[0].data_store_id : null
}

output "clinical_protocols_engine_id" {
  description = "Vertex AI Search Engine ID for clinical authorization protocols (null when deploy_mode = v1)."
  value       = local.deploy_v3 ? google_discovery_engine_search_engine.clinical_protocols_engine[0].engine_id : null
}

output "protocols_bucket_name" {
  description = "Private Cloud Storage bucket hosting clinical authorization protocol documents (null when deploy_mode = v1)."
  value       = local.deploy_v3 ? google_storage_bucket.protocols[0].name : null
}

output "cloudsql_instance_connection_name" {
  description = "Cloud SQL PostgreSQL 15 connection name."
  value       = google_sql_database_instance.pg_main.connection_name
}

output "cloudsql_private_ip" {
  description = "Cloud SQL PostgreSQL 15 private VPC IP address."
  value       = google_sql_database_instance.pg_main.private_ip_address
}

output "soportes_bucket_name" {
  description = "Private Cloud Storage bucket for PDF clinical supports."
  value       = google_storage_bucket.soportes.name
}

output "cb_logs_bucket_name" {
  description = "Private Cloud Storage bucket for Cloud Build execution logs."
  value       = google_storage_bucket.cb_logs.name
}

output "artifact_registry_repo" {
  description = "Artifact Registry Docker repository path."
  value       = local.ar_base_path
}

output "codemender_tools_repo" {
  description = "Optional GENERIC Artifact Registry repository ID for CI/CD security tooling (null when disabled)."
  value       = var.enable_codemender_tools_repo ? google_artifact_registry_repository.codemender_tools[0].id : null
}

output "service_accounts" {
  description = "Dedicated least-privilege Service Accounts and managed GCP Service Identities."
  value = {
    portal                         = google_service_account.portal_sa.email
    agent                          = local.deploy_v3 ? google_service_account.agent_sa[0].email : null
    mcp                            = local.deploy_mcp ? google_service_account.mcp_sa[0].email : null
    cicd                           = google_service_account.cicd_sa.email
    iap_service_agent              = google_project_service_identity.iap_sa.email
    discovery_engine_service_agent = local.deploy_v3 ? google_project_service_identity.discovery_engine_sa[0].email : null
  }
}

output "model_armor_template_id" {
  description = "Model Armor template resource ID (null when deploy_mode = v1)."
  value       = local.deploy_v3 ? google_model_armor_template.clinical_guardrail[0].id : null
}

output "dlp_templates" {
  description = "Cloud DLP inspect and deidentify template IDs (null when deploy_mode = v1)."
  value = local.deploy_v3 ? {
    inspect    = google_data_loss_prevention_inspect_template.colombia_pii_inspect[0].id
    deidentify = google_data_loss_prevention_deidentify_template.colombia_pii_mask[0].id
  } : null
}

output "wiz_audit_pubsub_topic" {
  description = "Pub/Sub topic receiving real-time Cloud Audit Logs."
  value       = google_pubsub_topic.wiz_audit_topic.id
}
