# Well-Architected Serverless Runtime & Perimeter Edge Defense (v3 + IAP + Multi-Exposure)
# - Artifact Registry with Automated CVE Vulnerability Scanning
# - Cloud Run v2 Services (ALL enforced on INGRESS_TRAFFIC_INTERNAL_LOAD_BALANCER,
#   explicit min=0 / max instance caps, 60s timeout, and exact per-service Direct VPC Egress)
# - Exposure Modes:
#   1. external_alb_iap (default): Global External Managed ALB + Backend-Service IAP +
#      MODERN TLS 1.2+ SSL Policy + HTTP->HTTPS 301 + Cloud Armor WAF + optional Cloud DNS
#   2. internal_alb: Zero-external-IP Regional Internal Managed ALB + /23 proxy subnet +
#      IAP TCP Destination Group (35.235.240.0/20)
#   3. proxy_only: Zero Load Balancer; direct IAM-authenticated VPC-tunneled proxy
#   4. external_alb_public_demo: Opt-in unauthenticated external demo LB (requires IP allowlist
#      or explicit allow_world_open_demo = true precondition)

locals {
  portal_v1_service_name = "${var.resource_prefix}-web-portal-v1"
  portal_v3_service_name = "${var.resource_prefix}-web-portal-v3"
  agent_v3_service_name  = "${var.resource_prefix}-clinical-agent-v3"
  mcp_service_name       = "${var.resource_prefix}-backlog-mcp"

  ar_base_path = "${var.region}-docker.pkg.dev/${var.project_id}/${google_artifact_registry_repository.repo.repository_id}"

  resolved_portal_v1_image = (
    var.portal_v1_image != ""
    ? var.portal_v1_image
    : (var.portal_image != "" && var.deploy_mode == "v1" ? var.portal_image : "${local.ar_base_path}/${local.portal_v1_service_name}:v1")
  )

  resolved_portal_v3_image = (
    var.portal_v3_image != ""
    ? var.portal_v3_image
    : (var.portal_image != "" && var.deploy_mode == "v3" ? var.portal_image : "${local.ar_base_path}/${local.portal_v3_service_name}:v3")
  )

  resolved_agent_image = (
    var.agent_image != ""
    ? var.agent_image
    : "${local.ar_base_path}/${local.agent_v3_service_name}:v3"
  )

  resolved_mcp_image = (
    var.mcp_image != ""
    ? var.mcp_image
    : "${local.ar_base_path}/${local.mcp_service_name}:v1.0"
  )

  trimmed_custom_domain = trimsuffix(trimspace(var.custom_domain), ".")

  external_base_domain = (
    !local.is_external_alb
    ? ""
    : (
      local.trimmed_custom_domain != ""
      ? local.trimmed_custom_domain
      : "${var.resource_prefix}.${google_compute_global_address.lb_ip[0].address}.nip.io"
    )
  )

  external_v1_domain = (
    !local.is_external_alb
    ? ""
    : (
      var.deploy_mode == "side_by_side"
      ? (
        local.trimmed_custom_domain != ""
        ? "v1.${local.trimmed_custom_domain}"
        : "${var.resource_prefix}-v1.${google_compute_global_address.lb_ip[0].address}.nip.io"
      )
      : local.external_base_domain
    )
  )

  external_v3_domain = (
    !local.is_external_alb
    ? ""
    : (
      var.deploy_mode == "side_by_side"
      ? (
        local.trimmed_custom_domain != ""
        ? "v3.${local.trimmed_custom_domain}"
        : "${var.resource_prefix}-v3.${google_compute_global_address.lb_ip[0].address}.nip.io"
      )
      : local.external_base_domain
    )
  )

  external_cert_domains = (
    !local.is_external_alb
    ? []
    : (
      var.deploy_mode == "side_by_side"
      ? [local.external_base_domain, local.external_v1_domain, local.external_v3_domain]
      : [local.external_base_domain]
    )
  )

  # Known-at-plan-time domain set for optional Cloud DNS A records
  dns_record_domains = (
    local.is_external_alb && var.cloud_dns_managed_zone != "" && local.trimmed_custom_domain != ""
    ? (
      var.deploy_mode == "side_by_side"
      ? toset([local.trimmed_custom_domain, "v1.${local.trimmed_custom_domain}", "v3.${local.trimmed_custom_domain}"])
      : toset([local.trimmed_custom_domain])
    )
    : toset([])
  )

  internal_base_domain = (
    local.trimmed_custom_domain != ""
    ? local.trimmed_custom_domain
    : "${var.resource_prefix}.internal"
  )

  portal_v1_iap_audience = (
    local.use_external_iap && local.deploy_v1
    ? "/projects/${local.project_number}/global/backendServices/${google_compute_backend_service.portal_v1_backend[0].generated_id}"
    : ""
  )

  portal_v3_iap_audience = (
    local.use_external_iap && local.deploy_v3
    ? "/projects/${local.project_number}/global/backendServices/${google_compute_backend_service.portal_v3_backend[0].generated_id}"
    : ""
  )

  portal_invoker_iam_disabled = var.exposure_mode == "external_alb_public_demo"
}

resource "google_artifact_registry_repository" "repo" {
  repository_id = "${var.resource_prefix}-repo"
  project       = var.project_id
  location      = var.region
  format        = "DOCKER"
  mode          = "STANDARD_REPOSITORY"
  description   = "Cymbal Health container repository with automated CVE vulnerability scanning"
  labels        = var.common_labels

  vulnerability_scanning_config {
    enablement_config = "INHERITED"
  }

  depends_on = [google_project_service.apis]
}

# ==============================================================================
# Serverless NEGs (decoupled via deterministic service name strings so global
# backend_service.generated_id is available for Cloud Run IAP_EXPECTED_AUDIENCE
# in a single apply with zero cyclic dependency)
# ==============================================================================

resource "google_compute_region_network_endpoint_group" "portal_v1_neg" {
  count = local.needs_lb && local.deploy_v1 ? 1 : 0

  name                  = "${var.resource_prefix}-portal-v1-neg"
  project               = var.project_id
  region                = var.region
  network_endpoint_type = "SERVERLESS"

  cloud_run {
    service = local.portal_v1_service_name
  }

  depends_on = [google_project_service.apis]
}

resource "google_compute_region_network_endpoint_group" "portal_v3_neg" {
  count = local.needs_lb && local.deploy_v3 ? 1 : 0

  name                  = "${var.resource_prefix}-portal-v3-neg"
  project               = var.project_id
  region                = var.region
  network_endpoint_type = "SERVERLESS"

  cloud_run {
    service = local.portal_v3_service_name
  }

  depends_on = [google_project_service.apis]
}

# ==============================================================================
# Cloud Armor Edge WAF Policy (External ALB modes)
# ==============================================================================

resource "google_compute_security_policy" "waf_policy" {
  count = local.is_external_alb ? 1 : 0

  name        = "${var.resource_prefix}-waf-policy"
  project     = var.project_id
  description = "Cloud Armor edge WAF enforcing OWASP CRS v33 rules, rate limiting, Adaptive Protection, and optional IP allowlisting"

  adaptive_protection_config {
    layer_7_ddos_defense_config {
      enable = true
    }
  }

  rule {
    action      = "deny(403)"
    priority    = 1000
    description = local.deploy_v3 ? "Block OWASP SQL Injection at edge (CRS sqli-v33-stable sens 1; excludes /api/agent/ for Model Armor inspection)" : "Block OWASP SQL Injection at edge (CRS sqli-v33-stable sens 1)"
    match {
      expr {
        expression = local.deploy_v3 ? "!request.path.startsWith('/api/agent/') && evaluatePreconfiguredWaf('sqli-v33-stable', {'sensitivity': 1})" : "evaluatePreconfiguredWaf('sqli-v33-stable', {'sensitivity': 1})"
      }
    }
  }

  rule {
    action      = "deny(403)"
    priority    = 1010
    description = "Block OWASP Cross-Site Scripting at edge (CRS xss-v33-stable sens 1)"
    match {
      expr {
        expression = "evaluatePreconfiguredWaf('xss-v33-stable', {'sensitivity': 1})"
      }
    }
  }

  rule {
    action      = "deny(403)"
    priority    = 1020
    description = local.deploy_v3 ? "Block OWASP RCE payloads at edge (CRS rce-v33-stable sens 1; excludes /api/agent/ natural language)" : "Block OWASP RCE payloads at edge (CRS rce-v33-stable sens 1)"
    match {
      expr {
        expression = local.deploy_v3 ? "!request.path.startsWith('/api/agent/') && evaluatePreconfiguredWaf('rce-v33-stable', {'sensitivity': 1})" : "evaluatePreconfiguredWaf('rce-v33-stable', {'sensitivity': 1})"
      }
    }
  }

  rule {
    action      = "deny(403)"
    priority    = 1030
    description = "Block OWASP Local File Inclusion traversal at edge (CRS lfi-v33-stable sens 1)"
    match {
      expr {
        expression = "evaluatePreconfiguredWaf('lfi-v33-stable', {'sensitivity': 1})"
      }
    }
  }

  rule {
    action      = "throttle"
    priority    = 2000
    description = local.waf_default_deny ? "Allow and rate-limit allowlisted client IPs (120 requests per 60s)" : "Per-client IP rate limit (120 requests per 60s)"
    match {
      versioned_expr = "SRC_IPS_V1"
      config {
        src_ip_ranges = local.waf_default_deny ? var.waf_allowed_ip_ranges : ["*"]
      }
    }
    rate_limit_options {
      conform_action = "allow"
      exceed_action  = "deny(429)"
      enforce_on_key = "IP"
      rate_limit_threshold {
        count        = 120
        interval_sec = 60
      }
    }
  }

  rule {
    action      = local.waf_default_deny ? "deny(403)" : "allow"
    priority    = 2147483647
    description = local.waf_default_deny ? "Default deny unmatched client IPs (IP allowlist enforced)" : "Default allow traffic passing OWASP WAF and rate-limit checks"
    match {
      versioned_expr = "SRC_IPS_V1"
      config {
        src_ip_ranges = ["*"]
      }
    }
  }

  lifecycle {
    precondition {
      condition     = var.exposure_mode != "external_alb_public_demo" || length(var.waf_allowed_ip_ranges) > 0 || var.allow_world_open_demo
      error_message = "exposure_mode = 'external_alb_public_demo' requires non-empty waf_allowed_ip_ranges or explicit allow_world_open_demo = true."
    }

    precondition {
      condition     = !local.waf_default_deny || length(var.waf_allowed_ip_ranges) > 0
      error_message = "waf_default_deny_with_ip_allowlist = true requires at least one CIDR in waf_allowed_ip_ranges."
    }

    precondition {
      condition     = length(var.waf_allowed_ip_ranges) <= 10
      error_message = "Cloud Armor SRC_IPS_V1 rules support at most 10 CIDR ranges per rule; consolidate waf_allowed_ip_ranges to <= 10 entries."
    }
  }

  depends_on = [google_project_service.apis]
}

# ==============================================================================
# Global External Managed Application Load Balancer + Backend-Service IAP + TLS 1.2+
# ==============================================================================

resource "google_compute_global_address" "lb_ip" {
  count = local.is_external_alb ? 1 : 0

  name         = "${var.resource_prefix}-lb-ip"
  project      = var.project_id
  address_type = "EXTERNAL"
  ip_version   = "IPV4"
  description  = "Dedicated global anycast IPv4 for Cymbal Health External Application Load Balancer"

  lifecycle {
    precondition {
      condition     = var.cloud_dns_managed_zone == "" || local.trimmed_custom_domain != ""
      error_message = "cloud_dns_managed_zone requires custom_domain to be set."
    }
  }

  depends_on = [google_project_service.apis]
}

resource "google_compute_ssl_policy" "modern_tls" {
  count = local.is_external_alb ? 1 : 0

  name            = "${var.resource_prefix}-ssl-policy"
  project         = var.project_id
  profile         = "MODERN"
  min_tls_version = "TLS_1_2"
  description     = "Enforces MODERN TLS 1.2+ cipher suites on the Global External Application Load Balancer"

  depends_on = [google_project_service.apis]
}

resource "google_compute_managed_ssl_certificate" "lb_cert" {
  count = local.is_external_alb ? 1 : 0

  name        = "${var.resource_prefix}-ssl-cert"
  project     = var.project_id
  description = "Google-managed TLS certificate for Cymbal Health External Application Load Balancer"

  managed {
    domains = local.external_cert_domains
  }

  lifecycle {
    create_before_destroy = true
  }
}

resource "google_compute_backend_service" "portal_v1_backend" {
  count = local.is_external_alb && local.deploy_v1 ? 1 : 0

  name                  = "${var.resource_prefix}-portal-v1-backend"
  project               = var.project_id
  protocol              = "HTTPS"
  load_balancing_scheme = "EXTERNAL_MANAGED"
  security_policy       = google_compute_security_policy.waf_policy[0].id
  enable_cdn            = false

  backend {
    group = google_compute_region_network_endpoint_group.portal_v1_neg[0].id
  }

  iap {
    enabled              = local.use_external_iap
    oauth2_client_id     = local.use_external_iap && var.iap_oauth2_client_id != "" ? var.iap_oauth2_client_id : null
    oauth2_client_secret = local.use_external_iap && var.iap_oauth2_client_secret != "" ? var.iap_oauth2_client_secret : null
  }

  log_config {
    enable      = true
    sample_rate = 1.0
  }

  lifecycle {
    precondition {
      condition     = (var.iap_oauth2_client_id == "") == (var.iap_oauth2_client_secret == "")
      error_message = "iap_oauth2_client_id and iap_oauth2_client_secret must both be set for custom OAuth, or both left empty for Google-managed OAuth."
    }
  }

  depends_on = [google_project_service_identity.iap_sa]
}

resource "google_compute_backend_service" "portal_v3_backend" {
  count = local.is_external_alb && local.deploy_v3 ? 1 : 0

  name                  = "${var.resource_prefix}-portal-v3-backend"
  project               = var.project_id
  protocol              = "HTTPS"
  load_balancing_scheme = "EXTERNAL_MANAGED"
  security_policy       = google_compute_security_policy.waf_policy[0].id
  enable_cdn            = false

  backend {
    group = google_compute_region_network_endpoint_group.portal_v3_neg[0].id
  }

  iap {
    enabled              = local.use_external_iap
    oauth2_client_id     = local.use_external_iap && var.iap_oauth2_client_id != "" ? var.iap_oauth2_client_id : null
    oauth2_client_secret = local.use_external_iap && var.iap_oauth2_client_secret != "" ? var.iap_oauth2_client_secret : null
  }

  log_config {
    enable      = true
    sample_rate = 1.0
  }

  lifecycle {
    precondition {
      condition     = (var.iap_oauth2_client_id == "") == (var.iap_oauth2_client_secret == "")
      error_message = "iap_oauth2_client_id and iap_oauth2_client_secret must both be set for custom OAuth, or both left empty for Google-managed OAuth."
    }
  }

  depends_on = [google_project_service_identity.iap_sa]
}

resource "google_compute_url_map" "https_url_map" {
  count = local.is_external_alb ? 1 : 0

  name            = "${var.resource_prefix}-https-urlmap"
  project         = var.project_id
  default_service = local.deploy_v1 ? google_compute_backend_service.portal_v1_backend[0].id : google_compute_backend_service.portal_v3_backend[0].id

  dynamic "host_rule" {
    for_each = var.deploy_mode == "side_by_side" ? [1] : []
    content {
      hosts        = [local.external_base_domain, local.external_v1_domain]
      path_matcher = "pm-v1"
    }
  }

  dynamic "host_rule" {
    for_each = var.deploy_mode == "side_by_side" ? [1] : []
    content {
      hosts        = [local.external_v3_domain]
      path_matcher = "pm-v3"
    }
  }

  dynamic "path_matcher" {
    for_each = var.deploy_mode == "side_by_side" ? [1] : []
    content {
      name            = "pm-v1"
      default_service = one(google_compute_backend_service.portal_v1_backend[*].id)
    }
  }

  dynamic "path_matcher" {
    for_each = var.deploy_mode == "side_by_side" ? [1] : []
    content {
      name            = "pm-v3"
      default_service = one(google_compute_backend_service.portal_v3_backend[*].id)
    }
  }
}

resource "google_compute_url_map" "http_redirect_url_map" {
  count = local.is_external_alb ? 1 : 0

  name    = "${var.resource_prefix}-http-redirect-urlmap"
  project = var.project_id

  default_url_redirect {
    https_redirect         = true
    redirect_response_code = "MOVED_PERMANENTLY_DEFAULT"
    strip_query            = false
  }
}

resource "google_compute_target_https_proxy" "https_proxy" {
  count = local.is_external_alb ? 1 : 0

  name             = "${var.resource_prefix}-https-proxy"
  project          = var.project_id
  url_map          = google_compute_url_map.https_url_map[0].id
  ssl_policy       = google_compute_ssl_policy.modern_tls[0].id
  ssl_certificates = [google_compute_managed_ssl_certificate.lb_cert[0].id]
}

resource "google_compute_target_http_proxy" "http_proxy" {
  count = local.is_external_alb ? 1 : 0

  name    = "${var.resource_prefix}-http-proxy"
  project = var.project_id
  url_map = google_compute_url_map.http_redirect_url_map[0].id
}

resource "google_compute_global_forwarding_rule" "https_fwd" {
  count = local.is_external_alb ? 1 : 0

  name                  = "${var.resource_prefix}-https-fwd-rule"
  project               = var.project_id
  load_balancing_scheme = "EXTERNAL_MANAGED"
  ip_protocol           = "TCP"
  port_range            = "443"
  ip_address            = google_compute_global_address.lb_ip[0].id
  target                = google_compute_target_https_proxy.https_proxy[0].id
}

resource "google_compute_global_forwarding_rule" "http_fwd" {
  count = local.is_external_alb ? 1 : 0

  name                  = "${var.resource_prefix}-http-fwd-rule"
  project               = var.project_id
  load_balancing_scheme = "EXTERNAL_MANAGED"
  ip_protocol           = "TCP"
  port_range            = "80"
  ip_address            = google_compute_global_address.lb_ip[0].id
  target                = google_compute_target_http_proxy.http_proxy[0].id
}

resource "google_dns_record_set" "portal_a_records" {
  for_each = local.dns_record_domains

  name         = "${each.value}."
  managed_zone = var.cloud_dns_managed_zone
  project      = var.project_id
  type         = "A"
  ttl          = 300
  rrdatas      = [google_compute_global_address.lb_ip[0].address]

  depends_on = [google_project_service.apis]
}

# ==============================================================================
# Regional Internal Managed Application Load Balancer (exposure_mode = internal_alb)
# Zero external IP / zero external forwarding rules; compliant with strict
# internal-only Load Balancer Organization Policies.
# ==============================================================================

resource "google_compute_address" "internal_lb_ip" {
  count = local.is_internal_alb ? 1 : 0

  name         = "${var.resource_prefix}-internal-lb-ip"
  project      = var.project_id
  region       = var.region
  address_type = "INTERNAL"
  purpose      = "GCE_ENDPOINT"
  subnetwork   = google_compute_subnetwork.subnet.id
  description  = "Static internal IPv4 VIP for Regional Internal Managed Application Load Balancer"
}

resource "google_compute_region_backend_service" "internal_portal_v1_backend" {
  count = local.is_internal_alb && local.deploy_v1 ? 1 : 0

  name                  = "${var.resource_prefix}-internal-portal-v1-backend"
  project               = var.project_id
  region                = var.region
  protocol              = "HTTP"
  load_balancing_scheme = "INTERNAL_MANAGED"

  backend {
    group = google_compute_region_network_endpoint_group.portal_v1_neg[0].id
  }

  log_config {
    enable      = true
    sample_rate = 1.0
  }
}

resource "google_compute_region_backend_service" "internal_portal_v3_backend" {
  count = local.is_internal_alb && local.deploy_v3 ? 1 : 0

  name                  = "${var.resource_prefix}-internal-portal-v3-backend"
  project               = var.project_id
  region                = var.region
  protocol              = "HTTP"
  load_balancing_scheme = "INTERNAL_MANAGED"

  backend {
    group = google_compute_region_network_endpoint_group.portal_v3_neg[0].id
  }

  log_config {
    enable      = true
    sample_rate = 1.0
  }
}

resource "google_compute_region_url_map" "internal_url_map" {
  count = local.is_internal_alb ? 1 : 0

  name            = "${var.resource_prefix}-internal-urlmap"
  project         = var.project_id
  region          = var.region
  default_service = local.deploy_v1 ? google_compute_region_backend_service.internal_portal_v1_backend[0].id : google_compute_region_backend_service.internal_portal_v3_backend[0].id

  dynamic "host_rule" {
    for_each = var.deploy_mode == "side_by_side" ? [1] : []
    content {
      hosts        = [local.internal_base_domain, "v1.${local.internal_base_domain}"]
      path_matcher = "pm-v1"
    }
  }

  dynamic "host_rule" {
    for_each = var.deploy_mode == "side_by_side" ? [1] : []
    content {
      hosts        = ["v3.${local.internal_base_domain}"]
      path_matcher = "pm-v3"
    }
  }

  dynamic "path_matcher" {
    for_each = var.deploy_mode == "side_by_side" ? [1] : []
    content {
      name            = "pm-v1"
      default_service = one(google_compute_region_backend_service.internal_portal_v1_backend[*].id)
    }
  }

  dynamic "path_matcher" {
    for_each = var.deploy_mode == "side_by_side" ? [1] : []
    content {
      name            = "pm-v3"
      default_service = one(google_compute_region_backend_service.internal_portal_v3_backend[*].id)
    }
  }
}

resource "google_compute_region_target_http_proxy" "internal_http_proxy" {
  count = local.is_internal_alb ? 1 : 0

  name    = "${var.resource_prefix}-internal-http-proxy"
  project = var.project_id
  region  = var.region
  url_map = google_compute_region_url_map.internal_url_map[0].id
}

resource "google_compute_forwarding_rule" "internal_http_fwd" {
  count = local.is_internal_alb ? 1 : 0

  name                  = "${var.resource_prefix}-internal-http-fwd-rule"
  project               = var.project_id
  region                = var.region
  load_balancing_scheme = "INTERNAL_MANAGED"
  ip_protocol           = "TCP"
  port_range            = "80"
  network               = google_compute_network.vpc.id
  subnetwork            = google_compute_subnetwork.subnet.id
  ip_address            = google_compute_address.internal_lb_ip[0].address
  target                = google_compute_region_target_http_proxy.internal_http_proxy[0].id

  depends_on = [google_compute_subnetwork.proxy_only_subnet]
}

resource "google_iap_tunnel_dest_group" "internal_alb_dest_group" {
  count = local.is_internal_alb && var.enable_iap_tcp_dest_group ? 1 : 0

  project    = var.project_id
  region     = var.region
  group_name = "${var.resource_prefix}-internal-alb"
  cidrs      = ["${google_compute_address.internal_lb_ip[0].address}/32"]

  depends_on = [google_project_service.apis]
}

# ==============================================================================
# Cloud Run v2 Tier 2 Services
# All services use INGRESS_TRAFFIC_INTERNAL_LOAD_BALANCER to satisfy strict
# run.allowedIngress Org Policies while remaining 100% private (no external NEG).
# ==============================================================================

resource "google_cloud_run_v2_service" "clinical_agent_v3" {
  count = local.deploy_v3 ? 1 : 0

  name                 = local.agent_v3_service_name
  project              = var.project_id
  location             = var.region
  ingress              = "INGRESS_TRAFFIC_INTERNAL_LOAD_BALANCER"
  invoker_iam_disabled = false
  deletion_protection  = false
  labels               = var.common_labels

  template {
    service_account = google_service_account.agent_sa[0].email
    timeout         = "60s"

    scaling {
      min_instance_count = 0
      max_instance_count = var.agent_max_instances
    }

    # PRIVATE_RANGES_ONLY keeps Cloud SQL over PSA while allowing direct calls
    # to Regional Endpoints (e.g. modelarmor.<region>.rep.googleapis.com) without Cloud NAT.
    vpc_access {
      egress = "PRIVATE_RANGES_ONLY"
      network_interfaces {
        network    = google_compute_network.vpc.name
        subnetwork = google_compute_subnetwork.subnet.name
      }
    }

    containers {
      name  = "clinical-agent"
      image = local.resolved_agent_image

      ports {
        container_port = 8080
      }

      resources {
        limits = {
          cpu    = "1"
          memory = "1Gi"
        }
        cpu_idle = true
      }

      env {
        name  = "GCP_PROJECT_ID"
        value = var.project_id
      }
      env {
        name  = "GCP_PROJECT_NUMBER"
        value = local.project_number
      }
      env {
        name  = "GCP_REGION"
        value = var.region
      }
      env {
        name  = "ENABLE_LIVE_VERTEX_AI"
        value = "true"
      }
      env {
        name  = "ENABLE_LIVE_MODEL_ARMOR"
        value = "true"
      }
      env {
        name  = "MODEL_ARMOR_FAIL_CLOSED"
        value = "true"
      }
      env {
        name  = "ENABLE_LIVE_VERTEX_SEARCH"
        value = "true"
      }
      env {
        name  = "ENABLE_LIVE_DISCOVERY_ENGINE"
        value = "true"
      }
      env {
        name  = "VERTEX_SEARCH_LOCATION"
        value = google_discovery_engine_data_store.clinical_protocols[0].location
      }
      env {
        name  = "VERTEX_SEARCH_DATASTORE_ID"
        value = google_discovery_engine_data_store.clinical_protocols[0].data_store_id
      }
      env {
        name  = "DISCOVERY_ENGINE_LOCATION"
        value = google_discovery_engine_data_store.clinical_protocols[0].location
      }
      env {
        name  = "DISCOVERY_ENGINE_DATA_STORE_ID"
        value = google_discovery_engine_data_store.clinical_protocols[0].data_store_id
      }
      env {
        name  = "DISCOVERY_ENGINE_ENGINE_ID"
        value = google_discovery_engine_search_engine.clinical_protocols_engine[0].engine_id
      }
      env {
        name  = "PROTOCOLS_BUCKET"
        value = google_storage_bucket.protocols[0].name
      }
      env {
        name  = "DB_INSTANCE_CONNECTION_NAME"
        value = google_sql_database_instance.pg_main.connection_name
      }
      env {
        name  = "DB_PRIVATE_IP"
        value = google_sql_database_instance.pg_main.private_ip_address
      }
      env {
        name  = "DB_NAME"
        value = google_sql_database.cymbal_db.name
      }
      env {
        name  = "DB_IAM_USER"
        value = google_sql_user.agent_iam_user[0].name
      }
      env {
        name  = "DB_READONLY_VIEW"
        value = "clinical_orders_public_v"
      }
      env {
        name  = "SOPORTES_BUCKET"
        value = google_storage_bucket.soportes.name
      }
      env {
        name  = "ENABLE_LIVE_GCP_STORAGE"
        value = "true"
      }
      env {
        name  = "MODEL_ARMOR_TEMPLATE_ID"
        value = google_model_armor_template.clinical_guardrail[0].id
      }
      env {
        name  = "DLP_INSPECT_TEMPLATE_ID"
        value = google_data_loss_prevention_inspect_template.colombia_pii_inspect[0].id
      }
      env {
        name  = "DLP_DEIDENTIFY_TEMPLATE_ID"
        value = google_data_loss_prevention_deidentify_template.colombia_pii_mask[0].id
      }
    }
  }

  depends_on = [
    google_project_service.apis,
    google_service_account_iam_member.cicd_act_as_runtime_sas,
  ]
}

resource "google_cloud_run_v2_service" "backlog_mcp" {
  count = local.deploy_mcp ? 1 : 0

  name                 = local.mcp_service_name
  project              = var.project_id
  location             = var.region
  ingress              = "INGRESS_TRAFFIC_INTERNAL_LOAD_BALANCER"
  invoker_iam_disabled = false
  deletion_protection  = false
  labels               = var.common_labels

  template {
    service_account = google_service_account.mcp_sa[0].email
    timeout         = "60s"

    scaling {
      min_instance_count = 0
      max_instance_count = var.mcp_max_instances
    }

    vpc_access {
      egress = "PRIVATE_RANGES_ONLY"
      network_interfaces {
        network    = google_compute_network.vpc.name
        subnetwork = google_compute_subnetwork.subnet.name
      }
    }

    containers {
      name  = "backlog-mcp"
      image = local.resolved_mcp_image

      ports {
        container_port = 8080
      }

      resources {
        limits = {
          cpu    = "1"
          memory = "512Mi"
        }
        cpu_idle = true
      }

      env {
        name  = "GCP_PROJECT_ID"
        value = var.project_id
      }
      env {
        name  = "GCP_REGION"
        value = var.region
      }
      env {
        name  = "GITHUB_PAT_SECRET_ID"
        value = google_secret_manager_secret.github_pat[0].secret_id
      }
      env {
        name  = "GITHUB_REPO"
        value = var.github_repo_slug
      }
    }
  }

  depends_on = [
    google_project_service.apis,
    google_secret_manager_secret_iam_member.mcp_github_pat_accessor,
    google_service_account_iam_member.cicd_act_as_runtime_sas,
  ]
}

# ==============================================================================
# Cloud Run v2 Tier 1 Web Portal Services (v1 and/or v3)
# ==============================================================================

resource "google_cloud_run_v2_service" "web_portal_v1" {
  count = local.deploy_v1 ? 1 : 0

  name                 = local.portal_v1_service_name
  project              = var.project_id
  location             = var.region
  ingress              = "INGRESS_TRAFFIC_INTERNAL_LOAD_BALANCER"
  invoker_iam_disabled = local.portal_invoker_iam_disabled
  deletion_protection  = false
  labels               = var.common_labels

  template {
    service_account = google_service_account.portal_sa.email
    timeout         = "60s"

    scaling {
      min_instance_count = 0
      max_instance_count = var.portal_max_instances
    }

    vpc_access {
      egress = "PRIVATE_RANGES_ONLY"
      network_interfaces {
        network    = google_compute_network.vpc.name
        subnetwork = google_compute_subnetwork.subnet.name
      }
    }

    containers {
      name  = "web-portal"
      image = local.resolved_portal_v1_image

      ports {
        container_port = 8080
      }

      resources {
        limits = {
          cpu    = "1"
          memory = "1Gi"
        }
        cpu_idle = true
      }

      env {
        name  = "GCP_PROJECT_ID"
        value = var.project_id
      }
      env {
        name  = "GCP_PROJECT_NUMBER"
        value = local.project_number
      }
      env {
        name  = "GCP_REGION"
        value = var.region
      }
      env {
        name  = "DB_INSTANCE_CONNECTION_NAME"
        value = google_sql_database_instance.pg_main.connection_name
      }
      env {
        name  = "DB_PRIVATE_IP"
        value = google_sql_database_instance.pg_main.private_ip_address
      }
      env {
        name  = "DB_NAME"
        value = google_sql_database.cymbal_db.name
      }
      env {
        name  = "DB_IAM_USER"
        value = google_sql_user.portal_iam_user.name
      }
      env {
        name  = "SOPORTES_BUCKET"
        value = google_storage_bucket.soportes.name
      }
      env {
        name  = "ENABLE_LIVE_GCP_STORAGE"
        value = "true"
      }
      env {
        name  = "REQUIRE_IAP_JWT"
        value = local.use_external_iap ? "true" : "false"
      }
      env {
        name  = "IAP_EXPECTED_AUDIENCE"
        value = local.portal_v1_iap_audience
      }
    }
  }

  depends_on = [
    google_project_service.apis,
    google_service_account_iam_member.cicd_act_as_runtime_sas,
  ]
}

resource "google_cloud_run_v2_service" "web_portal_v3" {
  count = local.deploy_v3 ? 1 : 0

  name                 = local.portal_v3_service_name
  project              = var.project_id
  location             = var.region
  ingress              = "INGRESS_TRAFFIC_INTERNAL_LOAD_BALANCER"
  invoker_iam_disabled = local.portal_invoker_iam_disabled
  deletion_protection  = false
  labels               = var.common_labels

  template {
    service_account = google_service_account.portal_sa.email
    timeout         = "60s"

    scaling {
      min_instance_count = 0
      max_instance_count = var.portal_max_instances
    }

    # ALL_TRAFFIC is used exclusively on web-portal-v3 so internal .run.app
    # OIDC calls to clinical-agent-v3 traverse the VPC subnet via Private Google Access.
    vpc_access {
      egress = "ALL_TRAFFIC"
      network_interfaces {
        network    = google_compute_network.vpc.name
        subnetwork = google_compute_subnetwork.subnet.name
      }
    }

    containers {
      name  = "web-portal"
      image = local.resolved_portal_v3_image

      ports {
        container_port = 8080
      }

      resources {
        limits = {
          cpu    = "1"
          memory = "1Gi"
        }
        cpu_idle = true
      }

      env {
        name  = "GCP_PROJECT_ID"
        value = var.project_id
      }
      env {
        name  = "GCP_PROJECT_NUMBER"
        value = local.project_number
      }
      env {
        name  = "GCP_REGION"
        value = var.region
      }
      env {
        name  = "DB_INSTANCE_CONNECTION_NAME"
        value = google_sql_database_instance.pg_main.connection_name
      }
      env {
        name  = "DB_PRIVATE_IP"
        value = google_sql_database_instance.pg_main.private_ip_address
      }
      env {
        name  = "DB_NAME"
        value = google_sql_database.cymbal_db.name
      }
      env {
        name  = "DB_IAM_USER"
        value = google_sql_user.portal_iam_user.name
      }
      env {
        name  = "SOPORTES_BUCKET"
        value = google_storage_bucket.soportes.name
      }
      env {
        name  = "ENABLE_LIVE_GCP_STORAGE"
        value = "true"
      }
      env {
        name  = "CLINICAL_AGENT_URL"
        value = google_cloud_run_v2_service.clinical_agent_v3[0].uri
      }
      env {
        name  = "ENABLE_LIVE_TIER2_OIDC"
        value = "true"
      }
      env {
        name  = "VERTEX_SEARCH_LOCATION"
        value = google_discovery_engine_data_store.clinical_protocols[0].location
      }
      env {
        name  = "VERTEX_SEARCH_DATASTORE_ID"
        value = google_discovery_engine_data_store.clinical_protocols[0].data_store_id
      }
      env {
        name  = "DISCOVERY_ENGINE_DATA_STORE_ID"
        value = google_discovery_engine_data_store.clinical_protocols[0].data_store_id
      }
      env {
        name  = "MODEL_ARMOR_TEMPLATE_ID"
        value = google_model_armor_template.clinical_guardrail[0].id
      }
      env {
        name  = "DLP_INSPECT_TEMPLATE_ID"
        value = google_data_loss_prevention_inspect_template.colombia_pii_inspect[0].id
      }
      env {
        name  = "DLP_DEIDENTIFY_TEMPLATE_ID"
        value = google_data_loss_prevention_deidentify_template.colombia_pii_mask[0].id
      }
      env {
        name  = "REQUIRE_IAP_JWT"
        value = local.use_external_iap ? "true" : "false"
      }
      env {
        name  = "IAP_EXPECTED_AUDIENCE"
        value = local.portal_v3_iap_audience
      }
    }
  }

  depends_on = [
    google_project_service.apis,
    google_service_account_iam_member.cicd_act_as_runtime_sas,
  ]
}
