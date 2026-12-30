# Core Networking, GCP API Enablement, IAP Service Identity, and VPC Firewalls
# Compliant with enterprise GCP Organization Policies:
# - Custom-mode VPC (no default auto-mode network)
# - Private Google Access enabled for Direct VPC Egress
# - Private Service Access (/20) for private-only Cloud SQL
# - Optional /23 REGIONAL_MANAGED_PROXY subnet + IAP TCP ingress firewall for internal_alb

locals {
  base_required_apis = toset([
    "artifactregistry.googleapis.com",
    "cloudbuild.googleapis.com",
    "cloudresourcemanager.googleapis.com",
    "cloudtrace.googleapis.com",
    "compute.googleapis.com",
    "containerscanning.googleapis.com",
    "iam.googleapis.com",
    "iap.googleapis.com",
    "logging.googleapis.com",
    "pubsub.googleapis.com",
    "run.googleapis.com",
    "secretmanager.googleapis.com",
    "servicenetworking.googleapis.com",
    "serviceusage.googleapis.com",
    "sqladmin.googleapis.com",
    "storage.googleapis.com",
  ])

  v3_required_apis = local.deploy_v3 ? toset([
    "aiplatform.googleapis.com",
    "discoveryengine.googleapis.com",
    "dlp.googleapis.com",
    "modelarmor.googleapis.com",
  ]) : toset([])

  dns_required_apis = (local.is_external_alb && var.cloud_dns_managed_zone != "") ? toset([
    "dns.googleapis.com",
  ]) : toset([])

  required_apis = setunion(local.base_required_apis, local.v3_required_apis, local.dns_required_apis)

  resolved_subnet_name = (
    var.vpc_subnet_name != ""
    ? var.vpc_subnet_name
    : "${var.resource_prefix}-subnet-${var.region}"
  )
}

resource "google_project_service" "apis" {
  for_each = local.required_apis

  project            = var.project_id
  service            = each.value
  disable_on_destroy = false
}

resource "google_project_service_identity" "iap_sa" {
  provider = google-beta
  project  = var.project_id
  service  = "iap.googleapis.com"

  depends_on = [google_project_service.apis]
}

resource "google_compute_network" "vpc" {
  name                            = "${var.resource_prefix}-vpc"
  project                         = var.project_id
  auto_create_subnetworks         = false
  routing_mode                    = "REGIONAL"
  delete_default_routes_on_create = false
  description                     = "Dedicated isolated VPC for Cymbal Health Direct VPC Egress and Cloud SQL Private IP"

  depends_on = [google_project_service.apis]
}

resource "google_compute_subnetwork" "subnet" {
  name                     = local.resolved_subnet_name
  project                  = var.project_id
  region                   = var.region
  network                  = google_compute_network.vpc.id
  ip_cidr_range            = var.vpc_subnet_cidr
  private_ip_google_access = true
  description              = "Primary regional subnet (${var.vpc_subnet_cidr}) for Cloud Run Direct VPC Egress"

  log_config {
    aggregation_interval = "INTERVAL_5_SEC"
    flow_sampling        = 0.5
    metadata             = "INCLUDE_ALL_METADATA"
  }
}

resource "google_compute_subnetwork" "proxy_only_subnet" {
  count = local.is_internal_alb ? 1 : 0

  name          = "${var.resource_prefix}-proxy-subnet-${var.region}"
  project       = var.project_id
  region        = var.region
  network       = google_compute_network.vpc.id
  ip_cidr_range = var.proxy_subnet_cidr
  purpose       = "REGIONAL_MANAGED_PROXY"
  role          = "ACTIVE"
  description   = "Regional Envoy proxy-only /23 subnet for Internal Managed Application Load Balancer"
}

resource "google_compute_global_address" "psa_range" {
  name          = "${var.resource_prefix}-psa-range"
  project       = var.project_id
  purpose       = "VPC_PEERING"
  address_type  = "INTERNAL"
  address       = var.psa_range_address
  prefix_length = var.psa_range_prefix_length
  network       = google_compute_network.vpc.id
  description   = "Reserved internal /${var.psa_range_prefix_length} range (${var.psa_range_address}/${var.psa_range_prefix_length}) for Cloud SQL Private Service Access"
}

resource "google_service_networking_connection" "private_vpc_connection" {
  network                 = google_compute_network.vpc.id
  service                 = "servicenetworking.googleapis.com"
  reserved_peering_ranges = [google_compute_global_address.psa_range.name]
  deletion_policy         = "ABANDON"

  depends_on = [google_project_service.apis]
}

resource "google_compute_firewall" "deny_all_ingress" {
  name          = "${var.resource_prefix}-fw-deny-all-ingress"
  project       = var.project_id
  network       = google_compute_network.vpc.name
  direction     = "INGRESS"
  priority      = 65534
  source_ranges = ["0.0.0.0/0"]
  description   = "Explicitly block unsolicited inbound VPC connections"

  deny {
    protocol = "all"
  }

  dynamic "log_config" {
    for_each = var.enable_vpc_firewall_logging ? [1] : []
    content {
      metadata = "INCLUDE_ALL_METADATA"
    }
  }
}

resource "google_compute_firewall" "allow_egress_to_sql_psa" {
  name               = "${var.resource_prefix}-fw-allow-sql-psa"
  project            = var.project_id
  network            = google_compute_network.vpc.name
  direction          = "EGRESS"
  priority           = 1000
  destination_ranges = ["${var.psa_range_address}/${var.psa_range_prefix_length}"]
  description        = "Allow Cloud Run Direct VPC Egress to reach Cloud SQL PostgreSQL over Private Service Access"

  allow {
    protocol = "tcp"
    ports    = ["5432", "3307"]
  }

  dynamic "log_config" {
    for_each = var.enable_vpc_firewall_logging ? [1] : []
    content {
      metadata = "INCLUDE_ALL_METADATA"
    }
  }
}

resource "google_compute_firewall" "allow_iap_tcp_ingress" {
  count = local.is_internal_alb ? 1 : 0

  name          = "${var.resource_prefix}-fw-allow-iap-tcp-ingress"
  project       = var.project_id
  network       = google_compute_network.vpc.name
  direction     = "INGRESS"
  priority      = 1000
  source_ranges = ["35.235.240.0/20"]
  description   = "Allow Identity-Aware Proxy TCP forwarding range (35.235.240.0/20) to reach the Internal ALB"

  allow {
    protocol = "tcp"
    ports    = ["80", "443"]
  }

  dynamic "log_config" {
    for_each = var.enable_vpc_firewall_logging ? [1] : []
    content {
      metadata = "INCLUDE_ALL_METADATA"
    }
  }
}
