terraform {
  required_version = ">= 1.6.0"

  required_providers {
    google = {
      source  = "hashicorp/google"
      version = "~> 6.18"
    }
    google-beta = {
      source  = "hashicorp/google-beta"
      version = "~> 6.18"
    }
  }

  backend "gcs" {
    prefix = "terraform/state/cymbal-health"
  }
}

provider "google" {
  project = var.project_id
  region  = var.region
}

provider "google-beta" {
  project = var.project_id
  region  = var.region
}

data "google_project" "current" {
  project_id = var.project_id
}

locals {
  project_number   = data.google_project.current.number
  deploy_v1        = contains(["v1", "side_by_side"], var.deploy_mode)
  deploy_v3        = contains(["v3", "side_by_side"], var.deploy_mode)
  deploy_mcp       = var.enable_backlog_mcp
  is_external_alb  = contains(["external_alb_iap", "external_alb_public_demo"], var.exposure_mode)
  use_external_iap = var.exposure_mode == "external_alb_iap"
  is_internal_alb  = var.exposure_mode == "internal_alb"
  is_proxy_only    = var.exposure_mode == "proxy_only"
  needs_lb         = local.is_external_alb || local.is_internal_alb

  # Default Cloud Armor to deny-by-default with IP allowlist on public demo mode
  # (unless world-open demo was explicitly opted in with no IP list), and allow
  # after OWASP + rate-limit checks when Identity-Aware Proxy enforces user auth.
  waf_default_deny = (
    var.waf_default_deny_with_ip_allowlist != null
    ? var.waf_default_deny_with_ip_allowlist
    : (var.exposure_mode == "external_alb_public_demo" && !(var.allow_world_open_demo && length(var.waf_allowed_ip_ranges) == 0))
  )
}
