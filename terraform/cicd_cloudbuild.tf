# Cloud Build 2nd Gen CI/CD Governance:
# - Dedicated least-privilege CI/CD SA (<resource_prefix>-cicd-sa)
# - Isolated Cloud Build logs bucket (<resource_prefix>-cb-logs-<project_number>)
# - Optional GENERIC Artifact Registry repository (<resource_prefix>-tools) for CI/CD security tooling
# - Optional 2nd Gen Cloud Build triggers matching configurable branch regex

resource "google_storage_bucket" "cb_logs" {
  name                        = "${var.resource_prefix}-cb-logs-${local.project_number}"
  project                     = var.project_id
  location                    = var.region
  storage_class               = "STANDARD"
  uniform_bucket_level_access = true
  public_access_prevention    = "enforced"
  force_destroy               = true
  labels                      = var.common_labels

  lifecycle_rule {
    condition {
      age = 30
    }
    action {
      type = "Delete"
    }
  }

  depends_on = [google_project_service.apis]
}

resource "google_artifact_registry_repository" "codemender_tools" {
  count = var.enable_codemender_tools_repo ? 1 : 0

  repository_id = "${var.resource_prefix}-tools"
  project       = var.project_id
  location      = var.region
  format        = "GENERIC"
  mode          = "STANDARD_REPOSITORY"
  description   = "Optional private Artifact Registry generic repository for verified CI/CD security scanner binaries"
  labels        = var.common_labels

  depends_on = [google_project_service.apis]
}

resource "google_cloudbuild_trigger" "pr_security_gate" {
  count = var.enable_github_triggers ? 1 : 0

  name            = "${var.resource_prefix}-pr-security-gate"
  project         = var.project_id
  location        = var.region
  description     = "Shift-left PR gate running pytest, Artifact Registry CVE scan, and optional security scanners"
  service_account = google_service_account.cicd_sa.id
  filename        = "cloudbuild.yaml"

  repository_event_config {
    repository = var.github_repo_uri
    pull_request {
      branch          = var.github_trigger_branch_regex
      comment_control = "COMMENTS_ENABLED_FOR_EXTERNAL_CONTRIBUTORS_ONLY"
    }
  }

  substitutions = {
    _DEPLOY_ON_GREEN = "false"
  }

  lifecycle {
    precondition {
      condition     = length(trimspace(var.github_repo_uri)) > 0
      error_message = "enable_github_triggers = true requires a non-empty github_repo_uri."
    }
  }
}

resource "google_cloudbuild_trigger" "main_zero_downtime_deploy" {
  count = var.enable_github_triggers ? 1 : 0

  name            = "${var.resource_prefix}-merge-deploy"
  project         = var.project_id
  location        = var.region
  description     = "Verified branch-merge pipeline deploying zero-downtime revisions to Cloud Run"
  service_account = google_service_account.cicd_sa.id
  filename        = "cloudbuild.yaml"

  repository_event_config {
    repository = var.github_repo_uri
    push {
      branch = var.github_trigger_branch_regex
    }
  }

  substitutions = {
    _DEPLOY_ON_GREEN = "true"
  }

  lifecycle {
    precondition {
      condition     = length(trimspace(var.github_repo_uri)) > 0
      error_message = "enable_github_triggers = true requires a non-empty github_repo_uri."
    }
  }
}
