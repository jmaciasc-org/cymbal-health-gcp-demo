# Strict Least Privilege IAM Architecture for Cymbal Health (v3 + IAP + Multi-Mode)
# Enforces 1 Component = 1 Dedicated Service Account, zero primitive roles,
# zero default compute identities, zero static JSON keys, and granular
# resource-level IAM bindings wherever supported by Google Cloud.

resource "google_service_account" "portal_sa" {
  account_id   = "${var.resource_prefix}-portal-sa"
  project      = var.project_id
  display_name = "Cymbal Health Web Portal Tier 1 Service Account"
  description  = "Least-privilege identity for web portal services (Cloud SQL IAM, Soportes RW, Agent OIDC Invoker)"

  depends_on = [google_project_service.apis]
}

resource "google_service_account" "agent_sa" {
  count = local.deploy_v3 ? 1 : 0

  account_id   = "${var.resource_prefix}-agent-sa"
  project      = var.project_id
  display_name = "Cymbal Health Clinical ADK Agent Tier 2 Service Account"
  description  = "Least-privilege identity for clinical-agent-v3 (Vertex AI, Discovery Engine, Model Armor, DLP, Read-Only SQL/GCS)"

  depends_on = [google_project_service.apis]
}

resource "google_service_account" "mcp_sa" {
  count = local.deploy_mcp ? 1 : 0

  account_id   = "${var.resource_prefix}-mcp-sa"
  project      = var.project_id
  display_name = "Cymbal Health GitHub Backlog MCP Service Account"
  description  = "Least-privilege identity for optional backlog-mcp (scoped strictly to github-pat secret)"

  depends_on = [google_project_service.apis]
}

resource "google_service_account" "cicd_sa" {
  account_id   = "${var.resource_prefix}-cicd-sa"
  project      = var.project_id
  display_name = "Cymbal Health Cloud Build Custom CI/CD Service Account"
  description  = "Least-privilege Cloud Build identity scoped to AR repos, Wiz secrets, Cymbal runtime SAs, and deployed Cloud Run services"

  depends_on = [google_project_service.apis]
}

locals {
  portal_project_roles = toset([
    "roles/cloudsql.client",
    "roles/cloudsql.instanceUser",
    "roles/logging.logWriter",
    "roles/cloudtrace.agent",
  ])

  agent_project_roles = toset([
    "roles/aiplatform.user",
    "roles/discoveryengine.viewer",
    "roles/modelarmor.user",
    "roles/dlp.user",
    "roles/cloudsql.client",
    "roles/cloudsql.instanceUser",
    "roles/logging.logWriter",
    "roles/cloudtrace.agent",
  ])

  mcp_project_roles = toset([
    "roles/logging.logWriter",
    "roles/cloudtrace.agent",
  ])

  # Scoped CI/CD project roles (Cloud Run deployment privileges are bound at
  # service-level via roles/run.admin below instead of broad project-level roles).
  cicd_project_roles = toset([
    "roles/aiplatform.user",
    "roles/logging.logWriter",
  ])

  runtime_service_accounts = merge(
    { portal = google_service_account.portal_sa.name },
    local.deploy_v3 ? { agent = google_service_account.agent_sa[0].name } : {},
    local.deploy_mcp ? { mcp = google_service_account.mcp_sa[0].name } : {},
  )
}

resource "google_project_iam_member" "portal_project_scoped" {
  for_each = local.portal_project_roles

  project = var.project_id
  role    = each.value
  member  = "serviceAccount:${google_service_account.portal_sa.email}"
}

resource "google_project_iam_member" "agent_project_scoped" {
  for_each = local.deploy_v3 ? local.agent_project_roles : toset([])

  project = var.project_id
  role    = each.value
  member  = "serviceAccount:${google_service_account.agent_sa[0].email}"
}

resource "google_project_iam_member" "mcp_project_scoped" {
  for_each = local.deploy_mcp ? local.mcp_project_roles : toset([])

  project = var.project_id
  role    = each.value
  member  = "serviceAccount:${google_service_account.mcp_sa[0].email}"
}

resource "google_project_iam_member" "cicd_project_scoped" {
  for_each = local.cicd_project_roles

  project = var.project_id
  role    = each.value
  member  = "serviceAccount:${google_service_account.cicd_sa.email}"
}

# Portal SA: objectViewer + objectCreator ONLY on soportes bucket
resource "google_storage_bucket_iam_member" "portal_soportes_viewer" {
  bucket = google_storage_bucket.soportes.name
  role   = "roles/storage.objectViewer"
  member = "serviceAccount:${google_service_account.portal_sa.email}"
}

resource "google_storage_bucket_iam_member" "portal_soportes_creator" {
  bucket = google_storage_bucket.soportes.name
  role   = "roles/storage.objectCreator"
  member = "serviceAccount:${google_service_account.portal_sa.email}"
}

# Agent SA: objectViewer ONLY on supports bucket AND clinical protocols bucket (0 write permissions)
resource "google_storage_bucket_iam_member" "agent_soportes_viewer_only" {
  count = local.deploy_v3 ? 1 : 0

  bucket = google_storage_bucket.soportes.name
  role   = "roles/storage.objectViewer"
  member = "serviceAccount:${google_service_account.agent_sa[0].email}"
}

resource "google_storage_bucket_iam_member" "agent_protocols_viewer_only" {
  count = local.deploy_v3 ? 1 : 0

  bucket = google_storage_bucket.protocols[0].name
  role   = "roles/storage.objectViewer"
  member = "serviceAccount:${google_service_account.agent_sa[0].email}"
}

# Portal SA: OIDC run.invoker ONLY on Tier 2 clinical-agent-v3
resource "google_cloud_run_v2_service_iam_member" "portal_invokes_clinical_agent" {
  count = local.deploy_v3 ? 1 : 0

  project  = var.project_id
  location = var.region
  name     = google_cloud_run_v2_service.clinical_agent_v3[0].name
  role     = "roles/run.invoker"
  member   = "serviceAccount:${google_service_account.portal_sa.email}"
}

# Authorized Invokers ONLY on optional Tier 2 backlog-mcp
resource "google_cloud_run_v2_service_iam_member" "authorized_invokes_backlog_mcp" {
  for_each = local.deploy_mcp ? toset(var.mcp_authorized_invokers) : toset([])

  project  = var.project_id
  location = var.region
  name     = google_cloud_run_v2_service.backlog_mcp[0].name
  role     = "roles/run.invoker"
  member   = each.value
}

# External ALB + IAP: Cloud Run invoker granted strictly to the IAP Service Agent
resource "google_cloud_run_v2_service_iam_member" "iap_invokes_portal_v1" {
  count = local.use_external_iap && local.deploy_v1 ? 1 : 0

  project  = var.project_id
  location = var.region
  name     = google_cloud_run_v2_service.web_portal_v1[0].name
  role     = "roles/run.invoker"
  member   = "serviceAccount:${google_project_service_identity.iap_sa.email}"
}

resource "google_cloud_run_v2_service_iam_member" "iap_invokes_portal_v3" {
  count = local.use_external_iap && local.deploy_v3 ? 1 : 0

  project  = var.project_id
  location = var.region
  name     = google_cloud_run_v2_service.web_portal_v3[0].name
  role     = "roles/run.invoker"
  member   = "serviceAccount:${google_project_service_identity.iap_sa.email}"
}

# External ALB + IAP: Backend-Service IAP accessors for authorized principals
resource "google_iap_web_backend_service_iam_member" "portal_v1_iap_accessors" {
  for_each = local.use_external_iap && local.deploy_v1 ? toset(var.iap_allowed_members) : toset([])

  project             = var.project_id
  web_backend_service = google_compute_backend_service.portal_v1_backend[0].name
  role                = "roles/iap.httpsResourceAccessor"
  member              = each.value
}

resource "google_iap_web_backend_service_iam_member" "portal_v3_iap_accessors" {
  for_each = local.use_external_iap && local.deploy_v3 ? toset(var.iap_allowed_members) : toset([])

  project             = var.project_id
  web_backend_service = google_compute_backend_service.portal_v3_backend[0].name
  role                = "roles/iap.httpsResourceAccessor"
  member              = each.value
}

# Internal ALB: IAP TCP Destination Group tunnel accessors
resource "google_iap_tunnel_dest_group_iam_member" "internal_alb_tunnel_accessors" {
  for_each = local.is_internal_alb && var.enable_iap_tcp_dest_group ? toset(var.iap_allowed_members) : toset([])

  project    = var.project_id
  region     = var.region
  dest_group = google_iap_tunnel_dest_group.internal_alb_dest_group[0].group_name
  role       = "roles/iap.tunnelResourceAccessor"
  member     = each.value
}

# Proxy-only and Internal ALB modes: grant roles/run.invoker directly to allowed members
resource "google_cloud_run_v2_service_iam_member" "direct_invokers_portal_v1" {
  for_each = (local.is_proxy_only || local.is_internal_alb) && local.deploy_v1 ? toset(var.iap_allowed_members) : toset([])

  project  = var.project_id
  location = var.region
  name     = google_cloud_run_v2_service.web_portal_v1[0].name
  role     = "roles/run.invoker"
  member   = each.value
}

resource "google_cloud_run_v2_service_iam_member" "direct_invokers_portal_v3" {
  for_each = (local.is_proxy_only || local.is_internal_alb) && local.deploy_v3 ? toset(var.iap_allowed_members) : toset([])

  project  = var.project_id
  location = var.region
  name     = google_cloud_run_v2_service.web_portal_v3[0].name
  role     = "roles/run.invoker"
  member   = each.value
}

# CI/CD SA: service-level roles/run.admin strictly on deployed Cymbal Health Cloud Run services
resource "google_cloud_run_v2_service_iam_member" "cicd_run_admin_portal_v1" {
  count = local.deploy_v1 ? 1 : 0

  project  = var.project_id
  location = var.region
  name     = google_cloud_run_v2_service.web_portal_v1[0].name
  role     = "roles/run.admin"
  member   = "serviceAccount:${google_service_account.cicd_sa.email}"
}

resource "google_cloud_run_v2_service_iam_member" "cicd_run_admin_portal_v3" {
  count = local.deploy_v3 ? 1 : 0

  project  = var.project_id
  location = var.region
  name     = google_cloud_run_v2_service.web_portal_v3[0].name
  role     = "roles/run.admin"
  member   = "serviceAccount:${google_service_account.cicd_sa.email}"
}

resource "google_cloud_run_v2_service_iam_member" "cicd_run_admin_clinical_agent_v3" {
  count = local.deploy_v3 ? 1 : 0

  project  = var.project_id
  location = var.region
  name     = google_cloud_run_v2_service.clinical_agent_v3[0].name
  role     = "roles/run.admin"
  member   = "serviceAccount:${google_service_account.cicd_sa.email}"
}

resource "google_cloud_run_v2_service_iam_member" "cicd_run_admin_backlog_mcp" {
  count = local.deploy_mcp ? 1 : 0

  project  = var.project_id
  location = var.region
  name     = google_cloud_run_v2_service.backlog_mcp[0].name
  role     = "roles/run.admin"
  member   = "serviceAccount:${google_service_account.cicd_sa.email}"
}

# MCP SA: secretAccessor ONLY on github-pat secret
resource "google_secret_manager_secret_iam_member" "mcp_github_pat_accessor" {
  count = local.deploy_mcp ? 1 : 0

  project   = var.project_id
  secret_id = google_secret_manager_secret.github_pat[0].secret_id
  role      = "roles/secretmanager.secretAccessor"
  member    = "serviceAccount:${google_service_account.mcp_sa[0].email}"
}

# CI/CD SA: artifactregistry.writer ONLY on Docker container repository
resource "google_artifact_registry_repository_iam_member" "cicd_repo_writer" {
  project    = var.project_id
  location   = var.region
  repository = google_artifact_registry_repository.repo.name
  role       = "roles/artifactregistry.writer"
  member     = "serviceAccount:${google_service_account.cicd_sa.email}"
}

# CI/CD SA: artifactregistry.reader ONLY on optional CI/CD security tooling repository
resource "google_artifact_registry_repository_iam_member" "cicd_codemender_tools_reader" {
  count = var.enable_codemender_tools_repo ? 1 : 0

  project    = var.project_id
  location   = var.region
  repository = google_artifact_registry_repository.codemender_tools[0].name
  role       = "roles/artifactregistry.reader"
  member     = "serviceAccount:${google_service_account.cicd_sa.email}"
}

# CI/CD SA: iam.serviceAccountUser ONLY on deployed Cymbal Health runtime SAs (never project-wide)
resource "google_service_account_iam_member" "cicd_act_as_runtime_sas" {
  for_each = local.runtime_service_accounts

  service_account_id = each.value
  role               = "roles/iam.serviceAccountUser"
  member             = "serviceAccount:${google_service_account.cicd_sa.email}"
}

# CI/CD SA: secretAccessor ONLY on Wiz CLI credentials for Cloud Build scans
resource "google_secret_manager_secret_iam_member" "cicd_wiz_client_id_accessor" {
  project   = var.project_id
  secret_id = google_secret_manager_secret.wiz_client_id.secret_id
  role      = "roles/secretmanager.secretAccessor"
  member    = "serviceAccount:${google_service_account.cicd_sa.email}"
}

resource "google_secret_manager_secret_iam_member" "cicd_wiz_client_secret_accessor" {
  project   = var.project_id
  secret_id = google_secret_manager_secret.wiz_client_secret.secret_id
  role      = "roles/secretmanager.secretAccessor"
  member    = "serviceAccount:${google_service_account.cicd_sa.email}"
}

# CI/CD SA: storage.objectAdmin ONLY on dedicated Cloud Build logs bucket
resource "google_storage_bucket_iam_member" "cicd_cb_logs_admin" {
  bucket = google_storage_bucket.cb_logs.name
  role   = "roles/storage.objectAdmin"
  member = "serviceAccount:${google_service_account.cicd_sa.email}"
}

# Audit Log Sink Writer Identity: pubsub.publisher ONLY on audit topic
resource "google_pubsub_topic_iam_member" "audit_sink_topic_publisher" {
  project = var.project_id
  topic   = google_pubsub_topic.wiz_audit_topic.name
  role    = "roles/pubsub.publisher"
  member  = google_logging_project_sink.wiz_audit_sink.writer_identity
}
