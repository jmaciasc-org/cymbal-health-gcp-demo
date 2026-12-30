# Vertex AI Search (Discovery Engine) Clinical Protocols Data Store & Private Corpus Bucket
# Grounding store for clinical-agent-v3 (provisioned when deploy_mode is v3 or side_by_side):
# - Private GCS corpus bucket: <resource_prefix>-protocols-<project_number>
# - Unstructured Data Store:   <resource_prefix>-clinical-protocols-ds
# - Enterprise Search Engine:  <resource_prefix>-clinical-protocols-engine
# Access restricted strictly to agent_sa (roles/discoveryengine.viewer + bucket-level
# roles/storage.objectViewer) and the Discovery Engine service identity for corpus ingestion.

resource "google_project_service_identity" "discovery_engine_sa" {
  count    = local.deploy_v3 ? 1 : 0
  provider = google-beta
  project  = var.project_id
  service  = "discoveryengine.googleapis.com"

  depends_on = [google_project_service.apis]
}

resource "google_storage_bucket" "protocols" {
  count = local.deploy_v3 ? 1 : 0

  name                        = "${var.resource_prefix}-protocols-${local.project_number}"
  project                     = var.project_id
  location                    = var.region
  storage_class               = "STANDARD"
  uniform_bucket_level_access = true
  public_access_prevention    = "enforced"
  force_destroy               = var.allow_demo_destroy
  labels                      = var.common_labels

  versioning {
    enabled = true
  }

  soft_delete_policy {
    retention_duration_seconds = 604800
  }

  depends_on = [google_project_service.apis]
}

resource "google_storage_bucket_iam_member" "discovery_engine_protocols_viewer" {
  count = local.deploy_v3 ? 1 : 0

  bucket = google_storage_bucket.protocols[0].name
  role   = "roles/storage.objectViewer"
  member = "serviceAccount:${google_project_service_identity.discovery_engine_sa[0].email}"
}

resource "google_discovery_engine_data_store" "clinical_protocols" {
  count = local.deploy_v3 ? 1 : 0

  project                     = var.project_id
  location                    = var.discovery_engine_location
  data_store_id               = "${var.resource_prefix}-clinical-protocols-ds"
  display_name                = "Cymbal Health Clinical Authorization Protocols & CUPS"
  industry_vertical           = "GENERIC"
  content_config              = "CONTENT_REQUIRED"
  solution_types              = ["SOLUTION_TYPE_SEARCH"]
  create_advanced_site_search = false

  document_processing_config {
    default_parsing_config {
      digital_parsing_config {}
    }
    parsing_config_overrides {
      file_type = "pdf"
      ocr_parsing_config {
        use_native_text = true
      }
    }
  }

  depends_on = [google_project_service.apis]
}

resource "google_discovery_engine_search_engine" "clinical_protocols_engine" {
  count = local.deploy_v3 ? 1 : 0

  project           = var.project_id
  engine_id         = "${var.resource_prefix}-clinical-protocols-engine"
  collection_id     = "default_collection"
  location          = google_discovery_engine_data_store.clinical_protocols[0].location
  display_name      = "Cymbal Health Clinical Protocols RAG Engine"
  data_store_ids    = [google_discovery_engine_data_store.clinical_protocols[0].data_store_id]
  industry_vertical = google_discovery_engine_data_store.clinical_protocols[0].industry_vertical

  common_config {
    company_name = "Cymbal Health IPS"
  }

  search_engine_config {
    search_tier    = "SEARCH_TIER_ENTERPRISE"
    search_add_ons = ["SEARCH_ADD_ON_LLM"]
  }
}
