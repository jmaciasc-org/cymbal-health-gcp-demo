#!/usr/bin/env bash
# ==============================================================================
# scripts/bootstrap.sh -- Cymbal Health Initial GCP Bootstrap (Zero Local Docker)
#
# Solves the Terraform chicken-and-egg problem before first `terraform apply`:
#   1. Enables bootstrap APIs (serviceusage, cloudresourcemanager, iam, storage,
#      artifactregistry, cloudbuild).
#   2. Creates UBLA + PAP + versioned GCS Terraform state bucket:
#      gs://<prefix>-tfstate-<project_number>
#   3. Creates <prefix>-cicd-sa and Artifact Registry Docker repo <prefix>-repo.
#   4. Builds and pushes initial container images remotely via Cloud Build
#      (web-portal + clinical-agent, plus optional backlog-mcp).
# ==============================================================================

set -euo pipefail
export CLOUDSDK_CORE_DISABLE_PROMPTS=1

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

PROJECT_ID="${GCP_PROJECT_ID:-}"
REGION="${GCP_REGION:-us-central1}"
PREFIX="${RESOURCE_PREFIX:-cymbal-health}"
DEPLOY_MODE="v3"
INCLUDE_MCP="false"
SKIP_BUILD="false"
STATE_PREFIX="terraform/state/cymbal-health"

usage() {
  cat << 'EOF'
Usage: scripts/bootstrap.sh --project <PROJECT_ID> [OPTIONS]

Bootstrap remote Terraform state, CI/CD service account, Artifact Registry
Docker repository, and initial container images via Google Cloud Build
(requires zero local Docker).

Options:
  --project <PROJECT_ID>        Target GCP project ID (or set GCP_PROJECT_ID)
  --region <REGION>             Target GCP region (default: us-central1)
  --prefix <PREFIX>             Resource naming prefix (default: cymbal-health)
  --deploy-mode <MODE>          Initial images to build: v3 | v1 | side_by_side (default: v3)
  --include-mcp                 Also build and push <prefix>-backlog-mcp:v1.0
  --skip-build                  Skip Cloud Build initial image build/push
  --state-prefix <PATH>         GCS backend state prefix (default: terraform/state/cymbal-health)
  --help, -h                    Show this help message

Examples:
  scripts/bootstrap.sh --project my-gcp-project
  scripts/bootstrap.sh --project my-gcp-project --deploy-mode side_by_side --include-mcp
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --project)
      PROJECT_ID="${2:?--project requires a value}"
      shift 2
      ;;
    --region)
      REGION="${2:?--region requires a value}"
      shift 2
      ;;
    --prefix)
      PREFIX="${2:?--prefix requires a value}"
      shift 2
      ;;
    --deploy-mode)
      DEPLOY_MODE="${2:?--deploy-mode requires a value}"
      shift 2
      ;;
    --include-mcp)
      INCLUDE_MCP="true"
      shift
      ;;
    --skip-build)
      SKIP_BUILD="true"
      shift
      ;;
    --state-prefix)
      STATE_PREFIX="${2:?--state-prefix requires a value}"
      shift 2
      ;;
    --help|-h)
      usage
      exit 0
      ;;
    *)
      echo "[ERROR] Unknown argument: $1" >&2
      usage >&2
      exit 1
      ;;
  esac
done

if [[ -z "${PROJECT_ID}" ]]; then
  echo "[ERROR] --project <PROJECT_ID> (or GCP_PROJECT_ID) is required." >&2
  usage >&2
  exit 1
fi

if [[ ! "${PREFIX}" =~ ^[a-z][a-z0-9-]{1,16}[a-z0-9]$ ]]; then
  echo "[ERROR] Invalid --prefix '${PREFIX}'. Must match ^[a-z][a-z0-9-]{1,16}[a-z0-9]$." >&2
  exit 1
fi

case "${DEPLOY_MODE}" in
  v3|v1|side_by_side) ;;
  *)
    echo "[ERROR] Invalid --deploy-mode '${DEPLOY_MODE}'. Allowed: v3 | v1 | side_by_side." >&2
    exit 1
    ;;
esac

if ! command -v gcloud >/dev/null 2>&1; then
  echo "[ERROR] gcloud CLI is required." >&2
  exit 1
fi

PROJECT_NUMBER="$(gcloud projects describe "${PROJECT_ID}" --format='value(projectNumber)' | tr -d '\r')"
if [[ -z "${PROJECT_NUMBER}" ]]; then
  echo "[ERROR] Could not resolve project number for '${PROJECT_ID}'." >&2
  exit 1
fi

STATE_BUCKET="${PREFIX}-tfstate-${PROJECT_NUMBER}"
AR_REPO="${PREFIX}-repo"
CICD_SA_NAME="${PREFIX}-cicd-sa"
CICD_SA_EMAIL="${CICD_SA_NAME}@${PROJECT_ID}.iam.gserviceaccount.com"
AR_BASE="${REGION}-docker.pkg.dev/${PROJECT_ID}/${AR_REPO}"

TMP_CB_CONFIG=""
cleanup() {
  if [[ -n "${TMP_CB_CONFIG}" && -f "${TMP_CB_CONFIG}" ]]; then
    rm -f "${TMP_CB_CONFIG}"
  fi
}
trap cleanup EXIT

echo "================================================================================"
echo "Cymbal Health Bootstrap"
echo "  Project        : ${PROJECT_ID} (${PROJECT_NUMBER})"
echo "  Region         : ${REGION}"
echo "  Prefix         : ${PREFIX}"
echo "  Deploy Mode    : ${DEPLOY_MODE} (include_mcp=${INCLUDE_MCP})"
echo "  State Bucket   : gs://${STATE_BUCKET}"
echo "  AR Repository  : ${AR_BASE}"
echo "  CI/CD SA       : ${CICD_SA_EMAIL}"
echo "================================================================================"

echo "[1/4] Enabling bootstrap GCP APIs..."
gcloud services enable \
  serviceusage.googleapis.com \
  cloudresourcemanager.googleapis.com \
  iam.googleapis.com \
  storage.googleapis.com \
  artifactregistry.googleapis.com \
  cloudbuild.googleapis.com \
  --project="${PROJECT_ID}" \
  --quiet

echo "[2/4] Ensuring private Terraform state bucket gs://${STATE_BUCKET} (UBLA + PAP + Versioning)..."
if ! gcloud storage buckets describe "gs://${STATE_BUCKET}" --project="${PROJECT_ID}" >/dev/null 2>&1; then
  gcloud storage buckets create "gs://${STATE_BUCKET}" \
    --project="${PROJECT_ID}" \
    --location="${REGION}" \
    --uniform-bucket-level-access \
    --public-access-prevention \
    --quiet
else
  echo "  Bucket gs://${STATE_BUCKET} already exists; verifying UBLA + PAP."
  gcloud storage buckets update "gs://${STATE_BUCKET}" \
    --project="${PROJECT_ID}" \
    --uniform-bucket-level-access \
    --public-access-prevention \
    --quiet >/dev/null
fi
gcloud storage buckets update "gs://${STATE_BUCKET}" \
  --project="${PROJECT_ID}" \
  --versioning \
  --quiet >/dev/null

echo "[3/4] Ensuring ${CICD_SA_NAME} and Artifact Registry Docker repository ${AR_REPO}..."
SA_CREATED="false"
if ! gcloud iam service-accounts describe "${CICD_SA_EMAIL}" --project="${PROJECT_ID}" >/dev/null 2>&1; then
  gcloud iam service-accounts create "${CICD_SA_NAME}" \
    --project="${PROJECT_ID}" \
    --display-name="Cymbal Health CI/CD Builder (${PREFIX})" \
    --quiet
  SA_CREATED="true"
else
  echo "  Service Account ${CICD_SA_EMAIL} already exists."
fi

if ! gcloud artifacts repositories describe "${AR_REPO}" \
  --project="${PROJECT_ID}" --location="${REGION}" >/dev/null 2>&1; then
  gcloud artifacts repositories create "${AR_REPO}" \
    --project="${PROJECT_ID}" \
    --location="${REGION}" \
    --repository-format=docker \
    --description="Cymbal Health container images (${PREFIX})" \
    --quiet
else
  echo "  Artifact Registry repository ${AR_REPO} already exists."
fi

# Minimal least-privilege permissions for remote Cloud Build image build & push
gcloud projects add-iam-policy-binding "${PROJECT_ID}" \
  --member="serviceAccount:${CICD_SA_EMAIL}" \
  --role="roles/logging.logWriter" \
  --condition=None \
  --quiet >/dev/null

gcloud artifacts repositories add-iam-policy-binding "${AR_REPO}" \
  --project="${PROJECT_ID}" \
  --location="${REGION}" \
  --member="serviceAccount:${CICD_SA_EMAIL}" \
  --role="roles/artifactregistry.writer" \
  --quiet >/dev/null

gcloud storage buckets add-iam-policy-binding "gs://${STATE_BUCKET}" \
  --member="serviceAccount:${CICD_SA_EMAIL}" \
  --role="roles/storage.objectAdmin" \
  --quiet >/dev/null

if [[ "${SA_CREATED}" == "true" ]]; then
  echo "  Waiting 15s for newly created Service Account IAM propagation..."
  sleep 15
fi

if [[ "${SKIP_BUILD}" == "true" ]]; then
  echo "[4/4] Skipping initial Cloud Build image build (--skip-build)."
else
  echo "[4/4] Building and pushing initial container images remotely via Cloud Build..."
  TMP_CB_CONFIG="$(mktemp /tmp/cymbal-bootstrap-cb.XXXXXX.yaml)"

  declare -a PORTAL_TAGS=()
  declare -a PUSH_IMAGES=()

  if [[ "${DEPLOY_MODE}" == "v3" || "${DEPLOY_MODE}" == "side_by_side" ]]; then
    PORTAL_TAGS+=(
      "${AR_BASE}/${PREFIX}-web-portal-v3:v3"
      "${AR_BASE}/${PREFIX}-clinical-agent-v3:v3"
    )
    PUSH_IMAGES+=(
      "${AR_BASE}/${PREFIX}-web-portal-v3:v3"
      "${AR_BASE}/${PREFIX}-clinical-agent-v3:v3"
    )
  fi

  if [[ "${DEPLOY_MODE}" == "v1" || "${DEPLOY_MODE}" == "side_by_side" ]]; then
    PORTAL_TAGS+=("${AR_BASE}/${PREFIX}-web-portal-v1:v1")
    PUSH_IMAGES+=("${AR_BASE}/${PREFIX}-web-portal-v1:v1")
  fi

  {
    echo "options:"
    echo "  logging: CLOUD_LOGGING_ONLY"
    echo "  machineType: \"E2_HIGHCPU_8\""
    echo "steps:"
    echo "  - id: \"build-portal-and-agent\""
    echo "    name: \"gcr.io/cloud-builders/docker\""
    echo "    args:"
    echo "      - \"build\""
    for tag in "${PORTAL_TAGS[@]}"; do
      echo "      - \"--tag=${tag}\""
    done
    echo "      - \".\""

    if [[ "${INCLUDE_MCP}" == "true" ]]; then
      MCP_TAG="${AR_BASE}/${PREFIX}-backlog-mcp:v1.0"
      PUSH_IMAGES+=("${MCP_TAG}")
      echo "  - id: \"build-backlog-mcp\""
      echo "    name: \"gcr.io/cloud-builders/docker\""
      echo "    waitFor: [\"-\"]"
      echo "    args:"
      echo "      - \"build\""
      echo "      - \"--file=mcp_backlog_server/Dockerfile\""
      echo "      - \"--tag=${MCP_TAG}\""
      echo "      - \".\""
    fi

    echo "images:"
    for img in "${PUSH_IMAGES[@]}"; do
      echo "  - \"${img}\""
    done
    echo "timeout: \"900s\""
  } > "${TMP_CB_CONFIG}"

  gcloud builds submit "${REPO_ROOT}" \
    --project="${PROJECT_ID}" \
    --region="${REGION}" \
    --config="${TMP_CB_CONFIG}" \
    --service-account="projects/${PROJECT_ID}/serviceAccounts/${CICD_SA_EMAIL}" \
    --gcs-source-staging-dir="gs://${STATE_BUCKET}/cloudbuild-source" \
    --quiet
fi

echo "================================================================================"
echo "[PASS] Bootstrap complete for ${PROJECT_ID} (${PROJECT_NUMBER})."
echo ""
echo "Next steps:"
echo "  1. Create your tfvars file from terraform/terraform.tfvars.example:"
echo "     cp terraform/terraform.tfvars.example terraform/terraform.tfvars"
echo ""
echo "  2. Initialize Terraform with the remote GCS state backend:"
echo "     terraform -chdir=terraform init -backend-config=\"bucket=${STATE_BUCKET}\" -backend-config=\"prefix=${STATE_PREFIX}\""
echo ""
echo "  3. Or run the full init/import/plan/apply wrapper directly:"
echo "     scripts/deploy.sh --project ${PROJECT_ID} --region ${REGION} --prefix ${PREFIX} --var-file terraform/terraform.tfvars"
echo "================================================================================"
